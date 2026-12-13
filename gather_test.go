// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package ice

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pion/dtls/v4"
	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
	"github.com/pion/logging"
	"github.com/pion/stun/v5"
	transport "github.com/pion/transport/v5"
	"github.com/pion/transport/v5/test"
	"github.com/pion/transport/v5/vnet"
	"github.com/pion/turn/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/proxy"
)

func skipOnPermission(t *testing.T, err error, action string) {
	t.Helper()

	if err == nil {
		return
	}

	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) ||
		strings.Contains(err.Error(), "permission denied") ||
		strings.Contains(err.Error(), "operation not permitted") {
		t.Skipf("skipping %s: %v", action, err)
	}
}

func TestConfiguredNetworkTypes(t *testing.T) {
	t.Run("empty returns supported network types", func(t *testing.T) {
		got := configuredNetworkTypes(nil)
		require.Equal(t, supportedNetworkTypes(), got)
	})

	t.Run("non-empty returns configured values", func(t *testing.T) {
		expected := []NetworkType{NetworkTypeUDP4, NetworkTypeTCP6}
		got := configuredNetworkTypes(expected)
		require.Equal(t, expected, got)
	})
}

func TestEffectiveURLProtoType(t *testing.T) {
	tests := []struct {
		name     string
		url      stun.URI
		expected stun.ProtoType
	}{
		{name: "stun defaults to udp", url: stun.URI{Scheme: stun.SchemeTypeSTUN, Proto: stun.ProtoTypeUnknown}, expected: stun.ProtoTypeUDP},
		{name: "turn defaults to udp", url: stun.URI{Scheme: stun.SchemeTypeTURN, Proto: stun.ProtoTypeUnknown}, expected: stun.ProtoTypeUDP},
		{name: "stuns defaults to tcp", url: stun.URI{Scheme: stun.SchemeTypeSTUNS, Proto: stun.ProtoTypeUnknown}, expected: stun.ProtoTypeTCP},
		{name: "turns defaults to tcp", url: stun.URI{Scheme: stun.SchemeTypeTURNS, Proto: stun.ProtoTypeUnknown}, expected: stun.ProtoTypeTCP},
		{name: "unknown remains unknown", url: stun.URI{Scheme: stun.SchemeTypeUnknown, Proto: stun.ProtoTypeUnknown}, expected: stun.ProtoTypeUnknown},
		{name: "explicit proto overrides scheme default", url: stun.URI{Scheme: stun.SchemeTypeTURNS, Proto: stun.ProtoTypeUDP}, expected: stun.ProtoTypeUDP},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.expected, effectiveURLProtoType(tc.url))
		})
	}
}

func TestListenUDP(t *testing.T) {
	agent, err := NewAgent()
	require.NoError(t, err)
	defer func() {
		require.NoError(t, agent.Close())
	}()

	_, localAddrs, err := localInterfaces(agent.net, agent.interfaceFilter, agent.hostIPFilter(), []NetworkType{NetworkTypeUDP4}, false)
	require.NotEmpty(t, localAddrs, "localInterfaces found no interfaces, unable to test")
	require.NoError(t, err)

	ip := localAddrs[0].addr.AsSlice()

	conn, err := listenUDPInPortRange(agent.net, agent.log, 0, 0, udp, &net.UDPAddr{IP: ip, Port: 0})
	require.NoError(t, err, "listenUDP error with no port restriction")
	require.NotNil(t, conn, "listenUDP error with no port restriction return a nil conn")
	require.NoError(t, conn.Close())

	_, err = listenUDPInPortRange(agent.net, agent.log, 4999, 5000, udp, &net.UDPAddr{IP: ip, Port: 0})
	require.ErrorIs(t, err, ErrPort, "listenUDP with invalid port range did not return ErrPort")

	fixedConn, err := listenUDPInPortRange(agent.net, agent.log, 5000, 5000, udp, &net.UDPAddr{IP: ip, Port: 0})
	require.NoError(t, err)
	require.NotNil(t, fixedConn)
	t.Cleanup(func() { require.NoError(t, fixedConn.Close()) })

	_, port, err := net.SplitHostPort(fixedConn.LocalAddr().String())
	require.NoError(t, err)
	require.Equal(t, "5000", port, "listenUDP with port restriction of 5000 listened on incorrect port")

	portMin := 5100
	portMax := 5109
	total := portMax - portMin + 1
	result := make([]int, 0, total)
	portRange := make([]int, 0, total)
	for i := range total {
		boundConn, listenErr := listenUDPInPortRange(agent.net, agent.log, portMax, portMin, udp, &net.UDPAddr{IP: ip, Port: 0})
		require.NoError(t, listenErr)
		require.NotNil(t, boundConn)
		t.Cleanup(func() { require.NoError(t, boundConn.Close()) })

		_, port, err = net.SplitHostPort(boundConn.LocalAddr().String())
		require.NoError(t, err)

		p, _ := strconv.Atoi(port)
		require.False(t, p < portMin || p > portMax)
		result = append(result, p)
		portRange = append(portRange, portMin+i)
	}
	require.ElementsMatch(t, portRange, result)
	_, err = listenUDPInPortRange(agent.net, agent.log, portMax, portMin, udp, &net.UDPAddr{IP: ip, Port: 0})
	require.ErrorIs(t, err, ErrPort, "listenUDP with port restriction [%d, %d], did not return ErrPort", portMin, portMax)
}

func TestGatherConcurrency(t *testing.T) {
	defer test.CheckRoutines(t)()

	defer test.TimeOut(time.Second * 30).Stop()
	agentGatherOptions := []GatherOption{WithNetworkTypes([]NetworkType{NetworkTypeUDP4, NetworkTypeUDP6})}
	agent, err := NewAgent(WithIncludeLoopback())
	require.NoError(t, err)
	defer func() {
		require.NoError(t, agent.Close())
	}()

	candidateGathered, candidateGatheredFunc := context.WithCancel(context.Background())
	require.NoError(t, agent.OnCandidate(func(Candidate) {
		candidateGatheredFunc()
	}))

	// Testing for panic
	for range 10 {
		_ = agent.Gather(agentGatherOptions...)
	}

	<-candidateGathered.Done()
}

// TestAgentGatherRepeatedly verifies that repeated gathering can be canceled safely.
func TestAgentGatherRepeatedly(t *testing.T) {
	defer test.CheckRoutines(t)()
	defer test.TimeOut(time.Second * 30).Stop()

	agent, err := NewAgent()
	require.NoError(t, err)
	defer func() { require.NoError(t, agent.Close()) }()

	require.NoError(t, agent.OnCandidate(func(Candidate) {}))
	require.NoError(t, agent.Gather())

	// Restart immediately, before the previous cycle has settled, many times.
	const restarts = 300
	for range restarts {
		require.NoError(t, agent.Gather())
	}
}

func TestCompleteGatheringIgnoresOldGeneration(t *testing.T) {
	agent, err := NewAgent()
	require.NoError(t, err)
	defer func() { require.NoError(t, agent.Close()) }()

	completed := make(chan struct{}, 1)
	require.NoError(t, agent.OnCandidate(func(candidate Candidate) {
		if candidate == nil {
			completed <- struct{}{}
		}
	}))

	require.NoError(t, agent.loop.Run(agent.loop, func(context.Context) {
		agent.gatherGeneration = 2
		agent.gatheringState = GatheringStateGathering
	}))
	require.NoError(t, agent.completeGathering(context.Background(), 1))

	state, err := agent.GetGatheringState()
	require.NoError(t, err)
	require.Equal(t, GatheringStateGathering, state)
	require.Never(t, func() bool {
		select {
		case <-completed:
			return true
		default:
			return false
		}
	}, 50*time.Millisecond, time.Millisecond)
}

func TestRegatherCompletesWithoutRestart(t *testing.T) {
	defer test.CheckRoutines(t)()
	options := []GatherOption{WithNetworkTypes([]NetworkType{NetworkTypeUDP4}), WithCandidateTypes([]CandidateType{CandidateTypeHost})}
	agent, err := NewAgent(WithNet(newHostGatherNet(nil)), WithMulticastDNSMode(MulticastDNSModeDisabled), WithIncludeLoopback())
	require.NoError(t, err)
	defer func() { require.NoError(t, agent.Close()) }()

	candidates := gatherAndCollectCandidates(t, agent, options...)
	require.NotEmpty(t, candidates)
	ufrag, password, err := agent.GetLocalUserCredentials()
	require.NoError(t, err)
	for range 3 {
		gatherAndCollectCandidates(t, agent, options...)
		state, stateErr := agent.GetGatheringState()
		require.NoError(t, stateErr)
		require.Equal(t, GatheringStateComplete, state)
		currentUfrag, currentPassword, credentialsErr := agent.GetLocalUserCredentials()
		require.NoError(t, credentialsErr)
		require.Equal(t, ufrag, currentUfrag)
		require.Equal(t, password, currentPassword)
		require.Zero(t, agent.gatherGeneration)
		currentCandidates, candidatesErr := agent.GetLocalCandidates()
		require.NoError(t, candidatesErr)
		for _, candidate := range candidates {
			require.Contains(t, currentCandidates, candidate)
		}
	}
}

func TestGatherRefreshesInterfaceSnapshot(t *testing.T) {
	defer test.CheckRoutines(t)()

	ips := []string{"10.0.0.1", "10.0.0.2"}
	nw, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: ips})
	require.NoError(t, err)
	router, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "10.0.0.0/24", LoggerFactory: logging.NewDefaultLoggerFactory()})
	require.NoError(t, err)
	require.NoError(t, router.AddNet(nw))
	network := &mutableNet{Net: nw}
	var scans atomic.Int32
	agent, err := NewAgent(
		WithNet(network),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
		WithInterfaceFilter(func(string) bool {
			// Exactly one interface is exposed, so each filter call is one scan.
			scans.Add(1)

			return true
		}),
		WithAddressRewriteRules(AddressRewriteRule{
			External: []string{"203.0.113.50"}, AsCandidateType: CandidateTypeServerReflexive, Mode: AddressRewriteAppend,
		}),
	)
	require.NoError(t, err)
	defer func() { require.NoError(t, agent.Close()) }()

	for i, ip := range ips {
		iface := transport.NewInterface(net.Interface{Index: 1, Name: "eth0", Flags: net.FlagUp})
		iface.AddAddress(&net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(24, 32)})
		network.setInterfaces([]*transport.Interface{iface})

		// Default candidate types exercise host, STUN, mapped srflx, and TURN gathering.
		candidates := gatherAndCollectCandidates(t, agent, WithNetworkTypes([]NetworkType{NetworkTypeUDP4}))
		require.EqualValues(t, i+1, scans.Load(), "one interface scan per gather")
		addresses := make([]string, 0, len(candidates))
		for _, candidate := range candidates {
			addresses = append(addresses, candidate.Address())
		}
		require.ElementsMatch(t, []string{ip, "203.0.113.50"}, addresses)
	}
}

func TestLoopbackCandidate(t *testing.T) {
	defer test.CheckRoutines(t)()

	defer test.TimeOut(time.Second * 30).Stop()
	type testCase struct {
		name        string
		agentConfig []AgentOption
		loExpected  bool
	}
	mux, err := NewMultiUDPMuxFromPort(12500)
	require.NoError(t, err)
	muxWithLo, errlo := NewMultiUDPMuxFromPort(12501, UDPMuxFromPortWithLoopback())
	require.NoError(t, errlo)

	unspecConn, errconn := net.ListenPacket("udp", ":0")
	require.NoError(t, errconn)
	defer func() {
		_ = unspecConn.Close()
	}()
	muxUnspecDefault, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: unspecConn})
	require.NoError(t, err)

	testCases := []testCase{
		{name: "mux should not have loopback candidate", agentConfig: []AgentOption{WithUDPMux(mux)}, loExpected: false},
		{name: "mux with loopback should not have loopback candidate", agentConfig: []AgentOption{WithUDPMux(muxWithLo)}, loExpected: true},
		{name: "UDPMuxDefault with unspecified IP should not have loopback candidate", agentConfig: []AgentOption{WithUDPMux(muxUnspecDefault)}, loExpected: false},
		{name: "UDPMuxDefault with unspecified IP should respect agent includeloopback", agentConfig: []AgentOption{WithUDPMux(muxUnspecDefault), WithIncludeLoopback()}, loExpected: true},
		{name: "includeloopback enabled", agentConfig: []AgentOption{WithIncludeLoopback()}, loExpected: true},
		{name: "includeloopback disabled", agentConfig: []AgentOption{}, loExpected: false},
	}

	for _, tc := range testCases {
		tcase := tc
		t.Run(tcase.name, func(t *testing.T) {
			agent, err := NewAgent(tc.agentConfig...)
			require.NoError(t, err)
			defer func() {
				require.NoError(t, agent.Close())
			}()

			candidateGathered, candidateGatheredFunc := context.WithCancel(context.Background())
			var loopback atomic.Int32
			require.NoError(t, agent.OnCandidate(func(c Candidate) {
				if c != nil {
					if net.ParseIP(c.Address()).IsLoopback() {
						loopback.Store(1)
					}
				} else {
					candidateGatheredFunc()

					return
				}
				t.Log(c.NetworkType(), c.Priority(), c)
			}))
			require.NoError(t, agent.Gather())

			<-candidateGathered.Done()

			require.Equal(t, tcase.loExpected, loopback.Load() == 1)
		})
	}

	require.NoError(t, mux.Close())
	require.NoError(t, muxWithLo.Close())
	require.NoError(t, muxUnspecDefault.Close())
}

// Assert that STUN gathering is done concurrently.
func TestSTUNConcurrency(t *testing.T) {
	defer test.CheckRoutines(t)()

	defer test.TimeOut(time.Second * 30).Stop()

	serverListener, err := net.ListenPacket("udp4", localhostIPStr+":0")
	require.NoError(t, err)
	serverPort := portFromAddr(t, serverListener.LocalAddr())

	server, err := turn.NewServer(turn.ServerConfig{Realm: "pion.ly", AuthHandler: optimisticAuthHandler, PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: serverListener, RelayAddressGenerator: &turn.RelayAddressGeneratorNone{Address: localhostIPStr}}}})
	require.NoError(t, err)
	defer func() {
		require.NoError(t, server.Close())
	}()

	urls := []*stun.URI{}
	for range 11 {
		urls = append(urls, &stun.URI{Scheme: stun.SchemeTypeSTUN, Host: localhostIPStr, Port: serverPort + 1})
	}
	urls = append(urls, &stun.URI{Scheme: stun.SchemeTypeSTUN, Host: localhostIPStr, Port: serverPort})

	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IP{127, 0, 0, 1}})
	require.NoError(t, err)
	defer func() {
		_ = listener.Close()
	}()

	tcpMux, err := NewTCPMuxDefault(TCPMuxParams{Listener: listener, Logger: logging.NewDefaultLoggerFactory().NewLogger("ice"), ReadBufferSize: 8})
	require.NoError(t, err)
	defer func() {
		_ = tcpMux.Close()
	}()
	agentGatherOptions := []GatherOption{WithNetworkTypes(supportedNetworkTypes()), WithURLs(urls), WithCandidateTypes([]CandidateType{CandidateTypeHost, CandidateTypeServerReflexive})}
	agent, err := NewAgent(WithTCPMux(tcpMux))
	require.NoError(t, err)

	defer func() {
		require.NoError(t, agent.Close())
	}()

	candidateGathered, candidateGatheredFunc := context.WithCancel(context.Background())
	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c == nil {
			candidateGatheredFunc()

			return
		}
		t.Log(c.NetworkType(), c.Priority(), c)
	}))
	require.NoError(t, agent.Gather(agentGatherOptions...))

	<-candidateGathered.Done()
}

// Assert that TURN gathering is done concurrently.
func TestTURNConcurrency(t *testing.T) {
	defer test.CheckRoutines(t)()

	defer test.TimeOut(time.Second * 30).Stop()

	runTest := func(
		protocol stun.ProtoType,
		scheme stun.SchemeType,
		packetConn net.PacketConn,
		listener net.Listener,
		serverPort int,
	) {
		packetConnConfigs := []turn.PacketConnConfig{}
		if packetConn != nil {
			packetConnConfigs = append(packetConnConfigs, turn.PacketConnConfig{PacketConn: packetConn, RelayAddressGenerator: &turn.RelayAddressGeneratorNone{Address: localhostIPStr}})
		}

		listenerConfigs := []turn.ListenerConfig{}
		if listener != nil {
			listenerConfigs = append(listenerConfigs, turn.ListenerConfig{Listener: listener, RelayAddressGenerator: &turn.RelayAddressGeneratorNone{Address: localhostIPStr}})
		}

		server, err := turn.NewServer(turn.ServerConfig{Realm: "pion.ly", AuthHandler: optimisticAuthHandler, PacketConnConfigs: packetConnConfigs, ListenerConfigs: listenerConfigs})
		require.NoError(t, err)
		defer func() {
			require.NoError(t, server.Close())
		}()

		urls := []*stun.URI{}
		// avoid long delay on unreachable ports on Windows
		if runtime.GOOS != "windows" {
			for i := range 11 {
				urls = append(urls, &stun.URI{Scheme: scheme, Host: localhostIPStr, Username: "username", Password: "password", Proto: protocol, Port: serverPort + 1 + i})
			}
		}
		urls = append(urls, &stun.URI{Scheme: scheme, Host: localhostIPStr, Username: "username", Password: "password", Proto: protocol, Port: serverPort})
		agentGatherOptions := []GatherOption{WithCandidateTypes([]CandidateType{CandidateTypeRelay}), WithNetworkTypes(supportedNetworkTypes()), WithURLs(urls)}
		agent, err := NewAgent(WithInsecureSkipVerify(true))
		require.NoError(t, err)

		defer func() {
			require.NoError(t, agent.Close())
		}()

		candidateGathered, candidateGatheredFunc := context.WithCancel(context.Background())
		require.NoError(t, agent.OnCandidate(func(c Candidate) {
			if c != nil {
				candidateGatheredFunc()
			}
		}))
		require.NoError(t, agent.Gather(agentGatherOptions...))

		<-candidateGathered.Done()
	}

	t.Run("UDP Relay", func(t *testing.T) {
		serverListener, err := net.ListenPacket("udp", localhostIPStr+":0")
		require.NoError(t, err)
		serverPort := portFromAddr(t, serverListener.LocalAddr())

		runTest(stun.ProtoTypeUDP, stun.SchemeTypeTURN, serverListener, nil, serverPort)
	})

	t.Run("TCP Relay", func(t *testing.T) {
		serverListener, err := net.Listen("tcp", localhostIPStr+":0")
		require.NoError(t, err)
		serverPort := portFromAddr(t, serverListener.Addr())

		runTest(stun.ProtoTypeTCP, stun.SchemeTypeTURN, nil, serverListener, serverPort)
	})

	t.Run("TLS Relay", func(t *testing.T) {
		certificate, genErr := selfsign.GenerateSelfSigned()
		require.NoError(t, genErr)

		serverListener, err := tls.Listen("tcp", localhostIPStr+":0", &tls.Config{
			Certificates: []tls.Certificate{certificate},
		})
		require.NoError(t, err)
		serverPort := portFromAddr(t, serverListener.Addr())

		runTest(stun.ProtoTypeTCP, stun.SchemeTypeTURNS, nil, serverListener, serverPort)
	})

	t.Run("DTLS Relay", func(t *testing.T) {
		certificate, genErr := selfsign.GenerateSelfSigned()
		require.NoError(t, genErr)

		serverListener, err := dtls.ListenAddr("udp", &net.UDPAddr{IP: net.ParseIP(localhostIPStr), Port: 0}, dtls.WithCertificates(certificate))
		require.NoError(t, err)
		serverPort := portFromAddr(t, serverListener.Addr())

		runTest(stun.ProtoTypeUDP, stun.SchemeTypeTURNS, nil, serverListener, serverPort)
	})
}

// Assert that STUN and TURN gathering are done concurrently.
func TestSTUNTURNConcurrency(t *testing.T) {
	defer test.CheckRoutines(t)()

	defer test.TimeOut(time.Second * 8).Stop()

	serverListener, err := net.ListenPacket("udp4", localhostIPStr+":0")
	require.NoError(t, err)
	serverPort := portFromAddr(t, serverListener.LocalAddr())

	server, err := turn.NewServer(turn.ServerConfig{Realm: "pion.ly", AuthHandler: optimisticAuthHandler, PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: serverListener, RelayAddressGenerator: &turn.RelayAddressGeneratorNone{Address: localhostIPStr}}}})
	require.NoError(t, err)
	defer func() {
		require.NoError(t, server.Close())
	}()

	urls := []*stun.URI{}
	for range 11 {
		urls = append(urls, &stun.URI{Scheme: stun.SchemeTypeSTUN, Host: localhostIPStr, Port: serverPort + 1})
	}
	urls = append(urls, &stun.URI{Scheme: stun.SchemeTypeTURN, Proto: stun.ProtoTypeUDP, Host: localhostIPStr, Port: serverPort, Username: "username", Password: "password"})
	agentGatherOptions := []GatherOption{WithNetworkTypes(supportedNetworkTypes()), WithURLs(urls), WithCandidateTypes([]CandidateType{CandidateTypeServerReflexive, CandidateTypeRelay})}
	agent, err := NewAgent()
	require.NoError(t, err)

	defer func() {
		require.NoError(t, agent.Close())
	}()

	{
		// As TURN and STUN should be checked in parallel, this should complete before the default STUN timeout (5s)
		gatherLim := test.TimeOut(time.Second * 3)
		candidateGathered, candidateGatheredFunc := context.WithCancel(context.Background())
		require.NoError(t, agent.OnCandidate(func(c Candidate) {
			if c != nil {
				candidateGatheredFunc()
			}
		}))
		require.NoError(t, agent.Gather(agentGatherOptions...))

		<-candidateGathered.Done()
		gatherLim.Stop()
	}
}

// Assert that srflx candidates can be gathered from TURN servers
//
// When TURN servers are utilized, both types of candidates
// (i.e. srflx and relay) are obtained from the TURN server.
//
// https://tools.ietf.org/html/rfc5245#section-2.1
func TestTURNSrflx(t *testing.T) {
	defer test.CheckRoutines(t)()

	defer test.TimeOut(time.Second * 30).Stop()

	serverListener, err := net.ListenPacket("udp4", localhostIPStr+":0")
	require.NoError(t, err)
	serverPort := portFromAddr(t, serverListener.LocalAddr())

	server, err := turn.NewServer(turn.ServerConfig{Realm: "pion.ly", AuthHandler: optimisticAuthHandler, PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: serverListener, RelayAddressGenerator: &turn.RelayAddressGeneratorNone{Address: localhostIPStr}}}})
	require.NoError(t, err)
	defer func() {
		require.NoError(t, server.Close())
	}()

	urls := []*stun.URI{{Scheme: stun.SchemeTypeTURN, Proto: stun.ProtoTypeUDP, Host: localhostIPStr, Port: serverPort, Username: "username", Password: "password"}}
	agentGatherOptions := []GatherOption{WithNetworkTypes(supportedNetworkTypes()), WithURLs(urls), WithCandidateTypes([]CandidateType{CandidateTypeServerReflexive, CandidateTypeRelay})}
	agent, err := NewAgent()
	require.NoError(t, err)

	defer func() {
		require.NoError(t, agent.Close())
	}()

	candidateGathered, candidateGatheredFunc := context.WithCancel(context.Background())
	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c != nil && c.Type() == CandidateTypeServerReflexive {
			candidateGatheredFunc()
		}
	}))

	require.NoError(t, agent.Gather(agentGatherOptions...))

	<-candidateGathered.Done()
}

func TestGatherCandidatesRelayProducesRelay(t *testing.T) {
	for _, network := range []NetworkType{NetworkTypeUDP4, NetworkTypeTCP4, NetworkTypeUDP6, NetworkTypeTCP6} {
		t.Run(network.String(), func(t *testing.T) {
			defer test.CheckRoutines(t)()
			host := "127.0.0.1"
			relayNetwork := NetworkTypeUDP4
			if network.IsIPv6() {
				host = "::1"
				relayNetwork = NetworkTypeUDP6
			}
			bindAddr := net.JoinHostPort(host, "0")
			// Vnet does not support IPv6; exercise real loopback sockets.
			peer, err := net.ListenPacket(relayNetwork.String(), bindAddr)
			skipOnPermission(t, err, "listening on loopback")
			if network.IsIPv6() && (errors.Is(err, syscall.EAFNOSUPPORT) ||
				errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EPROTONOSUPPORT)) {
				t.Skipf("IPv6 loopback unavailable: %v", err)
			}
			require.NoError(t, err)
			defer peer.Close()

			conf := turn.ServerConfig{Realm: "pion.ly", AuthHandler: optimisticAuthHandler, StrictAddressFamily: true}
			generator := &turn.RelayAddressGeneratorNone{Address: host}
			var addr net.Addr
			proto := stun.ProtoTypeUDP
			if network.IsUDP() {
				listener, listenErr := net.ListenPacket(network.String(), bindAddr)
				require.NoError(t, listenErr)
				defer listener.Close()
				addr = listener.LocalAddr()
				conf.PacketConnConfigs = []turn.PacketConnConfig{{PacketConn: listener, RelayAddressGenerator: generator}}
			} else {
				listener, listenErr := net.Listen(network.String(), bindAddr)
				require.NoError(t, listenErr)
				defer listener.Close()
				addr = listener.Addr()
				proto = stun.ProtoTypeTCP
				conf.ListenerConfigs = []turn.ListenerConfig{{Listener: listener, RelayAddressGenerator: generator}}
			}
			server, err := turn.NewServer(conf)
			require.NoError(t, err)
			defer func() { require.NoError(t, server.Close()) }()
			agentGatherOptions := []GatherOption{
				WithNetworkTypes([]NetworkType{relayNetwork}),
				WithTURNTransportProtocols([]NetworkType{network}),
				WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
				WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeTURN, Host: host, Port: portFromAddr(t, addr), Proto: proto, Username: "username", Password: "password"}}),
			}
			agent, err := NewAgent(
				WithMulticastDNSMode(MulticastDNSModeDisabled),
			)
			require.NoError(t, err)

			defer func() { require.NoError(t, agent.Close()) }()
			candidates := gatherAndCollectCandidates(t, agent, agentGatherOptions...)
			require.Len(t, candidates, 1)
			candidate := candidates[0]
			require.Equal(t, CandidateTypeRelay, candidate.Type())
			require.Equal(t, relayNetwork, candidate.NetworkType())
			require.Equal(t, host, candidate.Address())
			require.Positive(t, candidate.Port())

			relay, ok := candidate.(*CandidateRelay)
			require.True(t, ok)
			require.Equal(t, proto.String(), relay.RelayProtocol())
			payload := []byte("TURN relay")
			_, err = relay.conn.WriteTo(payload, peer.LocalAddr())
			require.NoError(t, err)
			require.NoError(t, peer.SetReadDeadline(time.Now().Add(5*time.Second)))
			buffer := make([]byte, 1500)
			n, source, err := peer.ReadFrom(buffer)
			require.NoError(t, err)
			require.Equal(t, payload, buffer[:n])
			require.Equal(t, net.JoinHostPort(candidate.Address(), strconv.Itoa(candidate.Port())), source.String())
		})
	}
}

type relayGatherNet struct {
	addr           *net.UDPAddr
	resolveUDPAddr func(string, string) (*net.UDPAddr, error)
}

type unresolvableRelayGatherNet struct {
	*relayGatherNet
	resolveUDPCalls atomic.Int32
}

func (n *unresolvableRelayGatherNet) ResolveUDPAddr(string, string) (*net.UDPAddr, error) {
	n.resolveUDPCalls.Add(1)

	return nil, errors.New("DNS unavailable")
}

func newRelayGatherNet(addr *net.UDPAddr) *relayGatherNet {
	if addr == nil {
		addr = &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1)}
	}

	return &relayGatherNet{addr: addr}
}

func (n *relayGatherNet) ListenPacket(string, string) (net.PacketConn, error) {
	return newStubPacketConn(n.addr), nil
}

func (n *relayGatherNet) ListenUDP(string, *net.UDPAddr) (transport.UDPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *relayGatherNet) ListenTCP(string, *net.TCPAddr) (transport.TCPListener, error) {
	return nil, transport.ErrNotSupported
}

func (n *relayGatherNet) Dial(string, string) (net.Conn, error) {
	return nil, transport.ErrNotSupported
}

func (n *relayGatherNet) DialUDP(string, *net.UDPAddr, *net.UDPAddr) (transport.UDPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *relayGatherNet) DialTCP(string, *net.TCPAddr, *net.TCPAddr) (transport.TCPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *relayGatherNet) ResolveIPAddr(network, address string) (*net.IPAddr, error) {
	return net.ResolveIPAddr(network, address)
}

func (n *relayGatherNet) ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	if n.resolveUDPAddr != nil {
		return n.resolveUDPAddr(network, address)
	}

	return net.ResolveUDPAddr(network, address)
}

func (n *relayGatherNet) ResolveTCPAddr(network, address string) (*net.TCPAddr, error) {
	return net.ResolveTCPAddr(network, address)
}

func (n *relayGatherNet) Interfaces() ([]*transport.Interface, error) {
	iface := transport.NewInterface(net.Interface{Index: 1, MTU: 1500, Name: "relaytest0", Flags: net.FlagUp})
	maskBits := 32
	prefixBits := 24
	if n.addr.IP.To4() == nil {
		maskBits = 128
		prefixBits = 64
	}
	iface.AddAddress(&net.IPNet{IP: n.addr.IP, Mask: net.CIDRMask(prefixBits, maskBits)})

	return []*transport.Interface{iface}, nil
}

func (n *relayGatherNet) InterfaceByIndex(index int) (*transport.Interface, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Index == index {
			return iface, nil
		}
	}

	return nil, transport.ErrInterfaceNotFound
}

func (n *relayGatherNet) InterfaceByName(name string) (*transport.Interface, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Name == name {
			return iface, nil
		}
	}

	return nil, transport.ErrInterfaceNotFound
}

func (n *relayGatherNet) CreateDialer(*net.Dialer) transport.Dialer {
	return nil
}

func (n *relayGatherNet) CreateListenConfig(*net.ListenConfig) transport.ListenConfig {
	return nil
}

type relayListenCaptureNet struct {
	listenPacketAddresses []string
	mu                    sync.Mutex
}

func newRelayListenCaptureNet() *relayListenCaptureNet {
	return &relayListenCaptureNet{}
}

func (n *relayListenCaptureNet) ListenPacket(_ string, address string) (net.PacketConn, error) {
	n.mu.Lock()
	n.listenPacketAddresses = append(n.listenPacketAddresses, address)
	n.mu.Unlock()

	udpAddr, err := net.ResolveUDPAddr("udp4", address)
	if err != nil {
		return nil, err
	}

	return newStubPacketConn(udpAddr), nil
}

func (n *relayListenCaptureNet) ListenUDP(string, *net.UDPAddr) (transport.UDPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *relayListenCaptureNet) ListenTCP(string, *net.TCPAddr) (transport.TCPListener, error) {
	return nil, transport.ErrNotSupported
}

func (n *relayListenCaptureNet) Dial(string, string) (net.Conn, error) {
	return nil, transport.ErrNotSupported
}

func (n *relayListenCaptureNet) DialUDP(string, *net.UDPAddr, *net.UDPAddr) (transport.UDPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *relayListenCaptureNet) DialTCP(string, *net.TCPAddr, *net.TCPAddr) (transport.TCPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *relayListenCaptureNet) ResolveIPAddr(network, address string) (*net.IPAddr, error) {
	return net.ResolveIPAddr(network, address)
}

func (n *relayListenCaptureNet) ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	return net.ResolveUDPAddr(network, address)
}

func (n *relayListenCaptureNet) ResolveTCPAddr(network, address string) (*net.TCPAddr, error) {
	return net.ResolveTCPAddr(network, address)
}

func (n *relayListenCaptureNet) Interfaces() ([]*transport.Interface, error) {
	iface0 := transport.NewInterface(net.Interface{Index: 1, MTU: 1500, Name: "eth0", Flags: net.FlagUp})
	iface0.AddAddress(&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)})

	iface1 := transport.NewInterface(net.Interface{Index: 2, MTU: 1500, Name: "wlan0", Flags: net.FlagUp})
	iface1.AddAddress(&net.IPNet{IP: net.IPv4(127, 0, 0, 2), Mask: net.CIDRMask(8, 32)})

	return []*transport.Interface{iface0, iface1}, nil
}

func (n *relayListenCaptureNet) InterfaceByIndex(index int) (*transport.Interface, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Index == index {
			return iface, nil
		}
	}

	return nil, transport.ErrInterfaceNotFound
}

func (n *relayListenCaptureNet) InterfaceByName(name string) (*transport.Interface, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Name == name {
			return iface, nil
		}
	}

	return nil, transport.ErrInterfaceNotFound
}

func (n *relayListenCaptureNet) CreateDialer(*net.Dialer) transport.Dialer {
	return nil
}

func (n *relayListenCaptureNet) CreateListenConfig(*net.ListenConfig) transport.ListenConfig {
	return nil
}

func (n *relayListenCaptureNet) listenAddresses() []string {
	n.mu.Lock()
	defer n.mu.Unlock()

	addrs := make([]string, len(n.listenPacketAddresses))
	copy(addrs, n.listenPacketAddresses)

	return addrs
}

type hostGatherNet struct {
	addr *net.UDPAddr
}

func newHostGatherNet(addr *net.UDPAddr) *hostGatherNet {
	if addr == nil {
		addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	}

	return &hostGatherNet{addr: addr}
}

func (n *hostGatherNet) ListenPacket(string, string) (net.PacketConn, error) {
	return newStubPacketConn(n.addr), nil
}

func (n *hostGatherNet) ListenUDP(network string, laddr *net.UDPAddr) (transport.UDPConn, error) {
	if laddr == nil {
		laddr = n.addr
	}

	return net.ListenUDP(network, laddr)
}

func (n *hostGatherNet) ListenTCP(string, *net.TCPAddr) (transport.TCPListener, error) {
	return nil, transport.ErrNotSupported
}

func (n *hostGatherNet) Dial(string, string) (net.Conn, error) {
	return nil, transport.ErrNotSupported
}

func (n *hostGatherNet) DialUDP(string, *net.UDPAddr, *net.UDPAddr) (transport.UDPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *hostGatherNet) DialTCP(string, *net.TCPAddr, *net.TCPAddr) (transport.TCPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *hostGatherNet) ResolveIPAddr(network, address string) (*net.IPAddr, error) {
	return net.ResolveIPAddr(network, address)
}

func (n *hostGatherNet) ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	return net.ResolveUDPAddr(network, address)
}

func (n *hostGatherNet) ResolveTCPAddr(network, address string) (*net.TCPAddr, error) {
	return net.ResolveTCPAddr(network, address)
}

func (n *hostGatherNet) Interfaces() ([]*transport.Interface, error) {
	iface := transport.NewInterface(net.Interface{Index: 1, MTU: 1500, Name: "hosttest0", Flags: net.FlagUp})
	iface.AddAddress(&net.IPNet{IP: n.addr.IP, Mask: net.CIDRMask(24, 32)})

	return []*transport.Interface{iface}, nil
}

func (n *hostGatherNet) InterfaceByIndex(index int) (*transport.Interface, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Index == index {
			return iface, nil
		}
	}

	return nil, transport.ErrInterfaceNotFound
}

func (n *hostGatherNet) InterfaceByName(name string) (*transport.Interface, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Name == name {
			return iface, nil
		}
	}

	return nil, transport.ErrInterfaceNotFound
}

func (n *hostGatherNet) CreateDialer(*net.Dialer) transport.Dialer {
	return nil
}

func (n *hostGatherNet) CreateListenConfig(*net.ListenConfig) transport.ListenConfig {
	return nil
}

type srflxListenCaptureNet struct {
	listenCalls []*net.UDPAddr
	mu          sync.Mutex
}

func newSrflxListenCaptureNet() *srflxListenCaptureNet {
	return &srflxListenCaptureNet{}
}

func (n *srflxListenCaptureNet) ListenPacket(string, string) (net.PacketConn, error) {
	return newStubPacketConn(&net.UDPAddr{IP: net.IPv4zero, Port: 0}), nil
}

func (n *srflxListenCaptureNet) ListenUDP(network string, laddr *net.UDPAddr) (transport.UDPConn, error) {
	n.mu.Lock()
	if laddr != nil {
		n.listenCalls = append(n.listenCalls, &net.UDPAddr{IP: append(net.IP{}, laddr.IP...), Port: laddr.Port, Zone: laddr.Zone})
	} else {
		n.listenCalls = append(n.listenCalls, nil)
	}
	n.mu.Unlock()

	return net.ListenUDP(network, &net.UDPAddr{IP: net.IPv4zero, Port: 0})
}

func (n *srflxListenCaptureNet) ListenTCP(string, *net.TCPAddr) (transport.TCPListener, error) {
	return nil, transport.ErrNotSupported
}

func (n *srflxListenCaptureNet) Dial(string, string) (net.Conn, error) {
	return nil, transport.ErrNotSupported
}

func (n *srflxListenCaptureNet) DialUDP(string, *net.UDPAddr, *net.UDPAddr) (transport.UDPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *srflxListenCaptureNet) DialTCP(string, *net.TCPAddr, *net.TCPAddr) (transport.TCPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *srflxListenCaptureNet) ResolveIPAddr(network, address string) (*net.IPAddr, error) {
	return net.ResolveIPAddr(network, address)
}

func (n *srflxListenCaptureNet) ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	return net.ResolveUDPAddr(network, address)
}

func (n *srflxListenCaptureNet) ResolveTCPAddr(network, address string) (*net.TCPAddr, error) {
	return net.ResolveTCPAddr(network, address)
}

func (n *srflxListenCaptureNet) Interfaces() ([]*transport.Interface, error) {
	iface0 := transport.NewInterface(net.Interface{Index: 1, MTU: 1500, Name: "eth0", Flags: net.FlagUp})
	iface0.AddAddress(&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)})

	iface1 := transport.NewInterface(net.Interface{Index: 2, MTU: 1500, Name: "wlan0", Flags: net.FlagUp})
	iface1.AddAddress(&net.IPNet{IP: net.IPv4(127, 0, 0, 2), Mask: net.CIDRMask(8, 32)})

	return []*transport.Interface{iface0, iface1}, nil
}

func (n *srflxListenCaptureNet) InterfaceByIndex(index int) (*transport.Interface, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Index == index {
			return iface, nil
		}
	}

	return nil, transport.ErrInterfaceNotFound
}

func (n *srflxListenCaptureNet) InterfaceByName(name string) (*transport.Interface, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Name == name {
			return iface, nil
		}
	}

	return nil, transport.ErrInterfaceNotFound
}

func (n *srflxListenCaptureNet) CreateDialer(*net.Dialer) transport.Dialer {
	return nil
}

func (n *srflxListenCaptureNet) CreateListenConfig(*net.ListenConfig) transport.ListenConfig {
	return nil
}

func (n *srflxListenCaptureNet) listenCallIPs() []string {
	n.mu.Lock()
	defer n.mu.Unlock()

	ipStrings := make([]string, 0, len(n.listenCalls))
	for _, addr := range n.listenCalls {
		if addr == nil || addr.IP == nil {
			ipStrings = append(ipStrings, "")

			continue
		}
		ipStrings = append(ipStrings, addr.IP.String())
	}

	return ipStrings
}

type errorPacketConn struct {
	addr   net.Addr
	closed bool
}

type testTCPPacketConn struct {
	addr *net.TCPAddr
}

func (c *testTCPPacketConn) ReadFrom([]byte) (int, net.Addr, error)    { return 0, c.addr, io.EOF }
func (c *testTCPPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *testTCPPacketConn) Close() error                              { return nil }
func (c *testTCPPacketConn) LocalAddr() net.Addr                       { return c.addr }
func (c *testTCPPacketConn) SetDeadline(time.Time) error               { return nil }
func (c *testTCPPacketConn) SetReadDeadline(time.Time) error           { return nil }
func (c *testTCPPacketConn) SetWriteDeadline(time.Time) error          { return nil }

type boundTCPMux struct {
	localAddr net.Addr
}

func (m *boundTCPMux) Close() error { return nil }

func (m *boundTCPMux) GetConnByUfrag(_ string, _ bool, local net.IP) (net.PacketConn, error) {
	return &testTCPPacketConn{addr: &net.TCPAddr{IP: local, Port: 12345}}, nil
}

func (m *boundTCPMux) RemoveConnByUfrag(string) {}

func (m *boundTCPMux) LocalAddr() net.Addr {
	if m.localAddr != nil {
		return m.localAddr
	}

	return &net.TCPAddr{}
}

func (c *errorPacketConn) ReadFrom(_ []byte) (int, net.Addr, error) {
	return 0, c.addr, io.EOF
}

func (c *errorPacketConn) WriteTo(_ []byte, _ net.Addr) (int, error) {
	return 0, errors.New("write failure")
}

func (c *errorPacketConn) Close() error {
	c.closed = true

	return nil
}

func (c *errorPacketConn) LocalAddr() net.Addr              { return c.addr }
func (c *errorPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *errorPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *errorPacketConn) SetWriteDeadline(time.Time) error { return nil }

type errorTurnNet struct {
	pc net.PacketConn
}

func (n *errorTurnNet) ListenPacket(string, string) (net.PacketConn, error) { return n.pc, nil }
func (n *errorTurnNet) ListenUDP(string, *net.UDPAddr) (transport.UDPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *errorTurnNet) ListenTCP(string, *net.TCPAddr) (transport.TCPListener, error) {
	return nil, transport.ErrNotSupported
}

func (n *errorTurnNet) Dial(string, string) (net.Conn, error) { return nil, transport.ErrNotSupported }

func (n *errorTurnNet) DialUDP(string, *net.UDPAddr, *net.UDPAddr) (transport.UDPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *errorTurnNet) DialTCP(string, *net.TCPAddr, *net.TCPAddr) (transport.TCPConn, error) {
	return nil, transport.ErrNotSupported
}

func (n *errorTurnNet) ResolveIPAddr(network, address string) (*net.IPAddr, error) {
	return net.ResolveIPAddr(network, address)
}

func (n *errorTurnNet) ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	return net.ResolveUDPAddr(network, address)
}

func (n *errorTurnNet) ResolveTCPAddr(network, address string) (*net.TCPAddr, error) {
	return net.ResolveTCPAddr(network, address)
}

func (n *errorTurnNet) Interfaces() ([]*transport.Interface, error) {
	iface := transport.NewInterface(net.Interface{Index: 1, MTU: 1500, Name: "errturn0", Flags: net.FlagUp})
	iface.AddAddress(&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)})

	return []*transport.Interface{iface}, nil
}

func (n *errorTurnNet) InterfaceByIndex(index int) (*transport.Interface, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, iface := range ifaces {
		if iface.Index == index {
			return iface, nil
		}
	}

	return nil, transport.ErrInterfaceNotFound
}

func (n *errorTurnNet) InterfaceByName(name string) (*transport.Interface, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, iface := range ifaces {
		if iface.Name == name {
			return iface, nil
		}
	}

	return nil, transport.ErrInterfaceNotFound
}

func (n *errorTurnNet) CreateDialer(*net.Dialer) transport.Dialer { return nil }

func (n *errorTurnNet) CreateListenConfig(*net.ListenConfig) transport.ListenConfig { return nil }

type stubTurnClient struct {
	listenCalled   bool
	allocateCalled bool
	closeCalled    bool
	cfgConn        net.PacketConn
	relayConn      net.PacketConn
}

func (s *stubTurnClient) Listen() error {
	s.listenCalled = true

	return nil
}

func (s *stubTurnClient) AllocateWithContext(context.Context) (net.PacketConn, error) {
	s.allocateCalled = true
	if s.relayConn == nil {
		s.relayConn = newStubPacketConn(&net.UDPAddr{IP: net.IP{203, 0, 113, 5}, Port: 5000})
	}

	return s.relayConn, nil
}

func (s *stubTurnClient) Close() {
	s.closeCalled = true
}

func TestGatherCandidatesRelayCallsAddRelayCandidates(t *testing.T) {
	defer test.CheckRoutines(t)()

	stubClient := &stubTurnClient{}
	locConn := newStubPacketConn(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 50000})
	stubClient.relayConn = locConn
	agentGatherOptions := []GatherOption{
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
		WithTURNTransportProtocols([]NetworkType{NetworkTypeUDP4}),
		WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
		WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeTURN, Host: "127.0.0.1", Port: 3478, Username: "username", Password: "password", Proto: stun.ProtoTypeUDP}}),
	}
	agent, err := NewAgent(
		WithNet(newRelayGatherNet(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 50000})),
		WithAddressRewriteRules(AddressRewriteRule{External: []string{"198.51.100.77"}, Local: "10.0.0.1", Iface: "relaytest0", AsCandidateType: CandidateTypeRelay, Mode: AddressRewriteReplace}),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
	)
	require.NoError(t, err)

	defer func() {
		require.NoError(t, agent.Close())
	}()

	agent.turnClientFactory = func(cfg *turn.ClientConfig) (turnClient, error) {
		stubClient.cfgConn = cfg.Conn

		return stubClient, nil
	}

	candCh := make(chan Candidate, 1)
	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c != nil && c.Type() == CandidateTypeRelay {
			candCh <- c
		}
	}))

	agent.gatherCandidatesRelay(context.Background(), mustGatherConfigForAgent(t, agent, agentGatherOptions...), agent.gatherGeneration)

	var cand Candidate
	select {
	case cand = <-candCh:
	case <-time.After(2 * time.Second):
		assert.Fail(t, "expected relay candidate")
	}

	require.Equal(t, CandidateTypeRelay, cand.Type())
	assert.Equal(t, "198.51.100.77", cand.Address())

	assert.True(t, stubClient.listenCalled)
	assert.True(t, stubClient.allocateCalled)

	relay, ok := cand.(*CandidateRelay)
	require.True(t, ok)
	require.NoError(t, relay.close())
	assert.True(t, stubClient.closeCalled)
	assert.True(t, locConn.closed)
}

func TestGatherCandidatesRelayRespectsInterfaceFilter(t *testing.T) {
	defer test.CheckRoutines(t)()

	netCapture := newRelayListenCaptureNet()
	stubClient := &stubTurnClient{}
	agentGatherOptions := []GatherOption{
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
		WithTURNTransportProtocols([]NetworkType{NetworkTypeUDP4}),
		WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
		WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeTURN, Host: "127.0.0.1", Port: 3478, Username: "username", Password: "password", Proto: stun.ProtoTypeUDP}}),
	}
	agent, err := NewAgent(
		WithNet(netCapture),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
		WithInterfaceFilter(func(iface string) bool {
			return iface == "eth0"
		}),
		WithIncludeLoopback(),
	)
	require.NoError(t, err)

	defer func() {
		require.NoError(t, agent.Close())
	}()

	agent.turnClientFactory = func(cfg *turn.ClientConfig) (turnClient, error) {
		stubClient.cfgConn = cfg.Conn

		return stubClient, nil
	}

	require.NoError(t, agent.OnCandidate(func(Candidate) {}))

	agent.gatherCandidatesRelay(context.Background(), mustGatherConfigForAgent(t, agent, agentGatherOptions...), agent.gatherGeneration)

	listenAddrs := netCapture.listenAddresses()
	require.NotEmpty(t, listenAddrs)
	for _, addr := range listenAddrs {
		require.Equal(t, "127.0.0.1:0", addr)
	}
}

func TestGatherCandidatesRelayRespectsNetworkTypeAndTransport(t *testing.T) {
	defer test.CheckRoutines(t)()

	for _, transportType := range []NetworkType{NetworkTypeUDP4, NetworkTypeUDP6} {
		for _, relayType := range []NetworkType{NetworkTypeUDP4, NetworkTypeUDP6} {
			for _, candidateNetworks := range [][]NetworkType{nil, {NetworkTypeUDP4}, {NetworkTypeUDP6}} {
				name := fmt.Sprintf("transport=%s/relay=%s/candidates=%v", transportType, relayType, candidateNetworks)
				t.Run(name, func(t *testing.T) {
					transportIP := net.ParseIP("127.0.0.1")
					if transportType.IsIPv6() {
						transportIP = net.ParseIP("::1")
					}
					relayIP := net.ParseIP("192.0.2.1")
					if relayType.IsIPv6() {
						relayIP = net.ParseIP("2001:db8::1")
					}
					relayConn := newStubPacketConn(&net.UDPAddr{IP: relayIP, Port: 6000})
					client := &stubTurnClient{relayConn: relayConn}
					turnNet := newRelayGatherNet(&net.UDPAddr{IP: transportIP, Port: 50000})
					serverAddr := net.JoinHostPort(transportIP.String(), "3478")
					turnNet.resolveUDPAddr = func(network, address string) (*net.UDPAddr, error) {
						assert.Equal(t, transportType.String(), network)
						assert.Equal(t, "turn.test:3478", address)

						return net.ResolveUDPAddr(network, serverAddr)
					}
					agentGatherOptions := []GatherOption{
						WithNetworkTypes(candidateNetworks),
						WithTURNTransportProtocols([]NetworkType{transportType}),
						WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
						WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeTURN, Host: "turn.test", Port: 3478, Username: "username", Password: "password", Proto: stun.ProtoTypeUDP}}),
					}
					agent, err := NewAgent(
						WithNet(turnNet),
						WithMulticastDNSMode(MulticastDNSModeDisabled),
					)
					require.NoError(t, err)

					defer func() { require.NoError(t, agent.Close()) }()
					agent.turnClientFactory = func(cfg *turn.ClientConfig) (turnClient, error) {
						assert.Equal(t, serverAddr, cfg.TURNServerAddr)
						assert.Same(t, turnNet, cfg.Net)
						// Only a single candidate family pins the family of the allocation.
						var wantFamily turn.RequestedAddressFamily
						switch {
						case slices.Equal(candidateNetworks, []NetworkType{NetworkTypeUDP4}):
							wantFamily = turn.RequestedAddressFamilyIPv4
						case slices.Equal(candidateNetworks, []NetworkType{NetworkTypeUDP6}):
							wantFamily = turn.RequestedAddressFamilyIPv6
						}
						assert.Equal(t, wantFamily, cfg.RequestedAddressFamily)
						client.cfgConn = cfg.Conn

						return client, nil
					}
					require.NoError(t, agent.OnCandidate(func(Candidate) {}))
					agent.gatherCandidatesRelay(context.Background(), mustGatherConfigForAgent(t, agent, agentGatherOptions...), agent.gatherGeneration)
					require.True(t, client.allocateCalled, "TURN transport must remain independent of candidate family")
					candidates, err := agent.GetLocalCandidates()
					require.NoError(t, err)
					if len(candidateNetworks) == 0 || candidateNetworks[0] == relayType {
						require.Len(t, candidates, 1)
						require.Equal(t, relayType, candidates[0].NetworkType())
						extension, ok := candidates[0].GetExtension("raddr")
						require.True(t, ok)
						require.Equal(t, transportIP.String(), extension.Value)
						require.False(t, client.closeCalled)
					} else {
						require.Empty(t, candidates)
						require.True(t, client.closeCalled)
						require.True(t, relayConn.closed)
						controlConn, ok := client.cfgConn.(*stubPacketConn)
						require.True(t, ok)
						require.True(t, controlConn.closed)
					}
				})
			}
		}
	}

	t.Run("skips TCP transport URL when TURN transport protocols allow only UDP", func(t *testing.T) {
		stubClient := &stubTurnClient{}
		agentGatherOptions := []GatherOption{
			WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
			WithTURNTransportProtocols([]NetworkType{NetworkTypeUDP4}),
			WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
			WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeTURN, Host: "127.0.0.1", Port: 3478, Username: "username", Password: "password", Proto: stun.ProtoTypeTCP}}),
		}
		agent, err := NewAgent(
			WithNet(newRelayGatherNet(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 3), Port: 50000})),
			WithMulticastDNSMode(MulticastDNSModeDisabled),
		)
		require.NoError(t, err)

		defer func() {
			require.NoError(t, agent.Close())
		}()

		factoryCalls := 0
		agent.turnClientFactory = func(cfg *turn.ClientConfig) (turnClient, error) {
			factoryCalls++
			stubClient.cfgConn = cfg.Conn

			return stubClient, nil
		}

		candidateCh := make(chan Candidate, 1)
		require.NoError(t, agent.OnCandidate(func(c Candidate) {
			if c != nil {
				candidateCh <- c
			}
		}))

		agent.gatherCandidatesRelay(context.Background(), mustGatherConfigForAgent(t, agent, agentGatherOptions...), agent.gatherGeneration)

		select {
		case <-candidateCh:
			assert.Fail(t, "unexpected relay candidate for TCP TURN URL with UDP-only network types")
		case <-time.After(200 * time.Millisecond):
		}

		require.Equal(t, 0, factoryCalls)
	})
}

func TestGatherCandidatesRelayDefaultClientError(t *testing.T) {
	defer test.CheckRoutines(t)()

	errConn := &errorPacketConn{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}}
	agentGatherOptions := []GatherOption{
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
		WithTURNTransportProtocols([]NetworkType{NetworkTypeUDP4}),
		WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
		WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeTURN, Proto: stun.ProtoTypeUDP, Host: "127.0.0.1", Port: 3478, Username: "user", Password: "pass"}}),
	}
	agent, err := NewAgent(
		WithNet(&errorTurnNet{pc: errConn}),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
	)
	require.NoError(t, err)

	defer func() {
		require.NoError(t, agent.Close())
	}()

	candidateCh := make(chan struct{}, 1)
	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c != nil {
			candidateCh <- struct{}{}
		}
	}))

	agent.gatherCandidatesRelay(context.Background(), mustGatherConfigForAgent(t, agent, agentGatherOptions...), agent.gatherGeneration)

	select {
	case <-candidateCh:
		assert.Fail(t, "unexpected candidate when TURN client fails")
	case <-time.After(200 * time.Millisecond):
	}

	assert.True(t, errConn.closed, "expected packet conn to be closed on TURN client failure")
}

func TestCloseConnLog(t *testing.T) {
	a, err := NewAgent()
	require.NoError(t, err)
	defer func() {
		require.NoError(t, a.Close())
	}()

	closeConnAndLog(nil, a.log, "normal nil")

	var nc *net.UDPConn
	closeConnAndLog(nc, a.log, "nil ptr")
}

type mockProxy struct {
	proxyWasDialed func()
}

type mockConn struct{}

func (m *mockConn) Read([]byte) (n int, err error)   { return 0, io.EOF }
func (m *mockConn) Write([]byte) (int, error)        { return 0, io.EOF }
func (m *mockConn) Close() error                     { return io.EOF }
func (m *mockConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (m *mockConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (m *mockConn) SetDeadline(time.Time) error      { return io.EOF }
func (m *mockConn) SetReadDeadline(time.Time) error  { return io.EOF }
func (m *mockConn) SetWriteDeadline(time.Time) error { return io.EOF }

type relayTCPProxyDialer struct {
	localAddr *net.TCPAddr
}

func (d *relayTCPProxyDialer) Dial(string, string) (net.Conn, error) {
	return &relayTCPProxyConn{localAddr: d.localAddr}, nil
}

type relayTCPProxyConn struct {
	localAddr *net.TCPAddr
}

func (c *relayTCPProxyConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *relayTCPProxyConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *relayTCPProxyConn) Close() error                     { return nil }
func (c *relayTCPProxyConn) LocalAddr() net.Addr              { return c.localAddr }
func (c *relayTCPProxyConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *relayTCPProxyConn) SetDeadline(time.Time) error      { return nil }
func (c *relayTCPProxyConn) SetReadDeadline(time.Time) error  { return nil }
func (c *relayTCPProxyConn) SetWriteDeadline(time.Time) error { return nil }

func (m *mockProxy) Dial(string, string) (net.Conn, error) {
	m.proxyWasDialed()

	return &mockConn{}, nil
}

func TestTURNProxyDialer(t *testing.T) {
	defer test.CheckRoutines(t)()

	defer test.TimeOut(time.Second * 30).Stop()

	proxyWasDialed, proxyWasDialedFunc := context.WithCancel(context.Background())
	proxy.RegisterDialerType("tcp", func(*url.URL, proxy.Dialer) (proxy.Dialer, error) {
		return &mockProxy{proxyWasDialedFunc}, nil
	})

	tcpProxyURI, err := url.Parse("tcp://fakeproxy:3128")
	require.NoError(t, err)

	proxyDialer, err := proxy.FromURL(tcpProxyURI, proxy.Direct)
	require.NoError(t, err)
	agentGatherOptions := []GatherOption{
		WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
		WithNetworkTypes(supportedNetworkTypes()),
		WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeTURN, Host: localhostIPStr, Username: "username", Password: "password", Proto: stun.ProtoTypeTCP, Port: 5000}}),
	}
	agent, err := NewAgent(
		WithProxyDialer(proxyDialer),
	)
	require.NoError(t, err)

	defer func() {
		require.NoError(t, agent.Close())
	}()

	candidateGatherFinish, candidateGatherFinishFunc := context.WithCancel(context.Background())
	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c == nil {
			candidateGatherFinishFunc()
		}
	}))

	require.NoError(t, agent.Gather(agentGatherOptions...))
	<-candidateGatherFinish.Done()
	<-proxyWasDialed.Done()
}

func TestGatherCandidatesRelayTURNOverTCPProducesUDPRelayCandidate(t *testing.T) {
	defer test.CheckRoutines(t)()

	stubClient := &stubTurnClient{}
	stubClient.relayConn = newStubPacketConn(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 6000})
	agentGatherOptions := []GatherOption{
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4, NetworkTypeTCP4}),
		WithTURNTransportProtocols([]NetworkType{NetworkTypeTCP4}),
		WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
		WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeTURN, Host: "example.com", Port: 3478, Username: "username", Password: "password", Proto: stun.ProtoTypeTCP}}),
	}
	agent, err := NewAgent(
		WithNet(newRelayGatherNet(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 50000})),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
	)
	require.NoError(t, err)

	defer func() {
		require.NoError(t, agent.Close())
	}()

	agent.proxyDialer = &relayTCPProxyDialer{localAddr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 55000}}
	agent.turnClientFactory = func(cfg *turn.ClientConfig) (turnClient, error) {
		stubClient.cfgConn = cfg.Conn

		return stubClient, nil
	}

	relayCandidateCh := make(chan *CandidateRelay, 1)
	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c == nil || c.Type() != CandidateTypeRelay {
			return
		}

		relay, ok := c.(*CandidateRelay)
		require.True(t, ok)

		select {
		case relayCandidateCh <- relay:
		default:
		}
	}))

	agent.gatherCandidatesRelay(context.Background(), mustGatherConfigForAgent(t, agent, agentGatherOptions...), agent.gatherGeneration)

	select {
	case relay := <-relayCandidateCh:
		require.Equal(t, NetworkTypeUDP4, relay.NetworkType())
		require.Equal(t, tcp, relay.RelayProtocol())
	case <-time.After(time.Second):
		require.FailNow(t, "expected relay candidate for TURN over TCP")
	}
}

func TestGatherCandidatesRelayProxySkipsTURNResolution(t *testing.T) {
	defer test.CheckRoutines(t)()

	turnNet := &unresolvableRelayGatherNet{relayGatherNet: newRelayGatherNet(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 50000})}
	agentGatherOptions := []GatherOption{
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4, NetworkTypeTCP4}),
		WithTURNTransportProtocols([]NetworkType{NetworkTypeTCP4}),
		WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
		WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeTURN, Host: "unresolvable.invalid", Port: 3478, Username: "username", Password: "password", Proto: stun.ProtoTypeTCP}}),
	}
	agent, err := NewAgent(
		WithNet(turnNet),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
	)
	require.NoError(t, err)

	defer func() { require.NoError(t, agent.Close()) }()

	agent.proxyDialer = &relayTCPProxyDialer{localAddr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 55000}}
	clientConfig := make(chan *turn.ClientConfig, 1)
	agent.turnClientFactory = func(cfg *turn.ClientConfig) (turnClient, error) {
		clientConfig <- cfg

		return nil, errors.New("stop after capturing config")
	}

	agent.gatherCandidatesRelay(context.Background(), mustGatherConfigForAgent(t, agent, agentGatherOptions...), agent.gatherGeneration)

	var config *turn.ClientConfig
	select {
	case config = <-clientConfig:
	case <-time.After(time.Second):
		require.FailNow(t, "TURN client was not created")
	}
	require.Empty(t, config.TURNServerAddr)
	require.Same(t, turnNet, config.Net)
	require.Zero(t, turnNet.resolveUDPCalls.Load())
}

func TestGatherCandidatesLocalUDPMux(t *testing.T) {
	t.Run("requires mux", func(t *testing.T) {
		agent, err := NewAgent()
		require.NoError(t, err)
		defer func() {
			require.NoError(t, agent.Close())
		}()

		err = agent.gatherCandidatesLocalUDPMux(context.Background(), mustGatherConfigForAgent(t, agent), agent.gatherGeneration)
		require.ErrorIs(t, err, errUDPMuxDisabled)
	})

	t.Run("creates host candidates from mux addresses", func(t *testing.T) {
		listenAddr := &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 4789}
		udpMux := newMockUDPMux([]net.Addr{listenAddr})

		agent, err := NewAgent(WithUDPMux(udpMux), WithIncludeLoopback())
		require.NoError(t, err)
		defer func() {
			require.NoError(t, agent.Close())
		}()

		require.NoError(t, agent.OnCandidate(func(Candidate) {}))

		err = agent.gatherCandidatesLocalUDPMux(context.Background(), mustGatherConfigForAgent(t, agent), agent.gatherGeneration)
		require.NoError(t, err)

		candidates, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		require.NotEmpty(t, candidates)

		host, ok := candidates[0].(*CandidateHost)
		require.True(t, ok, "expected host candidate")
		require.Equal(t, listenAddr.IP.String(), host.Address())
		require.Equal(t, listenAddr.Port, host.Port())
		require.Equal(t, 1, udpMux.connCount(), "expected mux to provide a single connection")
	})
}

func TestGatherCandidatesSrflxUDPMux(t *testing.T) {
	stunURI := &stun.URI{Scheme: stun.SchemeTypeSTUN, Host: "127.0.0.1", Port: 3478}
	relatedAddr := &net.UDPAddr{IP: net.IP{10, 0, 0, 1}, Port: 49000}
	srflxAddr := &stun.XORMappedAddress{IP: net.IP{203, 0, 113, 5}, Port: 50000}

	udpMuxSrflx := newMockUniversalUDPMux([]net.Addr{relatedAddr}, srflxAddr)
	agent, err := NewAgent(WithUDPMuxSrflx(udpMuxSrflx))
	require.NoError(t, err)
	defer func() {
		require.NoError(t, agent.Close())
	}()

	require.NoError(t, agent.OnCandidate(func(Candidate) {}))

	agent.gatherCandidatesSrflxUDPMux(context.Background(), []*stun.URI{stunURI}, []NetworkType{NetworkTypeUDP4}, agent.gatherGeneration, agent.localUfrag)

	candidates, err := agent.GetLocalCandidates()
	require.NoError(t, err)
	require.Len(t, candidates, 1)

	srflx, ok := candidates[0].(*CandidateServerReflexive)
	require.True(t, ok, "expected server reflexive candidate")
	require.Equal(t, srflxAddr.IP.String(), srflx.Address())
	require.Equal(t, srflxAddr.Port, srflx.Port())
	address, ok := srflx.GetExtension("raddr")
	require.True(t, ok)
	require.Equal(t, relatedAddr.IP.String(), address.Value)
	port, ok := srflx.GetExtension("rport")
	require.True(t, ok)
	require.Equal(t, strconv.Itoa(relatedAddr.Port), port.Value)
	require.Equal(t, 1, udpMuxSrflx.connCount(), "expected mux to be asked for one connection")
}

func TestGatherCandidatesSrflxRespectsInterfaceFilter(t *testing.T) {
	netCapture := newSrflxListenCaptureNet()
	agentGatherOptions := []GatherOption{
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
		WithCandidateTypes([]CandidateType{CandidateTypeServerReflexive}),
		WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeSTUN, Host: localhostIPStr, Port: 9}}),
	}
	agent, err := NewAgent(
		WithNet(netCapture),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
		WithInterfaceFilter(func(iface string) bool {
			return iface == "eth0"
		}),
		WithIncludeLoopback(),
		WithSTUNGatherTimeout(5*time.Millisecond),
	)

	require.NoError(t, err)

	defer func() {
		require.NoError(t, agent.Close())
	}()

	require.NoError(t, agent.OnCandidate(func(Candidate) {}))

	agent.gatherCandidatesSrflx(context.Background(), mustGatherConfigForAgent(t, agent, agentGatherOptions...), agent.gatherGeneration)

	listenIPs := netCapture.listenCallIPs()
	require.NotEmpty(t, listenIPs)
	for _, ip := range listenIPs {
		require.Equal(t, "127.0.0.1", ip)
	}
}

func TestGatherCandidatesSrflxUDPMuxRespectsURLTransport(t *testing.T) {
	relatedAddr := &net.UDPAddr{IP: net.IP{10, 0, 0, 1}, Port: 49001}
	srflxAddr := &stun.XORMappedAddress{IP: net.IP{203, 0, 113, 6}, Port: 50001}

	udpMuxSrflx := newMockUniversalUDPMux([]net.Addr{relatedAddr}, srflxAddr)
	agent, err := NewAgent(WithUDPMuxSrflx(udpMuxSrflx))

	require.NoError(t, err)
	defer func() {
		require.NoError(t, agent.Close())
	}()

	require.NoError(t, agent.OnCandidate(func(Candidate) {}))

	agent.gatherCandidatesSrflxUDPMux(context.Background(), []*stun.URI{
		{Scheme: stun.SchemeTypeSTUN, Proto: stun.ProtoTypeTCP, Host: "127.0.0.1", Port: 3478},
		{Scheme: stun.SchemeTypeSTUN, Proto: stun.ProtoTypeUDP, Host: "127.0.0.1", Port: 3478},
	}, []NetworkType{NetworkTypeUDP4}, agent.gatherGeneration, agent.localUfrag)

	candidates, err := agent.GetLocalCandidates()
	require.NoError(t, err)
	require.Len(t, candidates, 1)
	require.Equal(t, 1, udpMuxSrflx.connCount(), "expected only UDP transport URL to be used")
}

func TestMultiUDPMuxUsage(t *testing.T) {
	defer test.CheckRoutines(t)()

	defer test.TimeOut(time.Second * 30).Stop()

	var expectedPorts []int
	var udpMuxInstances []UDPMux
	for i := range 3 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
		require.NoError(t, err)
		defer func() {
			_ = conn.Close()
		}()

		expectedPorts = append(expectedPorts, portFromAddr(t, conn.LocalAddr()))
		muxDefault, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: conn})
		require.NoError(t, err)
		udpMuxInstances = append(udpMuxInstances, muxDefault)
		idx := i
		defer func() {
			_ = udpMuxInstances[idx].Close()
		}()
	}
	agentGatherOptions := []GatherOption{WithNetworkTypes([]NetworkType{NetworkTypeUDP4, NetworkTypeUDP6}), WithCandidateTypes([]CandidateType{CandidateTypeHost})}
	multiMux, err := NewMultiUDPMuxDefault(udpMuxInstances...)
	require.NoError(t, err)
	agent, err := NewAgent(WithUDPMux(multiMux))
	require.NoError(t, err)
	defer func() {
		require.NoError(t, agent.Close())
	}()

	candidateCh := make(chan Candidate)
	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c == nil {
			close(candidateCh)

			return
		}
		candidateCh <- c
	}))
	require.NoError(t, agent.Gather(agentGatherOptions...))

	portFound := make(map[int]bool)
	for c := range candidateCh {
		portFound[c.Port()] = true
		require.True(t, c.NetworkType().IsUDP(), "All candidates should be UDP")
	}
	require.Len(t, portFound, len(expectedPorts))
	for _, port := range expectedPorts {
		require.True(t, portFound[port], "There should be a candidate for each UDP mux port")
	}
}

func TestAddRelayCandidatesWithRewrite(t *testing.T) {
	appendRule := AddressRewriteRule{External: []string{"203.0.113.77"}, Local: "198.51.100.77", AsCandidateType: CandidateTypeRelay, Mode: AddressRewriteAppend}
	for _, testCase := range []struct {
		name            string
		networks        []NetworkType
		rule            AddressRewriteRule
		expected        []string
		immediateCloses int
	}{
		{name: "default families keep both aliases", rule: appendRule, expected: []string{"2001:db8::1", "203.0.113.77"}},
		{name: "IPv4 keeps mapped alias", networks: []NetworkType{NetworkTypeUDP4}, rule: appendRule, expected: []string{"203.0.113.77"}},
		{name: "IPv6 keeps original alias", networks: []NetworkType{NetworkTypeUDP6}, rule: appendRule, expected: []string{"2001:db8::1"}},
		{name: "FQDN relay", networks: []NetworkType{NetworkTypeUDP6}, rule: AddressRewriteRule{External: []string{"relay.example"}, AsCandidateType: CandidateTypeRelay, Mode: AddressRewriteReplace}, expected: []string{"relay.example"}},
		{name: "rule filter removes all replacements", networks: []NetworkType{NetworkTypeUDP4}, rule: AddressRewriteRule{External: []string{"2001:db8::77"}, AsCandidateType: CandidateTypeRelay, Mode: AddressRewriteReplace, Networks: []NetworkType{NetworkTypeUDP4}}, immediateCloses: 1},
		{name: "candidate family removes all replacements", networks: []NetworkType{NetworkTypeUDP6}, rule: AddressRewriteRule{External: []string{"203.0.113.77"}, AsCandidateType: CandidateTypeRelay, Mode: AddressRewriteReplace}, immediateCloses: 1},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			defer test.CheckRoutines(t)()
			agentGatherOptions := []GatherOption{WithNetworkTypes(testCase.networks)}
			agent, err := NewAgent(WithNet(newHostGatherNet(nil)), WithMulticastDNSMode(MulticastDNSModeDisabled), WithAddressRewriteRules(testCase.rule))
			require.NoError(t, err)
			defer func() { require.NoError(t, agent.Close()) }()
			require.NoError(t, agent.OnCandidate(func(Candidate) {}))

			var allocationCloses, transportCloses int
			agent.addRelayCandidates(t.Context(), agent.gatherGeneration, mustGatherConfig(t, agentGatherOptions...).networkTypes, relayEndpoint{
				network: udp, address: net.ParseIP("2001:db8::1"), port: 3478, relAddr: "198.51.100.77", relPort: 50000, conn: newStubPacketConn(nil),
				closeConn: func() { allocationCloses++ },
				onClose: func() error {
					transportCloses++

					return nil
				},
			})
			candidates, err := agent.GetLocalCandidates()
			require.NoError(t, err)
			addresses := make([]string, 0, len(candidates))
			for _, candidate := range candidates {
				addresses = append(addresses, candidate.Address())
				copied, copyErr := candidate.copy()
				require.NoError(t, copyErr)
				require.Equal(t, candidate.Marshal(), copied.Marshal())
			}
			require.ElementsMatch(t, testCase.expected, addresses)
			require.Equal(t, testCase.immediateCloses, allocationCloses)
			require.Equal(t, testCase.immediateCloses, transportCloses)
			require.NoError(t, agent.Close())
			require.Equal(t, testCase.immediateCloses, allocationCloses)
			require.Equal(t, 1, transportCloses, "TURN cleanup belongs to the first retained alias, or runs immediately when none remain")
		})
	}
}

func TestAddRelayCandidatesWithRewriteDuplicateFirstKeepsLaterAliasWritable(t *testing.T) {
	defer test.CheckRoutines(t)()

	appendRule := AddressRewriteRule{
		External:        []string{"203.0.113.77"},
		Local:           "198.51.100.77",
		AsCandidateType: CandidateTypeRelay,
		Mode:            AddressRewriteAppend,
	}
	agent, err := NewAgent(
		WithNet(newHostGatherNet(nil)),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
		WithAddressRewriteRules(appendRule),
	)
	require.NoError(t, err)
	defer func() { require.NoError(t, agent.Close()) }()
	require.NoError(t, agent.OnCandidate(func(Candidate) {}))

	originalConn := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 3478})
	var originalControlCloses atomic.Int32
	originalCand, err := NewCandidateRelay(&CandidateRelayConfig{
		Network:   udp,
		Component: ComponentRTP,
		Address:   "2001:db8::1",
		Port:      3478,
		OnClose: func() error {
			originalControlCloses.Add(1)

			return nil
		},
	})
	require.NoError(t, err)
	gen := agent.gatherGeneration
	require.NoError(t, agent.addCandidate(t.Context(), originalCand, originalConn, &gen, false))

	newConn := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 3478})
	var newAllocCloses, newControlCloses atomic.Int32
	agent.addRelayCandidates(t.Context(), gen, mustGatherConfig(t).networkTypes, relayEndpoint{
		network: udp,
		address: net.ParseIP("2001:db8::1"),
		port:    3478,
		relAddr: "198.51.100.77",
		relPort: 50000,
		conn:    newConn,
		closeConn: func() {
			newAllocCloses.Add(1)
			_ = newConn.Close()
		},
		onClose: func() error {
			newControlCloses.Add(1)

			return nil
		},
	})

	candidates, err := agent.GetLocalCandidates()
	require.NoError(t, err)
	byAddr := make(map[string]Candidate, len(candidates))
	for _, cand := range candidates {
		byAddr[cand.Address()] = cand
	}
	require.Len(t, byAddr, 2)
	require.Contains(t, byAddr, "2001:db8::1")
	require.Contains(t, byAddr, "203.0.113.77")

	require.Zero(t, originalControlCloses.Load())
	require.Zero(t, originalConn.closeCount.Load())
	require.Zero(t, newAllocCloses.Load())
	require.Zero(t, newConn.closeCount.Load())
	require.Zero(t, newControlCloses.Load())

	remoteV6, err := NewCandidateHost(&CandidateHostConfig{
		Network: udp, Address: "2001:db8::99", Port: 9000, Component: ComponentRTP,
	})
	require.NoError(t, err)
	remoteV4, err := NewCandidateHost(&CandidateHostConfig{
		Network: udp, Address: "198.51.100.99", Port: 9001, Component: ComponentRTP,
	})
	require.NoError(t, err)

	n, err := byAddr["2001:db8::1"].writeTo([]byte("ping-orig"), remoteV6)
	require.NoError(t, err)
	require.Equal(t, len("ping-orig"), n)
	require.Equal(t, int32(1), originalConn.writeCount.Load())

	n, err = byAddr["203.0.113.77"].writeTo([]byte("ping-alias"), remoteV4)
	require.NoError(t, err)
	require.Equal(t, len("ping-alias"), n)
	require.Equal(t, int32(1), newConn.writeCount.Load())

	require.NoError(t, agent.Close())
	require.Equal(t, int32(1), originalControlCloses.Load())
	require.Equal(t, int32(1), newControlCloses.Load())
	require.Zero(t, newAllocCloses.Load())
	require.True(t, originalConn.closed.Load())
	require.True(t, newConn.closed.Load())
}

func TestAddRelayCandidatesWithRewriteNoAliasAdmitted(t *testing.T) {
	t.Run("all aliases duplicate live candidates", func(t *testing.T) {
		defer test.CheckRoutines(t)()

		appendRule := AddressRewriteRule{
			External:        []string{"203.0.113.77"},
			Local:           "198.51.100.77",
			AsCandidateType: CandidateTypeRelay,
			Mode:            AddressRewriteAppend,
		}
		agent, err := NewAgent(
			WithNet(newHostGatherNet(nil)),
			WithMulticastDNSMode(MulticastDNSModeDisabled),
			WithAddressRewriteRules(appendRule),
		)
		require.NoError(t, err)
		defer func() { require.NoError(t, agent.Close()) }()
		require.NoError(t, agent.OnCandidate(func(Candidate) {}))

		gen := agent.gatherGeneration
		origConn1 := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 3478})
		origConn2 := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("203.0.113.77"), Port: 3478})
		var origControl1, origControl2 atomic.Int32
		origCand1, err := NewCandidateRelay(&CandidateRelayConfig{
			Network: udp, Component: ComponentRTP, Address: "2001:db8::1", Port: 3478,
			OnClose: func() error { origControl1.Add(1); return nil },
		})
		require.NoError(t, err)
		origCand2, err := NewCandidateRelay(&CandidateRelayConfig{
			Network: udp, Component: ComponentRTP, Address: "203.0.113.77", Port: 3478,
			OnClose: func() error { origControl2.Add(1); return nil },
		})
		require.NoError(t, err)
		require.NoError(t, agent.addCandidate(t.Context(), origCand1, origConn1, &gen, false))
		require.NoError(t, agent.addCandidate(t.Context(), origCand2, origConn2, &gen, false))

		dupConn := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 3478})
		var dupAllocCloses, dupControlCloses atomic.Int32
		agent.addRelayCandidates(t.Context(), gen, mustGatherConfig(t).networkTypes, relayEndpoint{
			network: udp,
			address: net.ParseIP("2001:db8::1"),
			port:    3478,
			relAddr: "198.51.100.77",
			relPort: 50000,
			conn:    dupConn,
			closeConn: func() {
				dupAllocCloses.Add(1)
				_ = dupConn.Close()
			},
			onClose: func() error {
				dupControlCloses.Add(1)

				return nil
			},
		})

		require.Equal(t, int32(1), dupAllocCloses.Load())
		require.Equal(t, int32(1), dupConn.closeCount.Load())
		require.Equal(t, int32(1), dupControlCloses.Load())
		require.Zero(t, origConn1.closeCount.Load())
		require.Zero(t, origConn2.closeCount.Load())
		require.Zero(t, origControl1.Load())
		require.Zero(t, origControl2.Load())

		candidates, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		require.Len(t, candidates, 2)

		remoteV6, err := NewCandidateHost(&CandidateHostConfig{
			Network: udp, Address: "2001:db8::99", Port: 9000, Component: ComponentRTP,
		})
		require.NoError(t, err)
		remoteV4, err := NewCandidateHost(&CandidateHostConfig{
			Network: udp, Address: "198.51.100.99", Port: 9001, Component: ComponentRTP,
		})
		require.NoError(t, err)

		for _, cand := range candidates {
			dst := remoteV4
			if cand.NetworkType().IsIPv6() {
				dst = remoteV6
			}
			n, writeErr := cand.writeTo([]byte("ping"), dst)
			require.NoError(t, writeErr)
			require.Equal(t, len("ping"), n)
		}
		require.Equal(t, int32(1), origConn1.writeCount.Load())
		require.Equal(t, int32(1), origConn2.writeCount.Load())

		require.NoError(t, agent.Close())
		require.Equal(t, int32(1), dupControlCloses.Load())
		require.Equal(t, int32(1), origControl1.Load())
		require.Equal(t, int32(1), origControl2.Load())
	})

	t.Run("stale generation releases endpoint once and preserves existing candidate", func(t *testing.T) {
		defer test.CheckRoutines(t)()

		appendRule := AddressRewriteRule{
			External:        []string{"203.0.113.77"},
			Local:           "198.51.100.77",
			AsCandidateType: CandidateTypeRelay,
			Mode:            AddressRewriteAppend,
		}
		agent, err := NewAgent(
			WithNet(newHostGatherNet(nil)),
			WithMulticastDNSMode(MulticastDNSModeDisabled),
			WithAddressRewriteRules(appendRule),
		)
		require.NoError(t, err)
		defer func() { require.NoError(t, agent.Close()) }()
		require.NoError(t, agent.OnCandidate(func(Candidate) {}))

		gen := agent.gatherGeneration
		origConn := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 3478})
		origCand, err := NewCandidateRelay(&CandidateRelayConfig{
			Network: udp, Component: ComponentRTP, Address: "198.51.100.10", Port: 3478,
		})
		require.NoError(t, err)
		require.NoError(t, agent.addCandidate(t.Context(), origCand, origConn, &gen, false))

		staleConn := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 3478})
		var staleAllocCloses, staleControlCloses atomic.Int32
		agent.addRelayCandidates(t.Context(), gen+1, mustGatherConfig(t).networkTypes, relayEndpoint{
			network: udp,
			address: net.ParseIP("2001:db8::1"),
			port:    3478,
			relAddr: "198.51.100.77",
			relPort: 50000,
			conn:    staleConn,
			closeConn: func() {
				staleAllocCloses.Add(1)
				_ = staleConn.Close()
			},
			onClose: func() error {
				staleControlCloses.Add(1)

				return nil
			},
		})

		require.Equal(t, int32(1), staleAllocCloses.Load())
		require.Equal(t, int32(1), staleConn.closeCount.Load())
		require.Equal(t, int32(1), staleControlCloses.Load())

		candidates, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		require.Len(t, candidates, 1)
		require.Equal(t, "198.51.100.10", candidates[0].Address())

		remoteV4, err := NewCandidateHost(&CandidateHostConfig{
			Network: udp, Address: "198.51.100.99", Port: 9001, Component: ComponentRTP,
		})
		require.NoError(t, err)
		n, err := candidates[0].writeTo([]byte("ping"), remoteV4)
		require.NoError(t, err)
		require.Equal(t, len("ping"), n)
		require.Equal(t, int32(1), origConn.writeCount.Load())

		require.NoError(t, agent.Close())
		require.Equal(t, int32(1), staleControlCloses.Load())
	})
}

func TestAddRelayCandidatesWithRewriteAcceptedOwnerAndTeardown(t *testing.T) {
	t.Run("accepted alias followed by duplicate and another accepted alias reuses allocation", func(t *testing.T) {
		defer test.CheckRoutines(t)()

		appendRule := AddressRewriteRule{
			External:        []string{"203.0.113.88", "203.0.113.89"},
			Local:           "198.51.100.77",
			AsCandidateType: CandidateTypeRelay,
			Mode:            AddressRewriteAppend,
		}
		agent, err := NewAgent(
			WithNet(newHostGatherNet(nil)),
			WithMulticastDNSMode(MulticastDNSModeDisabled),
			WithAddressRewriteRules(appendRule),
		)
		require.NoError(t, err)
		defer func() { require.NoError(t, agent.Close()) }()
		require.NoError(t, agent.OnCandidate(func(Candidate) {}))

		gen := agent.gatherGeneration
		existingConn := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("203.0.113.88"), Port: 3478})
		var existingControlCloses atomic.Int32
		existingCand, err := NewCandidateRelay(&CandidateRelayConfig{
			Network: udp, Component: ComponentRTP, Address: "203.0.113.88", Port: 3478,
			OnClose: func() error { existingControlCloses.Add(1); return nil },
		})
		require.NoError(t, err)
		require.NoError(t, agent.addCandidate(t.Context(), existingCand, existingConn, &gen, false))

		newConn := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 3478})
		var newAllocCloses, newControlCloses atomic.Int32
		agent.addRelayCandidates(t.Context(), gen, mustGatherConfig(t).networkTypes, relayEndpoint{
			network: udp,
			address: net.ParseIP("2001:db8::1"),
			port:    3478,
			relAddr: "198.51.100.77",
			relPort: 50000,
			conn:    newConn,
			closeConn: func() {
				newAllocCloses.Add(1)
				_ = newConn.Close()
			},
			onClose: func() error {
				newControlCloses.Add(1)

				return nil
			},
		})

		candidates, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		byAddr := make(map[string]Candidate, len(candidates))
		for _, cand := range candidates {
			byAddr[cand.Address()] = cand
		}
		require.Len(t, byAddr, 3)
		require.Contains(t, byAddr, "2001:db8::1")
		require.Contains(t, byAddr, "203.0.113.88")
		require.Contains(t, byAddr, "203.0.113.89")

		require.Zero(t, newAllocCloses.Load())
		require.Zero(t, newConn.closeCount.Load())
		require.Zero(t, newControlCloses.Load())
		require.Zero(t, existingConn.closeCount.Load())
		require.Zero(t, existingControlCloses.Load())

		remoteV6, err := NewCandidateHost(&CandidateHostConfig{
			Network: udp, Address: "2001:db8::99", Port: 9000, Component: ComponentRTP,
		})
		require.NoError(t, err)
		remoteV4, err := NewCandidateHost(&CandidateHostConfig{
			Network: udp, Address: "198.51.100.99", Port: 9001, Component: ComponentRTP,
		})
		require.NoError(t, err)

		n, err := byAddr["2001:db8::1"].writeTo([]byte("first"), remoteV6)
		require.NoError(t, err)
		require.Equal(t, len("first"), n)

		n, err = byAddr["203.0.113.89"].writeTo([]byte("second"), remoteV4)
		require.NoError(t, err)
		require.Equal(t, len("second"), n)

		n, err = byAddr["203.0.113.88"].writeTo([]byte("existing"), remoteV4)
		require.NoError(t, err)
		require.Equal(t, len("existing"), n)

		require.Equal(t, int32(2), newConn.writeCount.Load())
		require.Equal(t, int32(1), existingConn.writeCount.Load())

		require.NoError(t, agent.Close())
		require.Zero(t, newAllocCloses.Load())
		require.Equal(t, int32(1), newControlCloses.Load())
		require.Equal(t, int32(1), existingControlCloses.Load())
		require.True(t, newConn.closed.Load())
		require.True(t, existingConn.closed.Load())
	})

	t.Run("same-generation Failed transition orders teardown strictly before or after batch", func(t *testing.T) {
		defer test.CheckRoutines(t)()

		appendRule := AddressRewriteRule{
			External:        []string{"203.0.113.88", "203.0.113.89"},
			Local:           "198.51.100.77",
			AsCandidateType: CandidateTypeRelay,
			Mode:            AddressRewriteAppend,
		}
		agent, err := NewAgent(
			WithNet(newHostGatherNet(nil)),
			WithMulticastDNSMode(MulticastDNSModeDisabled),
			WithAddressRewriteRules(appendRule),
		)
		require.NoError(t, err)
		defer func() { require.NoError(t, agent.Close()) }()

		var eventsMu sync.Mutex
		var events []string
		recordEvent := func(ev string) {
			eventsMu.Lock()
			events = append(events, ev)
			eventsMu.Unlock()
		}

		var notifiedCount atomic.Int32
		allNotified := make(chan struct{})
		require.NoError(t, agent.OnCandidate(func(cand Candidate) {
			if cand == nil {
				return
			}
			recordEvent("accepted:" + cand.Address())
			if notifiedCount.Add(1) == 3 {
				close(allNotified)
			}
		}))

		gen := agent.gatherGeneration
		existingConn := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("203.0.113.88"), Port: 3478})
		existingBase, err := NewCandidateRelay(&CandidateRelayConfig{
			Network: udp, Component: ComponentRTP, Address: "203.0.113.88", Port: 3478,
		})
		require.NoError(t, err)
		gateEntered := make(chan struct{})
		gateRelease := make(chan struct{})
		gatedExisting := &blockingEqualCandidate{
			Candidate: existingBase,
			matchAddr: "203.0.113.88",
			entered:   gateEntered,
			release:   gateRelease,
		}
		require.NoError(t, agent.addCandidate(t.Context(), gatedExisting, existingConn, &gen, false))

		gatherCtx, cancelGather := context.WithCancel(t.Context())
		defer cancelGather()

		networkTypes := mustGatherConfig(t).networkTypes
		newConn := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 3478})
		var allocCloses, controlCloses atomic.Int32
		batchDone := make(chan struct{})
		go func() {
			defer close(batchDone)
			agent.addRelayCandidates(gatherCtx, gen, networkTypes, relayEndpoint{
				network: udp,
				address: net.ParseIP("2001:db8::1"),
				port:    3478,
				relAddr: "198.51.100.77",
				relPort: 50000,
				conn:    newConn,
				closeConn: func() {
					allocCloses.Add(1)
					_ = newConn.Close()
				},
				onClose: func() error {
					recordEvent("control-close")
					controlCloses.Add(1)

					return nil
				},
			})
		}()

		// Wait until alias 0 (2001:db8::1) took ownership and the batch paused at
		// the duplicate middle alias before alias 2 (203.0.113.89) publishes.
		<-gateEntered
		// Cancel the gather context after ownership transfers to confirm late
		// cancellation cannot release endpoint resources twice.
		cancelGather()

		var registeredBeforeFailed []string
		failedSubmitting := make(chan struct{})
		failedDone := make(chan error, 1)
		go func() {
			close(failedSubmitting)
			failedDone <- agent.loop.Run(t.Context(), func(context.Context) {
				recordEvent("failed-start")
				for _, set := range agent.localCandidates {
					for _, cand := range set {
						registeredBeforeFailed = append(registeredBeforeFailed, cand.Address())
					}
				}
				agent.updateConnectionState(ConnectionStateFailed)
				recordEvent("failed-end")
			})
		}()
		<-failedSubmitting

		close(gateRelease)
		<-batchDone
		require.NoError(t, <-failedDone)
		<-allNotified

		// Because the batch runs in one loop task, Failed ran strictly after
		// both unique aliases were admitted, saw both registered before teardown,
		// tore down all together, and fired onClose once with zero leaked aliases.
		require.ElementsMatch(t, []string{"203.0.113.88", "2001:db8::1", "203.0.113.89"}, registeredBeforeFailed)
		candidates, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		require.Empty(t, candidates)
		require.Zero(t, allocCloses.Load())
		require.Equal(t, int32(1), controlCloses.Load())
		require.True(t, newConn.closed.Load())

		require.NoError(t, agent.Close())
		require.Equal(t, int32(1), controlCloses.Load())

		eventsMu.Lock()
		defer eventsMu.Unlock()
		require.Contains(t, events, "accepted:2001:db8::1")
		require.Contains(t, events, "accepted:203.0.113.89")
		failedStartIdx := slices.Index(events, "failed-start")
		controlCloseIdx := slices.Index(events, "control-close")
		failedEndIdx := slices.Index(events, "failed-end")
		require.GreaterOrEqual(t, failedStartIdx, 0)
		require.Greater(t, controlCloseIdx, failedStartIdx)
		require.Less(t, controlCloseIdx, failedEndIdx)
	})

	t.Run("same-generation Failed transition queued concurrently with batch never splits aliases", func(t *testing.T) {
		defer test.CheckRoutines(t)()

		appendRule := AddressRewriteRule{
			External:        []string{"203.0.113.77"},
			Local:           "198.51.100.77",
			AsCandidateType: CandidateTypeRelay,
			Mode:            AddressRewriteAppend,
		}
		agent, err := NewAgent(
			WithNet(newHostGatherNet(nil)),
			WithMulticastDNSMode(MulticastDNSModeDisabled),
			WithAddressRewriteRules(appendRule),
		)
		require.NoError(t, err)
		defer func() { require.NoError(t, agent.Close()) }()
		require.NoError(t, agent.OnCandidate(func(Candidate) {}))

		loopHeld := make(chan struct{})
		releaseLoop := make(chan struct{})
		holdDone := make(chan error, 1)
		go func() {
			holdDone <- agent.loop.Run(t.Context(), func(context.Context) {
				close(loopHeld)
				<-releaseLoop
			})
		}()
		<-loopHeld

		gen := agent.gatherGeneration
		networkTypes := mustGatherConfig(t).networkTypes
		newConn := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 3478})
		var allocCloses, controlCloses atomic.Int32
		batchSubmitting := make(chan struct{})
		failedSubmitting := make(chan struct{})
		batchDone := make(chan struct{})
		failedDone := make(chan error, 1)
		var countAtFailedEntry int

		go func() {
			defer close(batchDone)
			close(batchSubmitting)
			agent.addRelayCandidates(t.Context(), gen, networkTypes, relayEndpoint{
				network: udp,
				address: net.ParseIP("2001:db8::1"),
				port:    3478,
				relAddr: "198.51.100.77",
				relPort: 50000,
				conn:    newConn,
				closeConn: func() {
					allocCloses.Add(1)
					_ = newConn.Close()
				},
				onClose: func() error {
					controlCloses.Add(1)

					return nil
				},
			})
		}()
		go func() {
			close(failedSubmitting)
			failedDone <- agent.loop.Run(t.Context(), func(context.Context) {
				for _, set := range agent.localCandidates {
					countAtFailedEntry += len(set)
				}
				agent.updateConnectionState(ConnectionStateFailed)
			})
		}()

		<-batchSubmitting
		<-failedSubmitting
		close(releaseLoop)
		require.NoError(t, <-holdDone)
		<-batchDone
		require.NoError(t, <-failedDone)

		candidates, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		require.Zero(t, allocCloses.Load())
		if len(candidates) == 0 {
			// Batch ran before Failed: both aliases were registered and torn down together.
			require.Equal(t, 2, countAtFailedEntry)
			require.Equal(t, int32(1), controlCloses.Load())
			require.True(t, newConn.closed.Load())
		} else {
			// Failed ran before batch: zero aliases at Failed entry; batch admitted both writable.
			require.Zero(t, countAtFailedEntry)
			require.Len(t, candidates, 2)
			require.Zero(t, controlCloses.Load())
			require.False(t, newConn.closed.Load())

			remoteV6, err := NewCandidateHost(&CandidateHostConfig{
				Network: udp, Address: "2001:db8::99", Port: 9000, Component: ComponentRTP,
			})
			require.NoError(t, err)
			remoteV4, err := NewCandidateHost(&CandidateHostConfig{
				Network: udp, Address: "198.51.100.99", Port: 9001, Component: ComponentRTP,
			})
			require.NoError(t, err)
			for _, cand := range candidates {
				dst := remoteV4
				if cand.NetworkType().IsIPv6() {
					dst = remoteV6
				}
				n, writeErr := cand.writeTo([]byte("alive"), dst)
				require.NoError(t, writeErr)
				require.Equal(t, len("alive"), n)
			}
			require.Equal(t, int32(2), newConn.writeCount.Load())
		}

		require.NoError(t, agent.Close())
		require.Equal(t, int32(1), controlCloses.Load())
		require.True(t, newConn.closed.Load())
	})
}

type blockingEqualCandidate struct {
	Candidate

	matchAddr string
	entered   chan struct{}
	release   chan struct{}
	once      sync.Once
}

func (c *blockingEqualCandidate) Equal(other Candidate) bool {
	if other != nil && other.Address() == c.matchAddr {
		c.once.Do(func() {
			close(c.entered)
		})
		<-c.release
	}

	return c.Candidate.Equal(other)
}

func TestAddRelayCandidatesWithRewriteShutdownAbortStopsLaterAliases(t *testing.T) {
	defer test.CheckRoutines(t)()

	appendRule := AddressRewriteRule{
		External:        []string{"203.0.113.88", "203.0.113.89"},
		Local:           "198.51.100.77",
		AsCandidateType: CandidateTypeRelay,
		Mode:            AddressRewriteAppend,
	}
	agent, err := NewAgent(
		WithNet(newHostGatherNet(nil)),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
		WithAddressRewriteRules(appendRule),
	)
	require.NoError(t, err)
	defer func() { require.NoError(t, agent.Close()) }()

	var notifiedMu sync.Mutex
	var notified []string
	require.NoError(t, agent.OnCandidate(func(cand Candidate) {
		if cand == nil {
			return
		}
		notifiedMu.Lock()
		notified = append(notified, cand.Address())
		notifiedMu.Unlock()
	}))

	gen := agent.gatherGeneration
	existingConn := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("203.0.113.88"), Port: 3478})
	existingBase, err := NewCandidateRelay(&CandidateRelayConfig{
		Network: udp, Component: ComponentRTP, Address: "203.0.113.88", Port: 3478,
	})
	require.NoError(t, err)
	gateEntered := make(chan struct{})
	gateRelease := make(chan struct{})
	gatedExisting := &blockingEqualCandidate{
		Candidate: existingBase,
		matchAddr: "203.0.113.88",
		entered:   gateEntered,
		release:   gateRelease,
	}
	require.NoError(t, agent.addCandidate(t.Context(), gatedExisting, existingConn, &gen, false))

	newConn := newRelayLifecyclePacketConn(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 3478})
	var allocCloses, controlCloses atomic.Int32
	networkTypes := mustGatherConfig(t).networkTypes
	batchDone := make(chan struct{})
	go func() {
		defer close(batchDone)
		agent.addRelayCandidates(t.Context(), gen, networkTypes, relayEndpoint{
			network: udp,
			address: net.ParseIP("2001:db8::1"),
			port:    3478,
			relAddr: "198.51.100.77",
			relPort: 50000,
			conn:    newConn,
			closeConn: func() {
				allocCloses.Add(1)
				_ = newConn.Close()
			},
			onClose: func() error {
				controlCloses.Add(1)

				return nil
			},
		})
	}()

	// Wait until alias 0 (2001:db8::1) took ownership and admission paused at the
	// duplicate middle alias (203.0.113.88).
	<-gateEntered

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- agent.GracefulClose()
	}()

	// Wait until CloseWithPreStop has aborted the admitted allocation's I/O.
	<-newConn.closedCh

	// Resume admission; alias 2 (203.0.113.89) must not be registered or notified.
	close(gateRelease)
	<-batchDone
	require.NoError(t, <-closeDone)

	require.Zero(t, allocCloses.Load())
	require.Equal(t, int32(1), controlCloses.Load())
	require.Equal(t, int32(1), newConn.closeCount.Load())

	notifiedMu.Lock()
	defer notifiedMu.Unlock()
	require.Contains(t, notified, "2001:db8::1")
	require.NotContains(t, notified, "203.0.113.89")
}

func TestResolveAddressRewriteRespectsInterface(t *testing.T) {
	for _, candidateType := range []CandidateType{CandidateTypeServerReflexive, CandidateTypeRelay} {
		t.Run(candidateType.String(), func(t *testing.T) {
			mapper, err := newAddressRewriteMapper([]AddressRewriteRule{{External: []string{"203.0.113.41"}, Local: "198.51.100.6", AsCandidateType: candidateType, Iface: "hosttest0", Mode: AddressRewriteReplace}})
			require.NoError(t, err)
			agent := &Agent{addressRewriteMapper: mapper, log: logging.NewDefaultLoggerFactory().NewLogger("test")}
			for _, iface := range []string{"hosttest0", "other0"} {
				t.Run(iface, func(t *testing.T) {
					localIP := net.ParseIP("198.51.100.6")
					original := localIP
					if candidateType == CandidateTypeRelay {
						original = net.ParseIP("10.0.0.41")
					}
					addresses, ok := agent.rewriteCandidateAddresses(candidateType, original.String(), localIP.String(), iface)
					require.True(t, ok)
					require.Len(t, addresses, 1)
					expected := original.String()
					if iface == "hosttest0" {
						expected = "203.0.113.41"
					}
					require.Equal(t, expected, addresses[0])
				})
			}
		})
	}
}

func TestGatherAddressRewriteAppendHostMux(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		network  NetworkType
		muxes    int
		external string
	}{
		{name: "TCP mux", network: NetworkTypeTCP4, muxes: 1, external: "198.51.100.1"},
		{name: "multi TCP mux", network: NetworkTypeTCP4, muxes: 2, external: "198.51.100.1"},
		{name: "multi UDP mux", network: NetworkTypeUDP4, muxes: 2, external: "198.51.100.1"},
		{name: "FQDN TCP mux", network: NetworkTypeTCP4, muxes: 1, external: "relay.example"},
		{name: "FQDN UDP mux", network: NetworkTypeUDP4, muxes: 1, external: "relay.example"},
		{name: "FQDN UDP6 mux", network: NetworkTypeUDP6, muxes: 1, external: "relay.example"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Cleanup(test.CheckRoutines(t))
			localIP := net.IPv4(127, 0, 0, 1)
			if testCase.network.IsIPv6() {
				localIP = net.IPv6loopback
			}
			optionsGatherOptions := []GatherOption{
				WithCandidateTypes([]CandidateType{CandidateTypeHost}),
				WithNetworkTypes([]NetworkType{testCase.network}),
			}
			options := []AgentOption{
				WithNet(newHostGatherNet(&net.UDPAddr{IP: localIP})),
				WithIncludeLoopback(),
				WithMulticastDNSMode(MulticastDNSModeDisabled),
				WithAddressRewriteRules(AddressRewriteRule{External: []string{testCase.external}, Local: localIP.String(), AsCandidateType: CandidateTypeHost, Mode: AddressRewriteAppend}),
			}
			ports := make([]int, 0, testCase.muxes)
			if testCase.network.IsTCP() {
				muxes := make([]TCPMux, 0, testCase.muxes)
				for range testCase.muxes {
					listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: localIP})
					require.NoError(t, err)
					child, err := NewTCPMuxDefault(TCPMuxParams{Listener: listener, ReadBufferSize: 20})
					require.NoError(t, err)
					t.Cleanup(func() { require.NoError(t, child.Close()) })
					addr, ok := listener.Addr().(*net.TCPAddr)
					require.True(t, ok)
					ports = append(ports, addr.Port)
					muxes = append(muxes, child)
				}
				mux := muxes[0]
				var err error
				if testCase.muxes > 1 {
					mux, err = NewMultiTCPMuxDefault(muxes...)
					require.NoError(t, err)
				}
				options = append(options, WithTCPMux(mux))
			} else {
				muxes := make([]UDPMux, 0, testCase.muxes)
				for range testCase.muxes {
					conn, err := net.ListenUDP(udp, &net.UDPAddr{IP: localIP})
					require.NoError(t, err)
					child, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: conn})
					require.NoError(t, err)
					t.Cleanup(func() { require.NoError(t, child.Close()) })
					addr, ok := conn.LocalAddr().(*net.UDPAddr)
					require.True(t, ok)
					ports = append(ports, addr.Port)
					muxes = append(muxes, child)
				}
				mux, err := NewMultiUDPMuxDefault(muxes...)
				require.NoError(t, err)
				options = append(options, WithUDPMux(mux))
			}
			agent, err := NewAgent(options...)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, agent.Close()) })

			candidates := gatherForRewriteTest(t, agent, optionsGatherOptions...)
			require.Len(t, candidates, 2*testCase.muxes)
			byPort := make(map[int][]*CandidateHost)
			for _, candidate := range candidates {
				host, ok := candidate.(*CandidateHost)
				require.True(t, ok)
				require.Equal(t, CandidateTypeHost, host.Type())
				require.Equal(t, testCase.network, host.NetworkType())
				if testCase.network.IsTCP() {
					require.Equal(t, TCPTypePassive, host.TCPType())
				}
				copied, copyErr := host.copy()
				require.NoError(t, copyErr)
				require.Equal(t, host.Marshal(), copied.Marshal())
				require.Equal(t, host.NetworkType(), copied.NetworkType())
				byPort[host.Port()] = append(byPort[host.Port()], host)
			}
			require.Len(t, byPort, testCase.muxes)

			unwrap := func(host *CandidateHost) *sharedPacketConn {
				t.Helper()

				if testCase.network.IsTCP() {
					wrapper, ok := host.conn.(*sharedPacketConn)
					require.True(t, ok)
					underlying, ok := wrapper.underlying.(*tcpPacketConn)
					require.True(t, ok)
					require.Same(t, &underlying.refs, wrapper.refs)

					return wrapper
				}
				wrapper, ok := host.conn.(*sharedAddrPortConn)
				require.True(t, ok)
				underlying, ok := wrapper.underlying.(*udpMuxedConn)
				require.True(t, ok)
				require.Same(t, &underlying.refs, wrapper.refs)

				return wrapper.sharedPacketConn
			}
			wrappers := make([]*sharedPacketConn, 0, testCase.muxes)
			for _, port := range ports {
				group := byPort[port]
				require.Len(t, group, 2, "two aliases per mux port")
				require.ElementsMatch(t, []string{localIP.String(), testCase.external}, []string{group[0].Address(), group[1].Address()})
				first, second := unwrap(group[0]), unwrap(group[1])
				require.NotSame(t, first, second)
				require.Same(t, first.underlying, second.underlying)
				require.Equal(t, int32(2), first.refs.Load())
				wrappers = append(wrappers, first)
			}
			if len(wrappers) > 1 {
				require.NotSame(t, wrappers[0].underlying, wrappers[1].underlying, "different mux ports own distinct connections")
			}

			require.NoError(t, agent.Close())
			for _, wrapper := range wrappers {
				require.Zero(t, wrapper.refs.Load(), "closing the agent releases every alias")
			}
		})
	}
}

func TestCreateRelayCandidateErrorPaths(t *testing.T) {
	newAgent := func(t *testing.T) *Agent {
		t.Helper()

		agent, err := NewAgent(WithNet(newHostGatherNet(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})), WithMulticastDNSMode(MulticastDNSModeDisabled))
		require.NoError(t, err)
		t.Cleanup(func() {
			require.NoError(t, agent.Close())
		})

		return agent
	}

	t.Run("incomplete endpoint is ignored", func(t *testing.T) {
		agent := newAgent(t)
		agent.addRelayCandidates(context.Background(), agent.gatherGeneration, agent.networkTypes, relayEndpoint{})

		candidates, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		assert.Empty(t, candidates)
	})

	t.Run("invalid candidate closes connection", func(t *testing.T) {
		var allocCloses, controlCloses atomic.Int32
		conn := newRelayLifecyclePacketConn(nil)
		agent := newAgent(t)
		agent.addRelayCandidates(context.Background(), agent.gatherGeneration, agent.networkTypes, relayEndpoint{
			network: "bogus-network",
			address: net.IPv4(10, 0, 0, 4),
			port:    3478,
			relAddr: "198.51.100.4",
			relPort: 5000,
			conn:    conn,
			closeConn: func() {
				allocCloses.Add(1)
				_ = conn.Close()
			},
			onClose: func() error {
				controlCloses.Add(1)

				return nil
			},
		})

		candidates, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		assert.Empty(t, candidates)
		assert.Equal(t, int32(1), allocCloses.Load())
		assert.Equal(t, int32(1), conn.closeCount.Load())
		assert.Equal(t, int32(1), controlCloses.Load())
	})

	t.Run("canceled gather closes candidate", func(t *testing.T) {
		var allocCloses, controlCloses atomic.Int32
		conn := newRelayLifecyclePacketConn(nil)
		agent := newAgent(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		agent.addRelayCandidates(ctx, agent.gatherGeneration, agent.networkTypes, relayEndpoint{
			network: NetworkTypeUDP4.String(),
			address: net.IPv4(10, 0, 0, 5),
			port:    3478,
			relAddr: "198.51.100.5",
			relPort: 5000,
			conn:    conn,
			closeConn: func() {
				allocCloses.Add(1)
				_ = conn.Close()
			},
			onClose: func() error {
				controlCloses.Add(1)

				return errNotImplemented
			},
		})

		candidates, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		assert.Empty(t, candidates)
		assert.Equal(t, int32(1), allocCloses.Load())
		assert.Equal(t, int32(1), conn.closeCount.Load())
		assert.Equal(t, int32(1), controlCloses.Load())
	})
}

func TestGatherCandidatesLocalTCPMuxSkipsUnboundInterfaces(t *testing.T) {
	tcpMux := &boundTCPMux{localAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 5555}}
	agent, err := NewAgent(WithNet(newHostGatherNet(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})), WithTCPMux(tcpMux), WithIncludeLoopback(), WithMulticastDNSMode(MulticastDNSModeDisabled))
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, agent.Close())
	})
	require.NoError(t, agent.OnCandidate(func(Candidate) {}))

	agent.gatherCandidatesLocal(context.Background(), mustGatherConfigForAgent(t, agent, WithNetworkTypes([]NetworkType{NetworkTypeTCP4})), agent.gatherGeneration)

	cands, err := agent.GetLocalCandidates()
	require.NoError(t, err)
	assert.Empty(t, cands)
}

func TestGatherCandidatesLocalHostErrorPaths(t *testing.T) {
	t.Run("UDPMux invalid address closes conn", func(t *testing.T) {
		mux := newInvalidAddrUDPMux()

		agent, err := NewAgent(WithNet(newHostGatherNet(nil)), WithUDPMux(mux), WithMulticastDNSMode(MulticastDNSModeDisabled))
		require.NoError(t, err)
		t.Cleanup(func() {
			require.NoError(t, agent.Close())
		})
		require.NoError(t, agent.OnCandidate(func(Candidate) {}))

		assert.NoError(t, agent.gatherCandidatesLocalUDPMux(context.Background(), mustGatherConfigForAgent(t, agent), agent.gatherGeneration))

		assert.True(t, mux.conn.closed)
		cands, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		assert.Empty(t, cands)
	})

	t.Run("NewCandidateHost failure logs and closes conn", func(t *testing.T) {
		agent, err := NewAgent(WithNet(newHostGatherNet(nil)), WithMulticastDNSMode(MulticastDNSModeQueryAndGather))
		require.NoError(t, err)
		t.Cleanup(func() {
			require.NoError(t, agent.Close())
		})
		require.NoError(t, agent.OnCandidate(func(Candidate) {}))
		agent.includeLoopback = true
		agent.mDNSName = "invalid-mdns" // no .local suffix -> NewCandidateHost parse fails

		agent.gatherCandidatesLocal(context.Background(), mustGatherConfigForAgent(t, agent, WithNetworkTypes([]NetworkType{NetworkTypeUDP4})), agent.gatherGeneration)

		cands, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		assert.Empty(t, cands)
	})

	t.Run("addCandidate error logs and keeps no candidates", func(t *testing.T) {
		agent, err := NewAgent(WithNet(newHostGatherNet(nil)), WithMulticastDNSMode(MulticastDNSModeDisabled))
		require.NoError(t, err)
		t.Cleanup(func() {
			require.NoError(t, agent.Close())
		})
		require.NoError(t, agent.OnCandidate(func(Candidate) {}))
		agent.includeLoopback = true

		agent.loop.Close()

		agent.gatherCandidatesLocal(context.Background(), mustGatherConfigForAgent(t, agent, WithNetworkTypes([]NetworkType{NetworkTypeUDP4})), agent.gatherGeneration)

		require.Empty(t, agent.localCandidates[NetworkTypeUDP4])
	})
}

func TestMultiTCPMuxUsage(t *testing.T) {
	defer test.CheckRoutines(t)()

	defer test.TimeOut(time.Second * 30).Stop()

	var expectedPorts []int
	var tcpMuxInstances []TCPMux
	for range 3 {
		listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
		require.NoError(t, err)
		defer func() {
			_ = listener.Close()
		}()

		expectedPorts = append(expectedPorts, portFromAddr(t, listener.Addr()))
		tcpMux, err := NewTCPMuxDefault(TCPMuxParams{Listener: listener, ReadBufferSize: 8})
		require.NoError(t, err)
		defer func() {
			_ = tcpMux.Close()
		}()
		tcpMuxInstances = append(tcpMuxInstances, tcpMux)
	}
	agentGatherOptions := []GatherOption{WithNetworkTypes(supportedNetworkTypes()), WithCandidateTypes([]CandidateType{CandidateTypeHost})}
	multiMux, err := NewMultiTCPMuxDefault(tcpMuxInstances...)
	require.NoError(t, err)
	agent, err := NewAgent(WithTCPMux(multiMux))
	require.NoError(t, err)
	defer func() {
		require.NoError(t, agent.Close())
	}()

	candidateCh := make(chan Candidate)
	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c == nil {
			close(candidateCh)

			return
		}
		candidateCh <- c
	}))
	require.NoError(t, agent.Gather(agentGatherOptions...))

	portFound := make(map[int]bool)
	for c := range candidateCh {
		activeCandidate := c.Port() == 0
		if c.NetworkType().IsTCP() && !activeCandidate {
			portFound[c.Port()] = true
		}
	}
	require.Len(t, portFound, len(expectedPorts))
	for _, port := range expectedPorts {
		require.True(t, portFound[port], "There should be a candidate for each TCP mux port")
	}
}

func TestUniversalUDPMuxUsage(t *testing.T) {
	defer test.CheckRoutines(t)()

	defer test.TimeOut(time.Second * 30).Stop()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
	require.NoError(t, err)
	defer func() {
		_ = conn.Close()
	}()

	udpMuxSrflx := &universalUDPMuxMock{conn: conn}

	numSTUNS := 3
	urls := []*stun.URI{}
	for i := range numSTUNS {
		urls = append(urls, &stun.URI{Scheme: stun.SchemeTypeSTUN, Host: localhostIPStr, Port: 3478 + i})
	}
	agentGatherOptions := []GatherOption{WithNetworkTypes(supportedNetworkTypes()), WithURLs(urls), WithCandidateTypes([]CandidateType{CandidateTypeServerReflexive})}
	agent, err := NewAgent(WithUDPMuxSrflx(udpMuxSrflx))
	require.NoError(t, err)

	var aClosed bool
	defer func() {
		if aClosed {
			return
		}
		require.NoError(t, agent.Close())
	}()

	candidateGathered, candidateGatheredFunc := context.WithCancel(context.Background())
	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c == nil {
			candidateGatheredFunc()

			return
		}
		t.Log(c.NetworkType(), c.Priority(), c)
	}))
	require.NoError(t, agent.Gather(agentGatherOptions...))

	<-candidateGathered.Done()

	require.NoError(t, agent.Close())
	aClosed = true

	// Once for each configured STUN server.
	require.Equal(t, numSTUNS, udpMuxSrflx.getXORMappedAddrUsedTimes, "expected times that GetXORMappedAddr should be called")
	// The ufrag is removed once when the agent is closed.
	require.Equal(t, 1, udpMuxSrflx.removeConnByUfragTimes, "expected times that RemoveConnByUfrag should be called")
	// Once for each configured STUN server.
	require.Equal(t, numSTUNS, udpMuxSrflx.getConnForURLTimes, "expected times that GetConnForURL should be called")
}

type universalUDPMuxMock struct {
	UDPMux
	getXORMappedAddrUsedTimes int
	removeConnByUfragTimes    int
	getConnForURLTimes        int
	mu                        sync.Mutex
	conn                      *net.UDPConn
}

func (m *universalUDPMuxMock) GetRelayedAddr(net.Addr, time.Duration) (*net.Addr, error) {
	return nil, errNotImplemented
}

func (m *universalUDPMuxMock) GetConnForURL(string, string, net.Addr) (net.PacketConn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.getConnForURLTimes++

	return m.conn, nil
}

func (m *universalUDPMuxMock) GetXORMappedAddr(net.Addr, time.Duration) (*stun.XORMappedAddress, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.getXORMappedAddrUsedTimes++

	return &stun.XORMappedAddress{IP: net.IP{100, 64, 0, 1}, Port: 77878}, nil
}

func (m *universalUDPMuxMock) RemoveConnByUfrag(string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeConnByUfragTimes++
}

func (m *universalUDPMuxMock) GetListenAddresses() []net.Addr {
	return []net.Addr{m.conn.LocalAddr()}
}

func TestShouldFilterLocationTrackedIP(t *testing.T) {
	linkLocal := netip.MustParseAddr("fe80::1")
	globalV6 := netip.MustParseAddr("2001:db8::1")
	ipv4 := netip.MustParseAddr("192.0.2.1")

	require.True(t, shouldFilterLocationTrackedIP(linkLocal))
	require.False(t, shouldFilterLocationTrackedIP(globalV6))
	require.False(t, shouldFilterLocationTrackedIP(ipv4))
}

func TestShouldFilterLocationTracked(t *testing.T) {
	require.True(t, shouldFilterLocationTracked(net.ParseIP("fe80::abcd")))
	require.False(t, shouldFilterLocationTracked(net.ParseIP("2001:db8::abcd")))
	require.False(t, shouldFilterLocationTracked(net.ParseIP("192.0.2.10")))
	require.False(t, shouldFilterLocationTracked(net.IP{}))
}

type stubPacketConn struct {
	addr   net.Addr
	closed bool
	mu     sync.Mutex
}

func newStubPacketConn(addr net.Addr) *stubPacketConn {
	if addr == nil {
		addr = &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	}

	return &stubPacketConn{addr: addr}
}

func (s *stubPacketConn) ReadFrom(_ []byte) (int, net.Addr, error) {
	return 0, s.addr, io.EOF
}

func (s *stubPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}

func (s *stubPacketConn) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true

	return nil
}

func (s *stubPacketConn) LocalAddr() net.Addr { return s.addr }

func (s *stubPacketConn) SetDeadline(time.Time) error      { return nil }
func (s *stubPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (s *stubPacketConn) SetWriteDeadline(time.Time) error { return nil }

type relayLifecyclePacketConn struct {
	addr       net.Addr
	closed     atomic.Bool
	closeCount atomic.Int32
	writeCount atomic.Int32
	closedCh   chan struct{}
	closeOnce  sync.Once
}

func newRelayLifecyclePacketConn(addr net.Addr) *relayLifecyclePacketConn {
	if addr == nil {
		addr = &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	}

	return &relayLifecyclePacketConn{
		addr:     addr,
		closedCh: make(chan struct{}),
	}
}

func (c *relayLifecyclePacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closedCh

	return 0, c.addr, io.EOF
}

func (c *relayLifecyclePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	c.writeCount.Add(1)

	return len(p), nil
}

func (c *relayLifecyclePacketConn) Close() error {
	c.closed.Store(true)
	c.closeCount.Add(1)
	c.closeOnce.Do(func() {
		close(c.closedCh)
	})

	return nil
}

func (c *relayLifecyclePacketConn) LocalAddr() net.Addr              { return c.addr }
func (c *relayLifecyclePacketConn) SetDeadline(time.Time) error      { return nil }
func (c *relayLifecyclePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *relayLifecyclePacketConn) SetWriteDeadline(time.Time) error { return nil }

type mockUDPMux struct {
	listenAddrs []net.Addr
	mu          sync.Mutex
	conns       []*stubPacketConn
}

func newMockUDPMux(addrs []net.Addr) *mockUDPMux {
	return &mockUDPMux{listenAddrs: addrs}
}

func (m *mockUDPMux) GetConn(string, net.Addr) (net.PacketConn, error) {
	conn := newStubPacketConn(m.listenAddrs[0])
	m.mu.Lock()
	m.conns = append(m.conns, conn)
	m.mu.Unlock()

	return conn, nil
}

func (m *mockUDPMux) RemoveConnByUfrag(string) {}

func (m *mockUDPMux) GetListenAddresses() []net.Addr {
	return m.listenAddrs
}

func (m *mockUDPMux) Close() error { return nil }

func (m *mockUDPMux) connCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()

	return len(m.conns)
}

type gatedUDPMux struct {
	addr        net.Addr
	gathering   chan struct{}
	release     chan struct{}
	releaseOnce sync.Once
	ufrag       chan string
}

func newGatedUDPMux(addr net.Addr) *gatedUDPMux {
	return &gatedUDPMux{
		addr:      addr,
		gathering: make(chan struct{}),
		release:   make(chan struct{}),
		ufrag:     make(chan string, 1),
	}
}

func (m *gatedUDPMux) GetConn(ufrag string, _ net.Addr) (net.PacketConn, error) {
	m.ufrag <- ufrag

	return newStubPacketConn(m.addr), nil
}

func (m *gatedUDPMux) RemoveConnByUfrag(string) {}

func (m *gatedUDPMux) GetListenAddresses() []net.Addr {
	close(m.gathering)
	<-m.release

	return []net.Addr{m.addr}
}

func (m *gatedUDPMux) Close() error { return nil }
func (m *gatedUDPMux) Release()     { m.releaseOnce.Do(func() { close(m.release) }) }

func TestGatherUsesStartingUfragAcrossRestart(t *testing.T) {
	defer test.CheckRoutines(t)()
	defer test.TimeOut(5 * time.Second).Stop()

	mux := newGatedUDPMux(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 4000})
	agentGatherOptions := []GatherOption{WithNetworkTypes([]NetworkType{NetworkTypeUDP4}), WithCandidateTypes([]CandidateType{CandidateTypeHost})}
	agent, err := NewAgent(WithNet(newHostGatherNet(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 1)})), WithUDPMux(mux), WithMulticastDNSMode(MulticastDNSModeDisabled))
	require.NoError(t, err)
	defer func() { require.NoError(t, agent.Close()) }()
	defer mux.Release()

	require.NoError(t, agent.OnCandidate(func(Candidate) {}))
	require.NoError(t, agent.Gather(agentGatherOptions...))
	startingUfrag, _, err := agent.GetLocalUserCredentials()
	require.NoError(t, err)
	<-mux.gathering

	require.NoError(t, agent.Gather(WithCandidateTypes(nil), WithLocalCredentials("", "")))
	mux.Release()
	require.Equal(t, startingUfrag, <-mux.ufrag)
}

type sequencedUDPMux struct {
	passes       [][]net.Addr
	gateFirst    bool
	firstEntered chan struct{}
	firstRelease chan struct{}
	releaseOnce  sync.Once

	mu                       sync.Mutex
	invocations              int
	events                   []string
	firstDone                <-chan struct{}
	firstDoneBeforeSecondUse bool
}

func newSequencedUDPMux(gateFirst bool, passes ...[]net.Addr) *sequencedUDPMux {
	return &sequencedUDPMux{
		passes:       passes,
		gateFirst:    gateFirst,
		firstEntered: make(chan struct{}),
		firstRelease: make(chan struct{}),
	}
}

func (m *sequencedUDPMux) setFirstDone(done <-chan struct{}) {
	m.mu.Lock()
	m.firstDone = done
	m.mu.Unlock()
}

func (m *sequencedUDPMux) releaseFirst() {
	m.releaseOnce.Do(func() { close(m.firstRelease) })
}

func (m *sequencedUDPMux) GetConn(_ string, addr net.Addr) (net.PacketConn, error) {
	return newStubPacketConn(addr), nil
}

func (m *sequencedUDPMux) RemoveConnByUfrag(string) {}

func (m *sequencedUDPMux) GetListenAddresses() []net.Addr {
	m.mu.Lock()
	pass := m.invocations
	m.invocations++
	if pass >= len(m.passes) {
		m.mu.Unlock()

		return nil
	}
	if pass == 1 && m.firstDone != nil {
		select {
		case <-m.firstDone:
			m.firstDoneBeforeSecondUse = true
		default:
		}
	}
	m.events = append(m.events, fmt.Sprintf("pass%d-enter", pass+1))
	addrs := slices.Clone(m.passes[pass])
	gate := pass == 0 && m.gateFirst
	m.mu.Unlock()

	if gate {
		close(m.firstEntered)
		<-m.firstRelease
	}

	m.mu.Lock()
	m.events = append(m.events, fmt.Sprintf("pass%d-release", pass+1))
	m.mu.Unlock()

	return addrs
}

func (m *sequencedUDPMux) Close() error { return nil }

func (m *sequencedUDPMux) recordedEvents() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	return slices.Clone(m.events)
}

func (m *sequencedUDPMux) sawFirstDoneBeforeSecondUse() bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.firstDoneBeforeSecondUse
}

func captureGatherDone(t *testing.T, agent *Agent) <-chan struct{} {
	t.Helper()

	var done <-chan struct{}
	require.NoError(t, agent.loop.Run(agent.loop, func(context.Context) {
		done = agent.gatherCandidateDone
	}))
	require.NotNil(t, done)

	return done
}

func TestGatherSupersededPassSuppressesCompletion(t *testing.T) {
	defer test.CheckRoutines(t)()
	defer test.TimeOut(5 * time.Second).Stop()

	const (
		firstPort  = 4001
		secondPort = 4002
	)
	ip := net.IPv4(10, 0, 0, 1)
	mux := newSequencedUDPMux(
		true,
		[]net.Addr{&net.UDPAddr{IP: ip, Port: firstPort}},
		[]net.Addr{&net.UDPAddr{IP: ip, Port: secondPort}},
	)
	gatherOpts := []GatherOption{
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
		WithCandidateTypes([]CandidateType{CandidateTypeHost}),
	}
	agent, err := NewAgent(
		WithNet(newHostGatherNet(&net.UDPAddr{IP: ip})),
		WithUDPMux(mux),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
	)
	require.NoError(t, err)
	defer func() {
		mux.releaseFirst()
		require.NoError(t, agent.GracefulClose())
	}()

	var (
		streamMu sync.Mutex
		stream   []Candidate
	)
	require.NoError(t, agent.OnCandidate(func(cand Candidate) {
		streamMu.Lock()
		stream = append(stream, cand)
		streamMu.Unlock()
	}))

	require.NoError(t, agent.Gather(gatherOpts...))
	initialUfrag, initialPwd, err := agent.GetLocalUserCredentials()
	require.NoError(t, err)
	firstDone := captureGatherDone(t, agent)
	<-mux.firstEntered

	select {
	case <-firstDone:
		t.Fatal("first gather worker exited before mux release")
	default:
	}

	mux.setFirstDone(firstDone)
	require.NoError(t, agent.Gather(append(slices.Clone(gatherOpts), WithLocalCredentials(initialUfrag, initialPwd))...))
	secondDone := captureGatherDone(t, agent)
	require.Equal(t, []string{"pass1-enter"}, mux.recordedEvents())

	mux.releaseFirst()
	<-firstDone
	<-secondDone

	finalUfrag, finalPwd, err := agent.GetLocalUserCredentials()
	require.NoError(t, err)
	state, err := agent.GetGatheringState()
	require.NoError(t, err)
	savedCandidates, err := agent.GetLocalCandidates()
	require.NoError(t, err)

	require.NoError(t, agent.GracefulClose())

	require.True(t, mux.sawFirstDoneBeforeSecondUse(), "expected first gather worker to exit before second pass used mux")
	require.Equal(t, []string{"pass1-enter", "pass1-release", "pass2-enter", "pass2-release"}, mux.recordedEvents())
	require.Equal(t, initialUfrag, finalUfrag)
	require.Equal(t, initialPwd, finalPwd)
	require.Equal(t, GatheringStateComplete, state)

	savedPorts := make([]int, 0, len(savedCandidates))
	for _, cand := range savedCandidates {
		savedPorts = append(savedPorts, cand.Port())
	}
	require.Equal(t, []int{secondPort}, savedPorts)

	streamMu.Lock()
	received := slices.Clone(stream)
	streamMu.Unlock()

	var (
		streamPorts []int
		nilCount    int
	)
	for _, cand := range received {
		if cand == nil {
			nilCount++
		} else {
			streamPorts = append(streamPorts, cand.Port())
		}
	}
	require.Equal(t, 1, nilCount)
	require.Equal(t, []int{secondPort}, streamPorts)
	require.Len(t, received, 2)
	require.NotNil(t, received[0])
	require.Equal(t, secondPort, received[0].Port())
	require.Nil(t, received[1])
}

func TestGatherQueuedCompletionDeliversFIFOAfterNextGather(t *testing.T) {
	defer test.CheckRoutines(t)()
	defer test.TimeOut(5 * time.Second).Stop()

	const (
		firstPort  = 5001
		secondPort = 5002
	)
	ip := net.IPv4(10, 0, 0, 1)
	// gateIP is absent from hostGatherNet and appears only as a trailing first-pass mux
	// address, so WithIPFilter gates the first-pass producer after it queues the first
	// host candidate and before completeGathering can enqueue its nil completion.
	gateIP := net.IPv4(10, 0, 0, 2)
	mux := newSequencedUDPMux(
		false,
		[]net.Addr{
			&net.UDPAddr{IP: ip, Port: firstPort},
			&net.UDPAddr{IP: gateIP, Port: firstPort},
		},
		[]net.Addr{&net.UDPAddr{IP: ip, Port: secondPort}},
	)
	gatherOpts := []GatherOption{
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
		WithCandidateTypes([]CandidateType{CandidateTypeHost}),
	}

	firstCallbackStarted := make(chan struct{})
	releaseHandler := make(chan struct{})
	abortGate := make(chan struct{})
	var (
		releaseOnce   sync.Once
		abortGateOnce sync.Once
	)
	release := func() { releaseOnce.Do(func() { close(releaseHandler) }) }
	abort := func() { abortGateOnce.Do(func() { close(abortGate) }) }

	var (
		mu        sync.Mutex
		stream    []Candidate
		timeline  []string
		heldFirst bool
	)
	recordEvent := func(event string) {
		mu.Lock()
		timeline = append(timeline, event)
		mu.Unlock()
	}

	agent, err := NewAgent(
		WithNet(newHostGatherNet(&net.UDPAddr{IP: ip})),
		WithUDPMux(mux),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
		WithIPFilter(func(info IPFilterInfo) bool {
			if info.IP.Equal(gateIP) {
				select {
				case <-firstCallbackStarted:
					recordEvent("producer:pass1-after-callback-hold")
				case <-abortGate:
				}

				return false
			}

			return true
		}),
	)
	require.NoError(t, err)
	defer func() {
		abort()
		release()
		require.NoError(t, agent.GracefulClose())
	}()

	require.NoError(t, agent.OnCandidate(func(cand Candidate) {
		mu.Lock()
		stream = append(stream, cand)
		hold := false
		if cand == nil {
			timeline = append(timeline, "deliver:nil")
		} else {
			timeline = append(timeline, fmt.Sprintf("deliver:cand:%d", cand.Port()))
			if !heldFirst {
				heldFirst = true
				hold = true
			}
		}
		mu.Unlock()

		if hold {
			close(firstCallbackStarted)
			<-releaseHandler
		}
	}))

	require.NoError(t, agent.Gather(gatherOpts...))
	firstDone := captureGatherDone(t, agent)
	<-firstCallbackStarted
	<-firstDone
	recordEvent("producer:pass1-complete")

	require.NoError(t, agent.Gather(gatherOpts...))
	recordEvent("call:pass2-returned")
	secondDone := captureGatherDone(t, agent)
	<-secondDone
	recordEvent("producer:pass2-complete")

	recordEvent("handler:release")
	release()
	require.NoError(t, agent.GracefulClose())

	mu.Lock()
	received := slices.Clone(stream)
	gotTimeline := slices.Clone(timeline)
	mu.Unlock()

	require.Len(t, received, 4)
	require.NotNil(t, received[0])
	require.Equal(t, firstPort, received[0].Port())
	require.Nil(t, received[1])
	require.NotNil(t, received[2])
	require.Equal(t, secondPort, received[2].Port())
	require.Nil(t, received[3])

	require.Equal(t, []string{
		fmt.Sprintf("deliver:cand:%d", firstPort),
		"producer:pass1-after-callback-hold",
		"producer:pass1-complete",
		"call:pass2-returned",
		"producer:pass2-complete",
		"handler:release",
		"deliver:nil",
		fmt.Sprintf("deliver:cand:%d", secondPort),
		"deliver:nil",
	}, gotTimeline)
}

type invalidAddrUDPMux struct {
	conn *stubPacketConn
}

func newInvalidAddrUDPMux() *invalidAddrUDPMux {
	return &invalidAddrUDPMux{conn: newStubPacketConn(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 10), Port: 1234})}
}

func (m *invalidAddrUDPMux) GetConn(string, net.Addr) (net.PacketConn, error) {
	return m.conn, nil
}

func (m *invalidAddrUDPMux) RemoveConnByUfrag(string) {}

func (m *invalidAddrUDPMux) GetListenAddresses() []net.Addr {
	return []net.Addr{&net.UDPAddr{IP: nil, Port: 1234}}
}

func (m *invalidAddrUDPMux) Close() error { return nil }

type mockUniversalUDPMux struct {
	*mockUDPMux
	xorAddr *stun.XORMappedAddress
}

func newMockUniversalUDPMux(addrs []net.Addr, xorAddr *stun.XORMappedAddress) *mockUniversalUDPMux {
	return &mockUniversalUDPMux{mockUDPMux: newMockUDPMux(addrs), xorAddr: xorAddr}
}

func (m *mockUniversalUDPMux) GetXORMappedAddr(net.Addr, time.Duration) (*stun.XORMappedAddress, error) {
	return m.xorAddr, nil
}

func (m *mockUniversalUDPMux) GetRelayedAddr(net.Addr, time.Duration) (*net.Addr, error) {
	return nil, errNotImplemented
}

func (m *mockUniversalUDPMux) GetConnForURL(ufrag string, url string, addr net.Addr) (net.PacketConn, error) {
	return m.GetConn(ufrag+url, addr)
}

func TestTURNContext(t *testing.T) {
	defer test.CheckRoutines(t)()
	defer test.TimeOut(time.Second * 3).Stop()

	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	skipOnPermission(t, err, "listening for TURN server")

	turnPacketSeen, turnPacketSeenDone := context.WithCancel(context.Background())
	go func() {
		_, _, readErr := listener.ReadFrom(nil)
		assert.NoError(t, readErr)
		assert.NoError(t, listener.Close())
		turnPacketSeenDone()
	}()
	agentGatherOptions := []GatherOption{
		WithNetworkTypes(supportedNetworkTypes()),
		WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeTURN, Proto: stun.ProtoTypeUDP, Host: localhostIPStr, Port: portFromAddr(t, listener.LocalAddr()), Username: "username", Password: "password"}}),
		WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
	}
	agent, err := NewAgent()
	require.NoError(t, err)

	require.NoError(t, agent.OnCandidate(func(Candidate) {}))

	require.NoError(t, agent.Gather(agentGatherOptions...))
	<-turnPacketSeen.Done()
	assert.NoError(t, agent.Close())
}

func TestAddressRewritePortSrflx(t *testing.T) {
	stunURI := &stun.URI{
		Scheme: stun.SchemeTypeSTUN,
		Host:   "127.0.0.1",
		Port:   3478,
	}
	relatedAddr := &net.UDPAddr{IP: net.IP{10, 0, 0, 1}, Port: 49000}
	srflxAddr := &stun.XORMappedAddress{
		IP:   net.IP{203, 0, 113, 5},
		Port: 50000,
	}

	udpMuxSrflx := newMockUniversalUDPMux([]net.Addr{relatedAddr}, srflxAddr)
	agent, err := NewAgent(
		WithNet(newStubNet(t)),
		WithUDPMuxSrflx(udpMuxSrflx),
		WithAddressRewriteRules(AddressRewriteRule{
			External:        []string{"203.0.113.5"},
			AsCandidateType: CandidateTypeServerReflexive,
			OriginalPort:    50000,
			NewPort:         50001,
		}),
	)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, agent.Close())
	}()

	require.NoError(t, agent.OnCandidate(func(Candidate) {}))

	agent.gatherCandidatesSrflxUDPMux(
		context.Background(), []*stun.URI{stunURI}, []NetworkType{NetworkTypeUDP4},
		agent.gatherGeneration, agent.localUfrag,
	)

	candidates, err := agent.GetLocalCandidates()
	require.NoError(t, err)
	require.Len(t, candidates, 1)

	for _, cand := range candidates {
		srflx, ok := cand.(*CandidateServerReflexive)
		require.True(t, ok)
		require.Equal(t, 50001, srflx.Port())
	}
}

func TestAddressRewritePort(t *testing.T) {
	mux := newMockUDPMux([]net.Addr{&net.UDPAddr{IP: net.IP{10, 0, 0, 1}, Port: 1234}})
	agentGatherOptions := []GatherOption{
		WithCandidateTypes([]CandidateType{CandidateTypeHost}),
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
	}
	agent, err := NewAgent(
		WithNet(newStubNet(t)),
		WithUDPMux(mux),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
		WithAddressRewriteRules(AddressRewriteRule{
			External:        []string{"203.0.113.1"},
			Local:           "10.0.0.1",
			AsCandidateType: CandidateTypeHost,
			Mode:            AddressRewriteReplace,
			NewPort:         4321,
		}),
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, agent.Close())
	})

	candidates := make(chan Candidate, 1)
	require.NoError(t, agent.OnCandidate(func(candidate Candidate) {
		if candidate == nil {
			close(candidates)

			return
		}
		candidates <- candidate
	}))

	require.NoError(t, agent.Gather(agentGatherOptions...))
	candidate, ok := <-candidates
	require.True(t, ok)
	assert.Equal(t, "203.0.113.1", candidate.Address())
	assert.Equal(t, 4321, candidate.Port())
	assert.Equal(t, CandidateTypeHost, candidate.Type())
	_, ok = <-candidates
	require.False(t, ok)
}

func TestVNetGather(t *testing.T) {
	defer test.CheckRoutines(t)()

	loggerFactory := logging.NewDefaultLoggerFactory()

	t.Run("No local IP address", func(t *testing.T) {
		n, err := vnet.NewNet(&vnet.NetConfig{})
		require.NoError(t, err)

		a, err := NewAgent(WithNet(n))
		require.NoError(t, err)
		defer func() {
			require.NoError(t, a.Close())
		}()

		_, localIPs, err := localInterfaces(a.net, a.interfaceFilter, a.hostIPFilter(), []NetworkType{NetworkTypeUDP4}, false)
		require.Empty(t, localIPs)
		require.NoError(t, err)
	})

	t.Run("Gather a dynamic IP address", func(t *testing.T) {
		cider := "1.2.3.0/24"
		_, ipNet, err := net.ParseCIDR(cider)
		require.NoError(t, err)

		router, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: cider, LoggerFactory: loggerFactory})
		require.NoError(t, err)

		nw, err := vnet.NewNet(&vnet.NetConfig{})
		require.NoError(t, err)

		require.NoError(t, router.AddNet(nw))

		a, err := NewAgent(WithNet(nw))
		require.NoError(t, err)
		defer func() {
			require.NoError(t, a.Close())
		}()

		_, localAddrs, err := localInterfaces(a.net, a.interfaceFilter, a.hostIPFilter(), []NetworkType{NetworkTypeUDP4}, false)
		require.Len(t, localAddrs, 1)
		require.NoError(t, err)

		for _, addr := range localAddrs {
			require.False(t, addr.addr.IsLoopback())
			require.True(t, ipNet.Contains(addr.addr.AsSlice()))
		}
	})

	t.Run("listenUDP", func(t *testing.T) {
		router, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "1.2.3.0/24", LoggerFactory: loggerFactory})
		require.NoError(t, err)

		nw, err := vnet.NewNet(&vnet.NetConfig{})
		require.NoError(t, err)

		require.NoError(t, router.AddNet(nw))

		agent, err := NewAgent(WithNet(nw))
		require.NoError(t, err)
		defer func() {
			require.NoError(t, agent.Close())
		}()

		_, localAddrs, err := localInterfaces(agent.net, agent.interfaceFilter, agent.hostIPFilter(), []NetworkType{NetworkTypeUDP4}, false)
		require.NotEmpty(t, localAddrs)
		require.NoError(t, err)

		ip := localAddrs[0].addr.AsSlice()

		conn, err := listenUDPInPortRange(agent.net, agent.log, 0, 0, udp, &net.UDPAddr{IP: ip, Port: 0})
		require.NoError(t, err)
		require.NotNil(t, conn)
		require.NoError(t, conn.Close())

		_, err = listenUDPInPortRange(agent.net, agent.log, 4999, 5000, udp, &net.UDPAddr{IP: ip, Port: 0})
		require.ErrorIs(t, ErrPort, err)

		conn, err = listenUDPInPortRange(agent.net, agent.log, 5000, 5000, udp, &net.UDPAddr{IP: ip, Port: 0})
		require.NoError(t, err)
		require.NotNil(t, conn)
		defer func() {
			require.NoError(t, conn.Close())
		}()

		_, port, err := net.SplitHostPort(conn.LocalAddr().String())

		require.NoError(t, err)
		require.Equal(t, "5000", port)
	})
}

func gatherForRewriteTest(t *testing.T, agent *Agent, options ...GatherOption) []Candidate {
	t.Helper()

	done := make(chan struct{})
	var mu sync.Mutex
	var emitted []string
	require.NoError(t, agent.OnCandidate(func(candidate Candidate) {
		mu.Lock()
		defer mu.Unlock()
		if candidate == nil {
			close(done)

			return
		}
		emitted = append(emitted, candidate.Marshal())
	}))
	require.NoError(t, agent.Gather(options...))
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "candidate gathering did not complete")
	}
	candidates, err := agent.GetLocalCandidates()
	require.NoError(t, err)
	stored := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		stored = append(stored, candidate.Marshal())
	}
	mu.Lock()
	defer mu.Unlock()
	require.ElementsMatch(t, emitted, stored, "callbacks must report every stored candidate")

	return candidates
}

func TestVNetGatherNAT1To1SocketAddresses(t *testing.T) {
	defer test.CheckRoutines(t)()

	router, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "10.0.0.0/24", LoggerFactory: logging.NewDefaultLoggerFactory()})
	require.NoError(t, err)
	nw, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{"10.0.0.1", "10.0.0.2"}})
	require.NoError(t, err)
	require.NoError(t, router.AddNet(nw))
	agentGatherOptions := []GatherOption{
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
		WithCandidateTypes([]CandidateType{CandidateTypeHost}),
	}
	agent, err := NewAgent(
		WithNet(nw),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
		WithAddressRewriteRules(AddressRewriteRule{External: []string{"1.2.3.4"}, Local: "10.0.0.1"}, AddressRewriteRule{External: []string{"1.2.3.5"}, Local: "10.0.0.2"}),
	)
	require.NoError(t, err)
	defer func() { require.NoError(t, agent.Close()) }()

	candidates := gatherForRewriteTest(t, agent, agentGatherOptions...)
	require.Len(t, candidates, 2)
	want := map[string]string{"1.2.3.4": "10.0.0.1", "1.2.3.5": "10.0.0.2"}
	for _, candidate := range candidates {
		host, ok := candidate.(*CandidateHost)
		require.True(t, ok)
		localAddr, ok := host.conn.LocalAddr().(*net.UDPAddr)
		require.True(t, ok)
		require.Contains(t, want, candidate.Address())
		require.Equal(t, want[candidate.Address()], localAddr.IP.String())
		require.Equal(t, localAddr.Port, candidate.Port())
		delete(want, candidate.Address())
	}
	require.Empty(t, want)
}

func TestGatherAddressRewriteSrflxModes(t *testing.T) {
	defer test.CheckRoutines(t)()

	router, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "10.0.0.0/24", LoggerFactory: logging.NewDefaultLoggerFactory()})
	require.NoError(t, err)
	nw, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{"10.0.0.1"}})
	require.NoError(t, err)
	require.NoError(t, router.AddNet(nw))

	for _, testCase := range []struct {
		name string
		mode AddressRewriteMode
	}{
		{name: "append", mode: AddressRewriteAppend},
		{name: "replace", mode: AddressRewriteReplace},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			mux := newMockUniversalUDPMux([]net.Addr{&net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 2345}}, &stun.XORMappedAddress{IP: net.ParseIP("198.51.100.10"), Port: 5000})
			agentGatherOptions := []GatherOption{
				WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
				WithCandidateTypes([]CandidateType{CandidateTypeServerReflexive}),
				WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeSTUN, Host: "127.0.0.1", Port: 3478}}),
			}
			agent, err := NewAgent(
				WithNet(nw),
				WithMulticastDNSMode(MulticastDNSModeDisabled),
				WithUDPMuxSrflx(mux),
				WithAddressRewriteRules(AddressRewriteRule{External: []string{"203.0.113.50"}, AsCandidateType: CandidateTypeServerReflexive, Mode: testCase.mode}),
			)
			require.NoError(t, err)

			defer func() { require.NoError(t, agent.Close()) }()

			candidates := gatherForRewriteTest(t, agent, agentGatherOptions...)
			addresses := make([]string, 0, len(candidates))
			for _, candidate := range candidates {
				require.Equal(t, CandidateTypeServerReflexive, candidate.Type())
				addresses = append(addresses, candidate.Address())
			}
			expected := []string{"203.0.113.50"}
			if testCase.mode == AddressRewriteAppend {
				expected = append(expected, "198.51.100.10")
				require.Equal(t, 1, mux.connCount(), "append must still use STUN")
			} else {
				require.Zero(t, mux.connCount(), "replace must skip STUN")
			}
			require.ElementsMatch(t, expected, addresses)
		})
	}
}

func TestVNetGatherWithInterfaceFilter(t *testing.T) {
	defer test.CheckRoutines(t)()

	loggerFactory := logging.NewDefaultLoggerFactory()
	router, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "1.2.3.0/24", LoggerFactory: loggerFactory})
	require.NoError(t, err)

	nw, err := vnet.NewNet(&vnet.NetConfig{})
	require.NoError(t, err)
	require.NoError(t, router.AddNet(nw))

	t.Run("InterfaceFilter should exclude the interface", func(t *testing.T) {
		agent, err := NewAgent(WithNet(nw), WithInterfaceFilter(func(interfaceName string) (keep bool) {
			require.Equal(t, "eth0", interfaceName)

			return false
		}))
		require.NoError(t, err)
		defer func() {
			require.NoError(t, agent.Close())
		}()

		_, localIPs, err := localInterfaces(agent.net, agent.interfaceFilter, agent.hostIPFilter(), []NetworkType{NetworkTypeUDP4}, false)
		require.NoError(t, err)
		require.Empty(t, localIPs)
	})

	t.Run("IPFilter should exclude the IP", func(t *testing.T) {
		agent, err := NewAgent(WithNet(nw), WithIPFilter(func(params IPFilterInfo) (keep bool) {
			ip := params.IP
			require.Equal(t, net.IP{1, 2, 3, 1}, ip)

			return false
		}))
		require.NoError(t, err)
		defer func() {
			require.NoError(t, agent.Close())
		}()

		_, localIPs, err := localInterfaces(agent.net, agent.interfaceFilter, agent.hostIPFilter(), []NetworkType{NetworkTypeUDP4}, false)
		require.NoError(t, err)
		require.Empty(t, localIPs)
	})

	t.Run("InterfaceFilter should not exclude the interface", func(t *testing.T) {
		agent, err := NewAgent(WithNet(nw), WithInterfaceFilter(func(interfaceName string) (keep bool) {
			require.Equal(t, "eth0", interfaceName)

			return true
		}))
		require.NoError(t, err)
		defer func() {
			require.NoError(t, agent.Close())
		}()

		_, localIPs, err := localInterfaces(agent.net, agent.interfaceFilter, agent.hostIPFilter(), []NetworkType{NetworkTypeUDP4}, false)
		require.NoError(t, err)
		require.Len(t, localIPs, 1)
	})
}

func TestGatherRelayWithVNet(t *testing.T) {
	defer test.CheckRoutines(t)()

	loggerFactory := logging.NewDefaultLoggerFactory()

	router, err := vnet.NewRouter(&vnet.RouterConfig{CIDR: "10.0.0.0/24", LoggerFactory: loggerFactory})
	require.NoError(t, err)

	clientNet, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{"10.0.0.2"}})
	require.NoError(t, err)

	serverNet, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{"10.0.0.3"}})
	require.NoError(t, err)

	require.NoError(t, router.AddNet(clientNet))
	require.NoError(t, router.AddNet(serverNet))
	require.NoError(t, router.Start())
	defer func() {
		require.NoError(t, router.Stop())
	}()

	turnAddr := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 3), Port: 3478}
	serverConn, err := serverNet.ListenPacket("udp4", turnAddr.String())
	require.NoError(t, err)

	relayGenerator := &turn.RelayAddressGeneratorStatic{RelayAddress: turnAddr.IP, Address: turnAddr.IP.String(), Net: serverNet}

	const (
		turnRealm = "pion.ly"
		turnUser  = "user"
		turnPass  = "pass"
	)

	server, err := turn.NewServer(turn.ServerConfig{
		LoggerFactory:     loggerFactory,
		Realm:             turnRealm,
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: serverConn, RelayAddressGenerator: relayGenerator}},
		AuthHandler: func(ra *turn.RequestAttributes) (userID string, key []byte, ok bool) {
			if ra.Username != turnUser {
				return "", nil, false
			}

			return ra.Username, turn.GenerateAuthKey(ra.Username, ra.Realm, turnPass), true
		},
	})
	require.NoError(t, err)
	defer func() {
		require.NoError(t, server.Close())
	}()
	agentGatherOptions := []GatherOption{
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
		WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
		WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeTURN, Host: turnAddr.IP.String(), Port: turnAddr.Port, Username: turnUser, Password: turnPass, Proto: stun.ProtoTypeUDP}}),
	}
	agent, err := NewAgent(
		WithNet(clientNet),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
	)
	require.NoError(t, err)

	defer func() {
		require.NoError(t, agent.Close())
	}()

	relayCandidates := make(chan Candidate, 1)
	done := make(chan struct{})
	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c == nil {
			close(done)

			return
		}

		if c.Type() == CandidateTypeRelay {
			select {
			case relayCandidates <- c:
			default:
			}
		}
	}))

	require.NoError(t, agent.Gather(agentGatherOptions...))

	select {
	case cand := <-relayCandidates:
		require.Equal(t, CandidateTypeRelay, cand.Type())
		require.Equal(t, "10.0.0.3", cand.Address())
	case <-done:
		require.Fail(t, "gathering finished without relay candidate")
	case <-time.After(5 * time.Second):
		require.Fail(t, "timeout waiting for relay candidate")
	}
}

func TestVNetGather_TURNConnectionLeak(t *testing.T) {
	defer test.CheckRoutines(t)()

	turnServerURL := &stun.URI{Scheme: stun.SchemeTypeTURN, Host: vnetSTUNServerIP, Port: vnetSTUNServerPort, Username: "user", Password: "pass", Proto: stun.ProtoTypeUDP}

	// buildVNet with a Symmetric NATs for both LANs
	natType := &vnet.NATType{MappingBehavior: vnet.EndpointAddrPortDependent, FilteringBehavior: vnet.EndpointAddrPortDependent}
	v, err := buildVNet(natType, natType)

	require.NoError(t, err, "should succeed")
	defer v.close()
	cfg0GatherOptions := []GatherOption{WithURLs([]*stun.URI{turnServerURL}), WithNetworkTypes(supportedNetworkTypes())}
	cfg0 := []AgentOption{WithMulticastDNSMode(MulticastDNSModeDisabled), WithAddressRewriteRules(AddressRewriteRule{External: []string{vnetGlobalIPA}, AsCandidateType: CandidateTypeHost}), WithNet(v.net0)}
	aAgent, err := NewAgent(cfg0...)
	require.NoError(t, err, "should succeed")

	defer func() {
		// Assert relay conn leak on close.
		require.NoError(t, aAgent.Close())
	}()

	aAgent.gatherCandidatesRelay(context.Background(), mustGatherConfigForAgent(t, aAgent, cfg0GatherOptions...), aAgent.gatherGeneration)
}

var errFirewallBlocked = errors.New("firewall blocked protocol")

type firewallNet struct {
	allowUDP bool
	allowTCP bool

	mu             sync.Mutex
	listenUDPCalls int
	listenPktCalls int
	dialUDPCalls   int
	dialTCPCalls   int
	listenPktAddrs []string
	listenPktNets  []string
	listenUDPNets  []string
	listenUDPAddrs []string
	dialUDPNets    []string
	dialTCPNets    []string
}

func newFirewallNet(allowUDP, allowTCP bool) *firewallNet {
	return &firewallNet{allowUDP: allowUDP, allowTCP: allowTCP}
}

func (n *firewallNet) ListenPacket(network, address string) (net.PacketConn, error) {
	n.mu.Lock()
	n.listenPktCalls++
	n.listenPktNets = append(n.listenPktNets, network)
	n.listenPktAddrs = append(n.listenPktAddrs, address)
	n.mu.Unlock()

	if isUDPNetworkName(network) {
		if !n.allowUDP {
			return nil, errFirewallBlocked
		}

		udpAddr, err := net.ResolveUDPAddr(network, address)
		if err != nil {
			return nil, err
		}

		return newStubPacketConn(udpAddr), nil
	}

	if isTCPNetworkName(network) && !n.allowTCP {
		return nil, errFirewallBlocked
	}

	return nil, transport.ErrNotSupported
}

func (n *firewallNet) ListenUDP(network string, laddr *net.UDPAddr) (transport.UDPConn, error) {
	n.mu.Lock()
	n.listenUDPCalls++
	n.listenUDPNets = append(n.listenUDPNets, network)
	if laddr != nil {
		n.listenUDPAddrs = append(n.listenUDPAddrs, laddr.String())
	} else {
		n.listenUDPAddrs = append(n.listenUDPAddrs, "")
	}
	n.mu.Unlock()

	if !n.allowUDP {
		return nil, errFirewallBlocked
	}

	if laddr == nil {
		laddr = &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	}

	return net.ListenUDP(network, laddr)
}

func (n *firewallNet) ListenTCP(string, *net.TCPAddr) (transport.TCPListener, error) {
	return nil, transport.ErrNotSupported
}

func (n *firewallNet) Dial(string, string) (net.Conn, error) {
	return nil, transport.ErrNotSupported
}

func (n *firewallNet) DialUDP(network string, laddr, raddr *net.UDPAddr) (transport.UDPConn, error) {
	n.mu.Lock()
	n.dialUDPCalls++
	n.dialUDPNets = append(n.dialUDPNets, network)
	n.mu.Unlock()

	if !n.allowUDP {
		return nil, errFirewallBlocked
	}

	return net.DialUDP(network, laddr, raddr)
}

func (n *firewallNet) DialTCP(network string, laddr, raddr *net.TCPAddr) (transport.TCPConn, error) {
	n.mu.Lock()
	n.dialTCPCalls++
	n.dialTCPNets = append(n.dialTCPNets, network)
	n.mu.Unlock()

	if !n.allowTCP {
		return nil, errFirewallBlocked
	}

	return net.DialTCP(network, laddr, raddr)
}

func (n *firewallNet) ResolveIPAddr(network, address string) (*net.IPAddr, error) {
	return net.ResolveIPAddr(network, address)
}

func (n *firewallNet) ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	return net.ResolveUDPAddr(network, address)
}

func (n *firewallNet) ResolveTCPAddr(network, address string) (*net.TCPAddr, error) {
	return net.ResolveTCPAddr(network, address)
}

func (n *firewallNet) Interfaces() ([]*transport.Interface, error) {
	iface := transport.NewInterface(net.Interface{Index: 1, MTU: 1500, Name: "fw0", Flags: net.FlagUp | net.FlagLoopback})
	iface.AddAddress(&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)})

	return []*transport.Interface{iface}, nil
}

func (n *firewallNet) InterfaceByIndex(index int) (*transport.Interface, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Index == index {
			return iface, nil
		}
	}

	return nil, transport.ErrInterfaceNotFound
}

func (n *firewallNet) InterfaceByName(name string) (*transport.Interface, error) {
	ifaces, err := n.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Name == name {
			return iface, nil
		}
	}

	return nil, transport.ErrInterfaceNotFound
}

func (n *firewallNet) CreateDialer(*net.Dialer) transport.Dialer {
	return nil
}

func (n *firewallNet) CreateListenConfig(*net.ListenConfig) transport.ListenConfig {
	return nil
}

func (n *firewallNet) counts() (listenUDP, listenPacket, dialUDP, dialTCP int) {
	n.mu.Lock()
	defer n.mu.Unlock()

	return n.listenUDPCalls, n.listenPktCalls, n.dialUDPCalls, n.dialTCPCalls
}

type firewallProxyDialer struct {
	allowTCP bool

	mu        sync.Mutex
	dialCalls int
}

func (d *firewallProxyDialer) Dial(network, _ string) (net.Conn, error) {
	d.mu.Lock()
	d.dialCalls++
	d.mu.Unlock()

	if !isTCPNetworkName(network) || !d.allowTCP {
		return nil, errFirewallBlocked
	}

	return &matrixTCPConn{local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}, remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3478}}, nil
}

func (d *firewallProxyDialer) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.dialCalls
}

type matrixTCPConn struct {
	local  net.Addr
	remote net.Addr
}

func (c *matrixTCPConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *matrixTCPConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *matrixTCPConn) Close() error                     { return nil }
func (c *matrixTCPConn) LocalAddr() net.Addr              { return c.local }
func (c *matrixTCPConn) RemoteAddr() net.Addr             { return c.remote }
func (c *matrixTCPConn) SetDeadline(time.Time) error      { return nil }
func (c *matrixTCPConn) SetReadDeadline(time.Time) error  { return nil }
func (c *matrixTCPConn) SetWriteDeadline(time.Time) error { return nil }

func isUDPNetworkName(network string) bool {
	return strings.HasPrefix(network, "udp")
}

func isTCPNetworkName(network string) bool {
	return strings.HasPrefix(network, "tcp")
}

func mustGatherConfig(tb testing.TB, options ...GatherOption) *gatherConfig {
	tb.Helper()
	config, err := newGatherConfig(options...)
	require.NoError(tb, err)

	return config
}

func gatherAndCollectCandidates(t *testing.T, agent *Agent, options ...GatherOption) []Candidate {
	t.Helper()

	var (
		mu         sync.Mutex
		candidates []Candidate
		done       = make(chan struct{})
	)

	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c == nil {
			close(done)

			return
		}

		mu.Lock()
		candidates = append(candidates, c)
		mu.Unlock()
	}))

	require.NoError(t, agent.Gather(options...))

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		assert.FailNow(t, "candidate gathering did not finish in time")
	}

	mu.Lock()
	defer mu.Unlock()

	out := make([]Candidate, len(candidates))
	copy(out, candidates)

	return out
}

func TestTransportFilteringRelayMatrix(t *testing.T) {
	defer test.CheckRoutines(t)()

	type testCase struct {
		name string

		allowUDP bool
		allowTCP bool

		networkTypes []NetworkType
		turnScheme   stun.SchemeType
		turnProto    stun.ProtoType
		turnAllowed  []NetworkType

		expectFactoryMinCalls int
		expectRelayCandidate  bool
	}

	testCases := []testCase{
		{name: "tcp-only firewall with udp relay config and TURN/TCP gathers relay", allowUDP: false, allowTCP: true, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURN, turnProto: stun.ProtoTypeTCP, expectFactoryMinCalls: 1, expectRelayCandidate: true},
		{name: "udp-only firewall with udp-only config and TURN/UDP gathers relay", allowUDP: true, allowTCP: false, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURN, turnProto: stun.ProtoTypeUDP, expectFactoryMinCalls: 1, expectRelayCandidate: true},
		{name: "tcp-only candidate config skips relay gathering", allowUDP: false, allowTCP: true, networkTypes: []NetworkType{NetworkTypeTCP4}, turnScheme: stun.SchemeTypeTURN, turnProto: stun.ProtoTypeUDP, expectFactoryMinCalls: 0, expectRelayCandidate: false},
		{name: "udp relay config with TURN/TCP fails when tcp blocked by firewall", allowUDP: true, allowTCP: false, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURN, turnProto: stun.ProtoTypeTCP, expectFactoryMinCalls: 0, expectRelayCandidate: false},
		{name: "tcp-only firewall with udp relay config and TURNS/TCP gathers relay", allowUDP: false, allowTCP: true, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURNS, turnProto: stun.ProtoTypeTCP, expectFactoryMinCalls: 1, expectRelayCandidate: true},
		{name: "tcp-only config with TURN URL without transport param defaults to UDP and is filtered", allowUDP: false, allowTCP: true, networkTypes: []NetworkType{NetworkTypeTCP4}, turnScheme: stun.SchemeTypeTURN, turnProto: stun.ProtoTypeUnknown, expectFactoryMinCalls: 0, expectRelayCandidate: false},
		{name: "udp-only config with TURN URL without transport param defaults to UDP and gathers relay", allowUDP: true, allowTCP: false, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURN, turnProto: stun.ProtoTypeUnknown, expectFactoryMinCalls: 1, expectRelayCandidate: true},
		{name: "udp relay config with TURNS URL without transport param defaults to TCP and gathers relay", allowUDP: false, allowTCP: true, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURNS, turnProto: stun.ProtoTypeUnknown, expectFactoryMinCalls: 1, expectRelayCandidate: true},
		{name: "udp-only config with TURNS URL without transport param defaults to TCP and is filtered", allowUDP: true, allowTCP: false, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURNS, turnProto: stun.ProtoTypeUnknown, expectFactoryMinCalls: 0, expectRelayCandidate: false},
		{name: "TURN/TCP URL blocked by TURN transport option allowing UDP only", allowUDP: false, allowTCP: true, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURN, turnProto: stun.ProtoTypeTCP, turnAllowed: []NetworkType{NetworkTypeUDP4}, expectFactoryMinCalls: 0, expectRelayCandidate: false},
		{name: "TURNS default TCP allowed by TURN transport option", allowUDP: false, allowTCP: true, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURNS, turnProto: stun.ProtoTypeUnknown, turnAllowed: []NetworkType{NetworkTypeTCP4}, expectFactoryMinCalls: 1, expectRelayCandidate: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			netFW := newFirewallNet(tc.allowUDP, tc.allowTCP)
			proxyDialer := &firewallProxyDialer{allowTCP: tc.allowTCP}

			url := &stun.URI{Scheme: tc.turnScheme, Proto: tc.turnProto, Host: "127.0.0.1", Port: 3478, Username: "user", Password: "pass"}
			optsGatherOptions := []GatherOption{
				WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
				WithNetworkTypes(tc.networkTypes),
				WithURLs([]*stun.URI{url}),
			}
			opts := []AgentOption{
				WithNet(netFW),
				WithProxyDialer(proxy.Dialer(proxyDialer)),
				WithMulticastDNSMode(MulticastDNSModeDisabled),
				WithIncludeLoopback(),
			}
			if len(tc.turnAllowed) > 0 {
				optsGatherOptions = append(optsGatherOptions, WithTURNTransportProtocols(tc.turnAllowed))
			}

			agent, err := NewAgent(opts...)
			require.NoError(t, err)

			defer func() {
				require.NoError(t, agent.Close())
			}()

			var factoryCalls atomic.Int32
			agent.turnClientFactory = func(*turn.ClientConfig) (turnClient, error) {
				factoryCalls.Add(1)

				return &stubTurnClient{relayConn: newStubPacketConn(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 50), Port: 6000})}, nil
			}

			candidates := gatherAndCollectCandidates(t, agent, optsGatherOptions...)
			relayCandidates := 0
			for _, c := range candidates {
				if c.Type() == CandidateTypeRelay {
					relayCandidates++
					require.True(t, c.NetworkType().IsUDP(), "relay endpoint must be UDP")
				}
			}

			require.GreaterOrEqual(t, int(factoryCalls.Load()), tc.expectFactoryMinCalls)
			if tc.expectRelayCandidate {
				require.Positive(t, relayCandidates)
			} else {
				require.Equal(t, 0, relayCandidates)
			}

			_, _, _, dialTCP := netFW.counts()
			if effectiveURLProtoType(*url) == stun.ProtoTypeTCP {
				tcpAllowedByOption := len(tc.turnAllowed) == 0
				if !tcpAllowedByOption {
					for _, nt := range tc.turnAllowed {
						if nt.IsTCP() {
							tcpAllowedByOption = true

							break
						}
					}
				}

				if tcpAllowedByOption {
					require.Positive(t, proxyDialer.count()+dialTCP, "expected TURN/TCP dial attempt")
				} else {
					require.Equal(t, 0, proxyDialer.count()+dialTCP, "unexpected TURN/TCP dial attempt")
				}
			}
		})
	}
}

func TestTransportFilteringSrflxMatrix(t *testing.T) {
	defer test.CheckRoutines(t)()

	serverListener, err := net.ListenPacket("udp4", localhostIPStr+":0")
	require.NoError(t, err)
	serverPort := portFromAddr(t, serverListener.LocalAddr())
	defer func() {
		_ = serverListener.Close()
	}()

	server, err := turn.NewServer(turn.ServerConfig{Realm: "pion.ly", AuthHandler: optimisticAuthHandler, PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: serverListener, RelayAddressGenerator: &turn.RelayAddressGeneratorNone{Address: localhostIPStr}}}})
	require.NoError(t, err)
	defer func() {
		require.NoError(t, server.Close())
	}()

	type testCase struct {
		name         string
		allowUDP     bool
		networkTypes []NetworkType
		turnScheme   stun.SchemeType
		turnProto    stun.ProtoType
		expectSrflx  bool
	}

	testCases := []testCase{
		{name: "udp allowed and udp config with TURN/UDP gathers srflx", allowUDP: true, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURN, turnProto: stun.ProtoTypeUDP, expectSrflx: true},
		{name: "tcp-only config with TURN/TCP does not gather srflx", allowUDP: false, networkTypes: []NetworkType{NetworkTypeTCP4}, turnScheme: stun.SchemeTypeTURN, turnProto: stun.ProtoTypeTCP, expectSrflx: false},
		{name: "udp config with TURN/TCP transport is filtered for srflx", allowUDP: true, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURN, turnProto: stun.ProtoTypeTCP, expectSrflx: false},
		{name: "udp config with TURN URL without transport param defaults to UDP and gathers srflx", allowUDP: true, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURN, turnProto: stun.ProtoTypeUnknown, expectSrflx: true},
		{name: "udp config with TURNS URL without transport param defaults to TCP and is filtered for srflx", allowUDP: true, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURNS, turnProto: stun.ProtoTypeUnknown, expectSrflx: false},
		{name: "udp config with explicit TURNS/TCP is filtered for srflx", allowUDP: true, networkTypes: []NetworkType{NetworkTypeUDP4}, turnScheme: stun.SchemeTypeTURNS, turnProto: stun.ProtoTypeTCP, expectSrflx: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			netFW := newFirewallNet(tc.allowUDP, true)
			url := &stun.URI{Scheme: tc.turnScheme, Proto: tc.turnProto, Host: localhostIPStr, Port: serverPort, Username: "user", Password: "pass"}
			agentGatherOptions := []GatherOption{WithCandidateTypes([]CandidateType{CandidateTypeServerReflexive}), WithNetworkTypes(tc.networkTypes), WithURLs([]*stun.URI{url})}
			agent, err := NewAgent(WithNet(netFW), WithMulticastDNSMode(MulticastDNSModeDisabled), WithIncludeLoopback(), WithSTUNGatherTimeout(200*time.Millisecond))
			require.NoError(t, err)

			defer func() {
				require.NoError(t, agent.Close())
			}()

			candidates := gatherAndCollectCandidates(t, agent, agentGatherOptions...)
			srflxCandidates := 0
			for _, c := range candidates {
				if c.Type() == CandidateTypeServerReflexive {
					srflxCandidates++
				}
			}

			if tc.expectSrflx {
				require.Positive(t, srflxCandidates)
			} else {
				require.Equal(t, 0, srflxCandidates)
			}
		})
	}
}

func TestTransportFilteringHostMatrix(t *testing.T) {
	defer test.CheckRoutines(t)()

	type testCase struct {
		name         string
		networkTypes []NetworkType
		allowUDP     bool
		useTCPMux    bool
		expectHost   bool
		expectTCP    bool
	}

	testCases := []testCase{
		{name: "udp config gathers udp host candidate", networkTypes: []NetworkType{NetworkTypeUDP4}, allowUDP: true, useTCPMux: false, expectHost: true, expectTCP: false},
		{name: "tcp config gathers tcp host candidate with tcp mux", networkTypes: []NetworkType{NetworkTypeTCP4}, allowUDP: false, useTCPMux: true, expectHost: true, expectTCP: true},
		{name: "tcp config without tcp mux yields no host candidate", networkTypes: []NetworkType{NetworkTypeTCP4}, allowUDP: false, useTCPMux: false, expectHost: false, expectTCP: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			netFW := newFirewallNet(tc.allowUDP, true)
			optsGatherOptions := []GatherOption{
				WithCandidateTypes([]CandidateType{CandidateTypeHost}),
				WithNetworkTypes(tc.networkTypes),
			}
			opts := []AgentOption{
				WithNet(netFW),
				WithMulticastDNSMode(MulticastDNSModeDisabled),
				WithIncludeLoopback(),
			}
			if tc.useTCPMux {
				opts = append(opts, WithTCPMux(&boundTCPMux{localAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 34567}}))
			}

			agent, err := NewAgent(opts...)
			require.NoError(t, err)
			defer func() {
				require.NoError(t, agent.Close())
			}()

			candidates := gatherAndCollectCandidates(t, agent, optsGatherOptions...)
			hostCandidates := 0
			tcpHosts := 0
			for _, c := range candidates {
				if c.Type() != CandidateTypeHost {
					continue
				}

				hostCandidates++
				if c.NetworkType().IsTCP() {
					tcpHosts++
				}
			}

			if tc.expectHost {
				require.Positive(t, hostCandidates)
			} else {
				require.Equal(t, 0, hostCandidates)
			}

			if tc.expectTCP {
				require.Positive(t, tcpHosts)
			}
		})
	}
}

func TestTransportFilteringRelayTCPOnlyFirewallUDPRelayConfigTURNTCP(t *testing.T) {
	defer test.CheckRoutines(t)()

	netFW := newFirewallNet(false, true)
	proxyDialer := &firewallProxyDialer{allowTCP: true}
	agentGatherOptions := []GatherOption{
		WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
		WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeTURN, Proto: stun.ProtoTypeTCP, Host: "turn.example.com", Port: 3478, Username: "user", Password: "pass"}}),
	}
	agent, err := NewAgent(
		WithNet(netFW),
		WithProxyDialer(proxy.Dialer(proxyDialer)),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
		WithIncludeLoopback(),
		WithIPFilter(func(params IPFilterInfo) bool { return params.CandidateType == CandidateTypeRelay }),
	)
	require.NoError(t, err)

	defer func() {
		require.NoError(t, agent.Close())
	}()

	var factoryCalls atomic.Int32
	agent.turnClientFactory = func(*turn.ClientConfig) (turnClient, error) {
		factoryCalls.Add(1)

		return &stubTurnClient{relayConn: newStubPacketConn(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 77), Port: 6100})}, nil
	}

	candidates := gatherAndCollectCandidates(t, agent, agentGatherOptions...)

	require.GreaterOrEqual(t, proxyDialer.count(), 1)
	require.GreaterOrEqual(t, int(factoryCalls.Load()), 1)

	relayCandidates := 0
	for _, c := range candidates {
		if c.Type() != CandidateTypeRelay {
			continue
		}
		relayCandidates++
		require.True(t, c.NetworkType().IsUDP())
	}
	require.Positive(t, relayCandidates)
}

func mustGatherConfigForAgent(tb testing.TB, agent *Agent, options ...GatherOption) *gatherConfig {
	tb.Helper()
	config := mustGatherConfig(tb, options...)
	config.localUfrag, config.mDNSMode = agent.localUfrag, agent.mDNSMode
	_, addrs, err := localInterfaces(agent.net, agent.interfaceFilter, nil, config.networkTypes, agent.includeLoopback)
	require.NoError(tb, err)
	config.localAddrs = addrs

	return config
}

func TestFirstGatherSet0generation(t *testing.T) {
	agent, err := NewAgent(WithNet(newHostGatherNet(nil)), WithMulticastDNSMode(MulticastDNSModeDisabled))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, agent.Close()) })

	candidate, err := NewCandidateHost(&CandidateHostConfig{
		Network: "udp", Address: "192.0.2.1", Port: 1234, Component: ComponentRTP,
	})
	require.NoError(t, err)
	require.NoError(t, agent.AddRemoteCandidate(candidate))
	require.Eventually(t, func() bool {
		candidates, candidatesErr := agent.GetRemoteCandidates()

		return candidatesErr == nil && len(candidates) == 1
	}, time.Second, time.Millisecond)
	require.NoError(t, agent.SetRemoteCredentials("remote-ufrag", "remote-password"))

	const ufrag = "local-ufrag"
	const pwd = "local-password-with-enough-bits"
	gatherAndCollectCandidates(t, agent, WithCandidateTypes(nil), WithLocalCredentials(ufrag, pwd))

	localUfrag, localPwd, err := agent.GetLocalUserCredentials()
	require.NoError(t, err)
	require.Equal(t, ufrag, localUfrag)
	require.Equal(t, pwd, localPwd)
	candidates, err := agent.GetRemoteCandidates()
	require.NoError(t, err)
	require.Equal(t, []Candidate{candidate}, candidates)
	remoteUfrag, remotePwd, err := agent.GetRemoteUserCredentials()
	require.NoError(t, err)
	require.Equal(t, "remote-ufrag", remoteUfrag)
	require.Equal(t, "remote-password", remotePwd)

	gatherAndCollectCandidates(t, agent, WithCandidateTypes(nil), WithLocalCredentials("next-ufrag", pwd))

	candidates, err = agent.GetRemoteCandidates()
	require.NoError(t, err)
	require.Empty(t, candidates)
	remoteUfrag, remotePwd, err = agent.GetRemoteUserCredentials()
	require.NoError(t, err)
	require.Empty(t, remoteUfrag)
	require.Empty(t, remotePwd)
}

func TestIPFilterCandidateType(t *testing.T) {
	for _, allowed := range []CandidateType{CandidateTypeHost, CandidateTypeServerReflexive} {
		t.Run(allowed.String(), func(t *testing.T) {
			agent, err := NewAgent(
				WithNet(newHostGatherNet(nil)), WithIncludeLoopback(),
				WithMulticastDNSMode(MulticastDNSModeDisabled),
				WithIPFilter(func(params IPFilterInfo) bool { return params.IP.IsLoopback() && params.CandidateType == allowed }),
				WithAddressRewriteRules(AddressRewriteRule{External: []string{"198.51.100.1"}, AsCandidateType: CandidateTypeServerReflexive, Mode: AddressRewriteReplace}),
			)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, agent.Close()) })
			candidates := gatherAndCollectCandidates(t, agent,
				WithNetworkTypes([]NetworkType{NetworkTypeUDP4}),
				WithCandidateTypes([]CandidateType{CandidateTypeHost, CandidateTypeServerReflexive}),
			)
			require.NotEmpty(t, candidates)
			for _, candidate := range candidates {
				require.Equal(t, allowed, candidate.Type())
			}
		})
	}
}

type hostBindRecorder struct {
	transport.Net
	attempts []string
}

func (n *hostBindRecorder) ListenUDP(_ string, addr *net.UDPAddr) (transport.UDPConn, error) {
	n.attempts = append(n.attempts, addr.IP.String())

	return nil, errBoom
}

func TestGatherSkipsMappedIPv6InterfaceAddress(t *testing.T) {
	iface := transport.NewInterface(net.Interface{Index: 1, Name: "eth0", Flags: net.FlagUp})
	iface.AddAddress(&net.IPNet{IP: net.ParseIP("::ffff:192.0.2.10"), Mask: net.CIDRMask(120, 128)})
	iface.AddAddress(&net.IPNet{IP: net.ParseIP("192.0.2.11"), Mask: net.CIDRMask(24, 32)})
	network := &hostBindRecorder{Net: &fixedInterfacesNet{
		Net: newHostGatherNet(nil), list: []*transport.Interface{iface},
	}}
	agent, err := NewAgent(WithNet(network), WithMulticastDNSMode(MulticastDNSModeDisabled))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, agent.Close()) })

	gatherAndCollectCandidates(t, agent, WithCandidateTypes([]CandidateType{CandidateTypeHost}),
		WithNetworkTypes([]NetworkType{NetworkTypeUDP4, NetworkTypeUDP6}))
	require.Equal(t, []string{"192.0.2.11"}, network.attempts)
}
