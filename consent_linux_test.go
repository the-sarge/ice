// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ice

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/pion/stun/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func consentListener(t *testing.T, ip string, port int) *UDPMuxDefault {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: port})
	require.NoError(t, err)
	mux, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: socket})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, mux.Close()) })
	return mux
}

func consentAgent(t *testing.T, run func(*Agent)) {
	t.Helper()
	agent, err := NewAgent(WithMulticastDNSMode(MulticastDNSModeDisabled))
	require.NoError(t, err)
	defer func() { require.NoError(t, agent.Close()) }()
	require.NoError(t, agent.loop.Run(agent.loop, func(context.Context) {
		agent.remotePwd = "remote-password"
		agent.setRole(false)
		run(agent)
	}))
}

func sendConsentCheck(agent *Agent, local, remote Candidate) *stun.Message {
	request := stun.MustBuild(stun.BindingRequest, stun.TransactionID)
	agent.sendBindingRequest(request, local, remote)
	return request
}

func checkLateConflict(t *testing.T, agent *Agent, request *stun.Message, failed *CandidatePair) {
	t.Helper()
	assert.Empty(t, agent.pendingBindingRequests)
	conflict := stun.MustBuild(request, stun.BindingError, stun.ErrorCodeAttribute{Code: stun.CodeRoleConflict},
		stun.NewShortTermIntegrity(agent.remotePwd), stun.Fingerprint)
	agent.handleInbound(conflict, failed.Local, failed.Remote.addrPort())
	assert.False(t, agent.isControlling.Load())
	assert.Equal(t, CandidatePairStateFailed, failed.state)
}

func consentAlias(t *testing.T, remote Candidate) *CandidateHost {
	t.Helper()
	alias, err := NewCandidateHost(&CandidateHostConfig{
		Network: "udp", Address: remote.Address(), Port: remote.Port() + 1, Component: 1,
	})
	if err != nil {
		t.Error(err)
		return nil
	}
	alias.setResolvedAddr(remote.addr())
	return alias
}

// Probe the host independently of the production classifier. Only an unavailable
// operation can excuse the positive assertions. Unexpected replies fail the test.
func bindingCapability(t *testing.T) error {
	t.Helper()
	flags := unix.SOCK_CLOEXEC | unix.SOCK_NONBLOCK
	udp, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|flags, 0)
	require.NoError(t, err)
	defer func() { require.NoError(t, unix.Close(udp)) }()
	route, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|flags, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("open NETLINK_ROUTE: %w", err)
	}
	defer func() { require.NoError(t, unix.Close(route)) }()
	udpNS, err := unix.GetsockoptUint64(udp, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if err != nil {
		return fmt.Errorf("UDP SO_NETNS_COOKIE: %w", err)
	}
	routeNS, err := unix.GetsockoptUint64(route, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if err != nil {
		return fmt.Errorf("netlink SO_NETNS_COOKIE: %w", err)
	}
	require.Equal(t, udpNS, routeNS)
	device, err := unix.GetsockoptInt(udp, unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX)
	if err != nil {
		return fmt.Errorf("UDP SO_BINDTOIFINDEX: %w", err)
	}
	require.Zero(t, device)

	// Independent RTM_GETROUTE request for 127.0.0.1.
	var query [36]byte
	order := binary.NativeEndian
	order.PutUint32(query[:], 36)
	order.PutUint16(query[4:], unix.RTM_GETROUTE)
	order.PutUint16(query[6:], unix.NLM_F_REQUEST)
	query[16], query[17] = unix.AF_INET, 32
	order.PutUint16(query[28:], 8)
	order.PutUint16(query[30:], unix.RTA_DST)
	query[32], query[35] = 127, 1
	if err = unix.Sendto(route, query[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("send RTM_GETROUTE: %w", err)
	}
	var reply [4096]byte
	n, _, recvFlags, _, err := unix.Recvmsg(route, reply[:], nil, 0)
	if err != nil {
		return fmt.Errorf("receive RTM_GETROUTE: %w", err)
	}
	require.Zero(t, recvFlags)
	messages, err := syscall.ParseNetlinkMessage(reply[:n])
	require.NoError(t, err)
	require.Len(t, messages, 1)
	msg := messages[0]
	if msg.Header.Type == unix.NLMSG_ERROR {
		require.GreaterOrEqual(t, len(msg.Data), 4)
		switch order.Uint32(msg.Data) {
		case ^uint32(unix.EPERM - 1):
			return fmt.Errorf("RTM_GETROUTE: %w", unix.EPERM)
		case ^uint32(unix.EACCES - 1):
			return fmt.Errorf("RTM_GETROUTE: %w", unix.EACCES)
		}
	}
	require.EqualValues(t, unix.RTM_NEWROUTE, msg.Header.Type)
	require.GreaterOrEqual(t, len(msg.Data), unix.SizeofRtMsg)
	require.EqualValues(t, unix.RTN_LOCAL, msg.Data[7])
	return nil
}

func TestConsentPendingPairIdentity(t *testing.T) {
	t.Run("one local with two remotes", func(t *testing.T) {
		consentAgent(t, func(agent *Agent) {
			local, remote := newHostLocal(t), newHostRemote(t)
			local.conn = &mockPacketConnWithCapture{}
			alias := consentAlias(t, remote)
			if alias == nil {
				return
			}
			assert.True(t, agent.addRemoteCandidate(remote))
			assert.True(t, agent.addRemoteCandidate(alias))
			failed := agent.addPair(local, remote)
			agent.addPair(local, alias)
			sendConsentCheck(agent, local, remote)
			late := sendConsentCheck(agent, local, alias)
			assert.Len(t, agent.pendingBindingRequests, 2)
			agent.revokeConsent(failed)
			checkLateConflict(t, agent, late, failed)
		})
	})
	t.Run("assigned address", func(t *testing.T) {
		addresses := []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.1"), Mask: net.CIDRMask(24, 32)}}
		require.True(t, assignedIPv4(netip.MustParseAddr("192.0.2.1"), addresses))
		require.False(t, assignedIPv4(netip.MustParseAddr("192.0.2.255"), addresses))
	})
	capabilityErr := bindingCapability(t)
	if capabilityErr != nil && !errors.Is(capabilityErr, unix.EPERM) && !errors.Is(capabilityErr, unix.EACCES) &&
		!errors.Is(capabilityErr, unix.ENOPROTOOPT) && !errors.Is(capabilityErr, unix.EOPNOTSUPP) &&
		!errors.Is(capabilityErr, unix.EAFNOSUPPORT) && !errors.Is(capabilityErr, unix.EPROTONOSUPPORT) {
		t.Fatal(capabilityErr)
	}
	for _, scenario := range []string{"unknown", "broadcast", "independent", "replacement", "shared reader", "remote alias", "unidentified"} {
		t.Run(scenario, func(t *testing.T) {
			first := consentListener(t, "127.0.0.1", 0)
			address := "127.0.0.2"
			if scenario == "broadcast" {
				address = "127.255.255.255"
			}
			second := consentListener(t, address, int(netAddrToAddrPort(first.LocalAddr()).Port()))
			t.Logf("listeners %s and %s", first.LocalAddr(), second.LocalAddr())
			if scenario == "unknown" {
				// Simulate a failed constructor observation on an otherwise ordinary mux.
				second.eligibleBinding = netip.AddrPort{}
			}
			if scenario == "broadcast" || scenario == "unknown" {
				assert.False(t, second.specificUDPBinding(NetworkTypeUDP4).IsValid())
			}
			hostRemote, err := NewCandidateHost(&CandidateHostConfig{
				Network: "udp", Address: "127.0.0.3", Port: 12350, Component: 1,
			})
			require.NoError(t, err)
			var remote Candidate = hostRemote
			if scenario == "replacement" {
				remote, err = NewCandidatePeerReflexive(&CandidatePeerReflexiveConfig{
					Network: "udp", Address: hostRemote.Address(), Port: hostRemote.Port(), Component: 1,
				})
				require.NoError(t, err)
			}
			consentAgent(t, func(agent *Agent) {
				if scenario != "unidentified" {
					assert.True(t, agent.addRemoteCandidate(remote))
				}
				admit := func(mux *UDPMuxDefault, port int) *CandidateHost {
					local, e := NewCandidateHost(&CandidateHostConfig{Network: "udp", Address: "192.0.2.1", Port: port, Component: 1})
					if e != nil {
						t.Error(e)
						return nil
					}
					local.setResolvedAddr(first.LocalAddr())
					conn, e := mux.GetConn(agent.localUfrag, mux.LocalAddr())
					if e != nil {
						t.Error(e)
						return nil
					}
					if err := agent.addCandidateOnLoop(local, conn, agent.gatherGeneration, true); err != nil {
						t.Error(err)
						return nil
					}
					return local
				}
				a, b := admit(first, 5001), admit(second, 5002)
				if a == nil || b == nil {
					return
				}

				send := func(local Candidate) *stun.Message { return sendConsentCheck(agent, local, remote) }
				switch scenario {
				case "broadcast", "unknown":
					late := send(b)
					assert.Len(t, agent.pendingBindingRequests, 1)
					failed := agent.findPair(a, remote)
					agent.revokeConsent(failed)
					checkLateConflict(t, agent, late, failed)
					return
				case "shared reader":
					c := admit(second, 5003)
					if c == nil {
						return
					}
					failed := agent.findPair(c, remote)
					agent.revokeConsent(failed)
					late := send(b)
					assert.Len(t, agent.pendingBindingRequests, 1)
					agent.revokeConsent(agent.findPair(a, remote))
					checkLateConflict(t, agent, late, failed)
					return
				case "remote alias":
					alias := consentAlias(t, remote)
					if alias == nil {
						return
					}
					assert.True(t, agent.addRemoteCandidate(alias))
					unrelated, err := NewCandidateHost(&CandidateHostConfig{
						Network: "udp", Address: "127.0.0.4", Port: 19217, Component: 1,
					})
					if err != nil {
						t.Error(err)
						return
					}
					assert.True(t, agent.addRemoteCandidate(unrelated))
					keep := sendConsentCheck(agent, b, unrelated)
					send(a)
					send(b)
					agent.revokeConsent(agent.findPair(a, remote))
					if !assert.Len(t, agent.pendingBindingRequests, 1) {
						return
					}
					assert.Equal(t, keep.TransactionID, agent.pendingBindingRequests[0].transactionID)
					return
				case "unidentified":
					send(b)
					assert.True(t, agent.addRemoteCandidate(remote))
					keep := send(b)
					agent.revokeConsent(agent.findPair(a, remote))
					if capabilityErr != nil {
						assert.Empty(t, agent.pendingBindingRequests)
						return
					}
					if !assert.Len(t, agent.pendingBindingRequests, 1) {
						return
					}
					assert.Equal(t, keep.TransactionID, agent.pendingBindingRequests[0].transactionID)
					return
				}
				denied := send(a)
				send(a)
				sibling := send(b)
				if scenario == "replacement" {
					old := agent.findPair(b, remote)
					assert.True(t, agent.addRemoteCandidate(hostRemote))
					assert.NotSame(t, old, agent.findPair(b, hostRemote))
					remote = hostRemote
				}
				integrity := stun.NewShortTermIntegrity(agent.remotePwd)
				forbidden := stun.MustBuild(denied, stun.BindingError, stun.ErrorCodeAttribute{Code: stun.CodeForbidden},
					integrity, stun.Fingerprint)
				agent.handleInbound(forbidden, &a.candidateBase, remote.addrPort())
				assert.Equal(t, CandidatePairStateFailed, agent.findPair(a, remote).state)
				if capabilityErr != nil {
					assert.Empty(t, agent.pendingBindingRequests)
					return
				}
				if !assert.Len(t, agent.pendingBindingRequests, 1) {
					return
				}
				assert.Equal(t, sibling.TransactionID, agent.pendingBindingRequests[0].transactionID)
				success := stun.MustBuild(sibling, stun.BindingSuccess, integrity, stun.Fingerprint)
				agent.handleInbound(success, &b.candidateBase, remote.addrPort())
				assert.Equal(t, uint64(1), agent.findPair(b, remote).ResponsesReceived())
				assert.Empty(t, agent.pendingBindingRequests)
			})
			if capabilityErr != nil && (scenario == "independent" || scenario == "replacement" || scenario == "unidentified") {
				t.Skipf("baseline cleanup checked, positive retention unavailable: %v", capabilityErr)
			}
		})
	}
}
