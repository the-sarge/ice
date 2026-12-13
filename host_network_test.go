// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package ice

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/pion/transport/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingHostTCPMux struct {
	boundTCPMux
	opens atomic.Int32
}

func (m *recordingHostTCPMux) GetConnByUfrag(ufrag string, ipv6 bool, local net.IP) (net.PacketConn, error) {
	m.opens.Add(1)
	return m.boundTCPMux.GetConnByUfrag(ufrag, ipv6, local)
}

func TestHostNetworkEligibility(t *testing.T) {
	v4 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000}
	v6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 5000}
	for _, tc := range []struct {
		name           string
		networks       []NetworkType
		listeners      []net.Addr
		want           NetworkType
		binds, handles int
		tcpOpens       int32
	}{
		{name: "UDP4 on dual listeners", networks: []NetworkType{NetworkTypeUDP4}, listeners: []net.Addr{v4, v6}, want: NetworkTypeUDP4, handles: 1},
		{name: "TCP4 with UDP mux", networks: []NetworkType{NetworkTypeTCP4}, listeners: []net.Addr{v4}, want: NetworkTypeTCP4, tcpOpens: 1},
		{name: "TCP4 and UDP6 on IPv4", networks: []NetworkType{NetworkTypeTCP4, NetworkTypeUDP6}, want: NetworkTypeTCP4, tcpOpens: 1},
		{name: "UDP4 and TCP6 on IPv4", networks: []NetworkType{NetworkTypeUDP4, NetworkTypeTCP6}, want: NetworkTypeUDP4, binds: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			network := newFirewallNet(true, true)
			tcpMux := &recordingHostTCPMux{}
			mux := newMockUDPMux(tc.listeners)
			options := []AgentOption{WithNet(network), WithTCPMux(tcpMux), WithIncludeLoopback(), WithMulticastDNSMode(MulticastDNSModeDisabled)}
			if tc.listeners != nil {
				options = append(options, WithUDPMux(mux))
			}
			agent, err := NewAgent(options...)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, agent.Close()) })
			delivered := gatherAndCollectCandidates(t, agent, WithCandidateTypes([]CandidateType{CandidateTypeHost}), WithNetworkTypes(tc.networks))
			stored, err := agent.GetLocalCandidates()
			require.NoError(t, err)
			binds, _, _, _ := network.counts()
			assert.Equal(t, tc.binds, binds)
			assert.Equal(t, tc.handles, mux.connCount())
			assert.Equal(t, tc.tcpOpens, tcpMux.opens.Load())
			require.Len(t, delivered, 1)
			require.Len(t, stored, 1)
			assert.Equal(t, tc.want, delivered[0].NetworkType())
			assert.Equal(t, delivered[0].ID(), stored[0].ID())
		})
	}

	for name, mode := range map[string]AddressRewriteMode{"replace": AddressRewriteReplace, "append": AddressRewriteAppend} {
		t.Run("IPv6 rewrite on UDP4 "+name, func(t *testing.T) {
			mux := newMockUDPMux([]net.Addr{v4})
			agent, err := NewAgent(
				WithNet(newHostGatherNet(nil)), WithUDPMux(mux),
				WithMulticastDNSMode(MulticastDNSModeDisabled), WithAddressRewriteRules(AddressRewriteRule{
					External: []string{v6.IP.String()}, Local: v4.IP.String(),
					AsCandidateType: CandidateTypeHost, Mode: mode,
				}),
			)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, agent.Close()) })
			remote, err := NewCandidateHost(&CandidateHostConfig{Network: udp, Address: "2001:db8::2", Port: 5001, Component: ComponentRTP})
			require.NoError(t, err)
			// Install the remote synchronously before the first pass.
			require.NoError(t, agent.loop.Run(t.Context(), func(context.Context) {
				agent.addRemoteCandidate(remote)
			}))
			remotes, err := agent.GetRemoteCandidates()
			require.NoError(t, err)
			require.Len(t, remotes, 1)

			delivered := gatherAndCollectCandidates(t, agent, WithCandidateTypes([]CandidateType{CandidateTypeHost}), WithNetworkTypes([]NetworkType{NetworkTypeUDP4}))
			stored, err := agent.GetLocalCandidates()
			require.NoError(t, err)
			assert.Empty(t, agent.GetCandidatePairsStats())
			if mode == AddressRewriteReplace {
				assert.Zero(t, mux.connCount())
				assert.Empty(t, delivered)
				assert.Empty(t, stored)
				return
			}
			assert.Equal(t, 1, mux.connCount())
			require.Len(t, delivered, 1)
			require.Len(t, stored, 1)
			assert.Equal(t, v4.IP.String(), delivered[0].Address())
			assert.Equal(t, delivered[0].ID(), stored[0].ID())
		})
	}

	t.Run("TCP4 pass keeps earlier UDP4 without reopening it", func(t *testing.T) {
		mux := newMockUDPMux([]net.Addr{v4})
		agent, err := NewAgent(
			WithNet(newHostGatherNet(nil)), WithUDPMux(mux),
			WithTCPMux(&boundTCPMux{}), WithIncludeLoopback(), WithMulticastDNSMode(MulticastDNSModeDisabled),
		)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, agent.Close()) })
		hostOnly := WithCandidateTypes([]CandidateType{CandidateTypeHost})
		first := gatherAndCollectCandidates(t, agent, hostOnly, WithNetworkTypes([]NetworkType{NetworkTypeUDP4}))
		require.Len(t, first, 1)
		require.Equal(t, 1, mux.connCount())
		second := gatherAndCollectCandidates(t, agent, hostOnly, WithNetworkTypes([]NetworkType{NetworkTypeTCP4}))
		require.Len(t, second, 1)
		assert.Equal(t, NetworkTypeTCP4, second[0].NetworkType())
		assert.Equal(t, 1, mux.connCount())
		stored, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		require.Len(t, stored, 2)
		assert.ElementsMatch(t, []string{first[0].ID(), second[0].ID()}, []string{stored[0].ID(), stored[1].ID()})
	})

	t.Run("IPv6 zone ending in .local remains a literal", func(t *testing.T) {
		iface := transport.NewInterface(net.Interface{Index: 1, Name: "lan.local", Flags: net.FlagUp})
		iface.AddAddress(&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)})
		network := &fixedInterfacesNet{Net: newHostGatherNet(nil), list: []*transport.Interface{iface}}
		agent, err := NewAgent(WithNet(network), WithTCPMux(&boundTCPMux{}), WithMulticastDNSMode(MulticastDNSModeDisabled))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, agent.Close()) })

		delivered := gatherAndCollectCandidates(t, agent, WithCandidateTypes([]CandidateType{CandidateTypeHost}), WithNetworkTypes([]NetworkType{NetworkTypeTCP6}))
		assert.Empty(t, delivered, "link-local hosts stay hidden")
		stored := agent.GetLocalCandidatesStats()
		require.Len(t, stored, 1)
		assert.Equal(t, "fe80::1%lan.local", stored[0].IP)
		assert.Equal(t, NetworkTypeTCP6, stored[0].NetworkType)
	})

	t.Run("masked listeners share a name and port", func(t *testing.T) {
		testMaskedHostNetworks(t, v4, v6)
	})
}

func testMaskedHostNetworks(t *testing.T, v4, v6 *net.UDPAddr) {
	t.Helper()
	mux := newMockUDPMux([]net.Addr{v4, v6})
	agent, err := NewAgent(
		WithNet(newHostGatherNet(nil)), WithUDPMux(mux),
		WithMulticastDNSMode(MulticastDNSModeQueryAndGather), WithMulticastDNSHostName("host.local"),
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, agent.Close()) })

	// Supply the effective mode directly so the test needs no multicast service.
	config := mustGatherConfigForAgent(t, agent, WithCandidateTypes([]CandidateType{CandidateTypeHost}), WithNetworkTypes([]NetworkType{NetworkTypeUDP4, NetworkTypeUDP6}))
	var delivered []string
	done := make(chan struct{})
	require.NoError(t, agent.OnCandidate(func(c Candidate) {
		if c == nil {
			close(done)
			return
		}
		delivered = append(delivered, c.ID())
	}))
	require.NoError(t, agent.loop.Run(t.Context(), func(context.Context) { agent.gatheringState = GatheringStateGathering }))
	agent.gatherCandidates(t.Context(), make(chan struct{}), agent.gatherGeneration, config)
	<-done
	stored, err := agent.GetLocalCandidates()
	require.NoError(t, err)
	assert.Equal(t, 2, mux.connCount())
	require.Len(t, stored, 2)
	assert.ElementsMatch(t, []string{stored[0].ID(), stored[1].ID()}, delivered)
	byNetwork := map[NetworkType]Candidate{}
	for _, host := range stored {
		byNetwork[host.NetworkType()] = host
		assert.Equal(t, "host.local", host.Address())
		assert.Equal(t, 5000, host.Port())
		assert.Contains(t, host.Marshal(), "host.local 5000 typ host")
		assert.NotContains(t, host.String(), v4.IP.String())
		assert.NotContains(t, host.String(), v6.IP.String())
	}
	require.NotNil(t, byNetwork[NetworkTypeUDP4])
	local := byNetwork[NetworkTypeUDP6]
	require.NotNil(t, local)
	remote, err := NewCandidateHost(&CandidateHostConfig{Network: udp, Address: "2001:db8::2", Port: 5001, Component: ComponentRTP})
	require.NoError(t, err)
	agent.selectedPair.Store(newCandidatePair(local, remote, false))
	assert.Nil(t, (&Conn{agent: agent}).LocalAddr())
	pair, err := agent.GetSelectedCandidatePair()
	require.NoError(t, err)
	require.NotNil(t, pair)
	assert.Equal(t, local.ID(), pair.Local.ID())
	assert.Equal(t, NetworkTypeUDP6, pair.Local.NetworkType())
	assert.True(t, local.Equal(pair.Local))
}
