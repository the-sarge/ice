// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package ice

import (
	"context"
	"net"
	"strconv"
	"testing"

	"github.com/pion/transport/v5"
	"github.com/stretchr/testify/require"
)

func hostPortAgent(t *testing.T, mux UDPMux, rules ...AddressRewriteRule) *Agent {
	t.Helper()
	agent, err := NewAgent(WithUDPMux(mux), WithNet(newHostGatherNet(nil)), WithIncludeLoopback(),
		WithMulticastDNSMode(MulticastDNSModeDisabled), WithAddressRewriteRules(rules...))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, agent.Close()) })
	return agent
}

func hostPortRules(first, second string) []AddressRewriteRule {
	return []AddressRewriteRule{
		{Local: first, External: []string{"203.0.113.1"}, NewPort: 4321},
		{Local: second, External: []string{"203.0.113.1"}, NewPort: 4322},
	}
}

func gatherHostPorts(t *testing.T, agent *Agent, want ...string) []Candidate {
	t.Helper()
	delivered := gatherAndCollectCandidates(t, agent, WithCandidateTypes([]CandidateType{CandidateTypeHost}), WithNetworkTypes([]NetworkType{NetworkTypeUDP4}))
	stored, err := agent.GetLocalCandidates()
	require.NoError(t, err)
	for _, candidates := range [][]Candidate{delivered, stored} {
		requireHostPorts(t, candidates, want...)
	}
	return stored
}

func requireHostPorts(t *testing.T, candidates []Candidate, want ...string) {
	t.Helper()
	var endpoints []string
	for _, c := range candidates {
		endpoints = append(endpoints, net.JoinHostPort(c.Address(), strconv.Itoa(c.Port())))
	}
	require.ElementsMatch(t, want, endpoints)
}

func requireHostReaders(t *testing.T, child *UDPMuxDefault, readers int) {
	t.Helper()
	child.routesMu.RLock()
	defer child.routesMu.RUnlock()
	require.Empty(t, child.connsIPv6)
	if readers == 0 {
		require.Empty(t, child.connsIPv4)
		require.Empty(t, child.addressMap)
		return
	}
	require.Len(t, child.connsIPv4, 1)
	for _, conn := range child.connsIPv4 {
		require.EqualValues(t, readers, conn.refs.Load())
	}
}

func TestMuxHostPortIdentity(t *testing.T) {
	const publicIP = "203.0.113.1"
	addrs := []net.Addr{
		&net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 1234},
		&net.UDPAddr{IP: net.ParseIP("10.0.0.2"), Port: 1234},
	}
	rules := hostPortRules("10.0.0.1", "10.0.0.2")
	t.Run("wildcard registration", func(t *testing.T) {
		iface := transport.NewInterface(net.Interface{Index: 1, Name: "test0", Flags: net.FlagUp})
		for _, addr := range addrs {
			iface.AddAddress(&net.IPNet{IP: addr.(*net.UDPAddr).IP, Mask: net.CIDRMask(24, 32)})
		}
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
		require.NoError(t, err)
		child, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: socket, Net: &fixedInterfacesNet{list: []*transport.Interface{iface}}})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, child.Close()) })
		require.Len(t, child.GetListenAddresses(), 2)
		gatherHostPorts(t, hostPortAgent(t, child, rules...), "203.0.113.1:4321")
		requireHostReaders(t, child, 1)
	})
	t.Run("opaque mux", func(t *testing.T) {
		mux := newMockUDPMux(addrs)
		gatherHostPorts(t, hostPortAgent(t, mux, rules...), "203.0.113.1:4321")
		require.Equal(t, 1, mux.connCount())
	})
	t.Run("opaque sockets", func(t *testing.T) {
		var children []UDPMux
		for _, addr := range addrs {
			child, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: newRelayLifecyclePacketConn(addr)})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, child.Close()) })
			children = append(children, child)
		}
		mux, err := NewMultiUDPMuxDefault(children...)
		require.NoError(t, err)
		gatherHostPorts(t, hostPortAgent(t, mux, rules...), "203.0.113.1:4321")
		requireHostReaders(t, children[0].(*UDPMuxDefault), 1)
		requireHostReaders(t, children[1].(*UDPMuxDefault), 0)
	})

	for _, tc := range []struct {
		name       string
		secondPort int
		want       int
	}{
		{"different listener ports", 1235, 2},
		{"duplicate mapping", 1234, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := newMockUDPMux([]net.Addr{
				&net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 1234},
				&net.UDPAddr{IP: net.ParseIP("10.0.0.2"), Port: tc.secondPort},
			})
			agent := hostPortAgent(t, mux, AddressRewriteRule{External: []string{publicIP}, NewPort: 4321})
			delivered := gatherAndCollectCandidates(t, agent, WithCandidateTypes([]CandidateType{CandidateTypeHost}), WithNetworkTypes([]NetworkType{NetworkTypeUDP4}))
			stored, err := agent.GetLocalCandidates()
			require.NoError(t, err)
			require.Equal(t, tc.want, mux.connCount())
			require.Len(t, delivered, tc.want)
			require.Len(t, stored, tc.want)
			var transports []int
			for _, c := range stored {
				require.Equal(t, publicIP, c.Address())
				require.Equal(t, 4321, c.Port())
				transports = append(transports, int(c.addrPort().Port()))
			}
			require.ElementsMatch(t, []int{1234, 1235}[:tc.want], transports)
		})
	}

	t.Run("canceled admission releases each handle", func(t *testing.T) {
		mux := newMockUDPMux([]net.Addr{
			&net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 1234},
			&net.UDPAddr{IP: net.ParseIP("10.0.0.2"), Port: 1234},
		})
		agent := hostPortAgent(t, mux, AddressRewriteRule{External: []string{publicIP}, NewPort: 4321})
		config := mustGatherConfigForAgent(t, agent, WithNetworkTypes([]NetworkType{NetworkTypeUDP4}))
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		require.NoError(t, agent.gatherCandidatesLocalUDPMux(ctx, config, agent.gatherGeneration))
		stored, err := agent.GetLocalCandidates()
		require.NoError(t, err)
		require.Empty(t, stored)
		// A failed proposal must not suppress the second identical mapping.
		require.Equal(t, 2, mux.connCount())
		for _, conn := range mux.conns {
			require.True(t, conn.closed)
		}
	})
}
