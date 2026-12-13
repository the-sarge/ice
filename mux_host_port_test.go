// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ice

import (
	"context"
	"io"
	"net"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

type hostPortListener struct {
	*stubPacketConn
	done chan struct{}
	sent []string
}

func (l *hostPortListener) ReadFrom([]byte) (int, net.Addr, error) {
	<-l.done
	return 0, nil, io.EOF
}

func (l *hostPortListener) Close() error {
	close(l.done)
	return nil
}

func (l *hostPortListener) WriteTo(p []byte, _ net.Addr) (int, error) {
	l.sent = append(l.sent, string(p))
	return len(p), nil
}

func TestMuxHostPortIdentity(t *testing.T) {
	const publicIP = "203.0.113.1"
	for _, reverse := range []bool{false, true} {
		name := "forward"
		if reverse {
			name = "reverse"
		}
		t.Run(name, func(t *testing.T) {
			var muxes []UDPMux
			var listeners []*hostPortListener
			var rules []AddressRewriteRule
			for i, local := range []string{"10.0.0.1", "10.0.0.2"} {
				addr := &net.UDPAddr{IP: net.ParseIP(local), Port: 1234}
				listener := &hostPortListener{stubPacketConn: newStubPacketConn(addr), done: make(chan struct{})}
				child, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: listener})
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, child.Close()) })
				muxes = append(muxes, child)
				listeners = append(listeners, listener)
				rules = append(rules, AddressRewriteRule{Local: local, External: []string{publicIP}, NewPort: 4321 + i})
			}
			if reverse {
				slices.Reverse(muxes)
			}
			mux, err := NewMultiUDPMuxDefault(muxes...)
			require.NoError(t, err)
			agent, err := NewAgent(WithUDPMux(mux), WithNet(newHostGatherNet(nil)), WithMulticastDNSMode(MulticastDNSModeDisabled), WithAddressRewriteRules(rules...))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, agent.Close()) })
			delivered := gatherAndCollectCandidates(t, agent, WithCandidateTypes([]CandidateType{CandidateTypeHost}), WithNetworkTypes([]NetworkType{NetworkTypeUDP4}))
			stored, err := agent.GetLocalCandidates()
			require.NoError(t, err)
			for _, candidates := range [][]Candidate{delivered, stored} {
				var ports []int
				for _, c := range candidates {
					require.Equal(t, publicIP, c.Address())
					ports = append(ports, c.Port())
				}
				require.ElementsMatch(t, []int{4321, 4322}, ports)
			}
			dst, err := NewCandidateHost(&CandidateHostConfig{Network: udp, Address: "192.0.2.1", Port: 5678, Component: ComponentRTP})
			require.NoError(t, err)
			for _, c := range stored {
				_, err = c.writeTo([]byte(c.Address()+":"+strconv.Itoa(c.Port())), dst)
				require.NoError(t, err)
			}
			require.Equal(t, []string{"203.0.113.1:4321"}, listeners[0].sent)
			require.Equal(t, []string{"203.0.113.1:4322"}, listeners[1].sent)
		})
	}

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
			agent := newSharedPortAgent(t, mux)
			delivered := gatherAndCollectCandidates(t, agent, WithCandidateTypes([]CandidateType{CandidateTypeHost}), WithNetworkTypes([]NetworkType{NetworkTypeUDP4}))
			stored, err := agent.GetLocalCandidates()
			require.NoError(t, err)
			require.Equal(t, tc.want, mux.connCount())
			require.Len(t, delivered, tc.want)
			require.Len(t, stored, tc.want)
			for _, c := range stored {
				require.Equal(t, publicIP, c.Address())
				require.Equal(t, 4321, c.Port())
			}
		})
	}

	t.Run("canceled admission releases each handle", func(t *testing.T) {
		mux := newMockUDPMux([]net.Addr{
			&net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 1234},
			&net.UDPAddr{IP: net.ParseIP("10.0.0.2"), Port: 1234},
		})
		agent := newSharedPortAgent(t, mux)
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

func newSharedPortAgent(t *testing.T, mux UDPMux) *Agent {
	t.Helper()
	agent, err := NewAgent(WithUDPMux(mux), WithNet(newHostGatherNet(nil)), WithMulticastDNSMode(MulticastDNSModeDisabled),
		WithAddressRewriteRules(AddressRewriteRule{External: []string{"203.0.113.1"}, NewPort: 4321}))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, agent.Close()) })
	return agent
}
