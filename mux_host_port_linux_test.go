// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ice

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func hostPortListeners(t *testing.T) (*UDPMuxDefault, *UDPMuxDefault) {
	t.Helper()
	first := consentListener(t, "127.0.0.1", 0)
	second := consentListener(t, "127.0.0.2", first.LocalAddr().(*net.UDPAddr).Port)
	t.Logf("listeners %s and %s", first.LocalAddr(), second.LocalAddr())
	return first, second
}

func verifyHostPortSources(t *testing.T, stored []Candidate, first, second *UDPMuxDefault) {
	t.Helper()
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3)})
	require.NoError(t, err)
	defer func() { require.NoError(t, receiver.Close()) }()
	if deadline, ok := t.Deadline(); ok {
		require.NoError(t, receiver.SetReadDeadline(deadline))
	}
	dst, err := NewCandidateHost(&CandidateHostConfig{Network: udp, Address: "127.0.0.3", Port: receiver.LocalAddr().(*net.UDPAddr).Port, Component: ComponentRTP})
	require.NoError(t, err)
	sources := map[int]net.Addr{4321: first.LocalAddr(), 4322: second.LocalAddr()}
	for _, c := range stored {
		require.Equal(t, first.LocalAddr().(*net.UDPAddr).Port, int(c.addrPort().Port()))
		payload := strconv.Itoa(c.Port())
		n, err := c.writeTo([]byte(payload), dst)
		require.NoError(t, err)
		require.Equal(t, len(payload), n)
		buf := make([]byte, receiveMTU)
		n, addr, err := receiver.ReadFromUDP(buf)
		require.NoError(t, err)
		require.Equal(t, payload, string(buf[:n]))
		require.Equal(t, sources[c.Port()].String(), addr.String())
	}
}

func TestMuxHostPortIndependent(t *testing.T) {
	capabilityErr := bindingCapability(t)
	if capabilityErr != nil && !errors.Is(capabilityErr, unix.EPERM) && !errors.Is(capabilityErr, unix.EACCES) &&
		!errors.Is(capabilityErr, unix.ENOPROTOOPT) && !errors.Is(capabilityErr, unix.EOPNOTSUPP) &&
		!errors.Is(capabilityErr, unix.EAFNOSUPPORT) && !errors.Is(capabilityErr, unix.EPROTONOSUPPORT) {
		t.Fatal(capabilityErr)
	}
	for _, name := range []string{"forward", "reverse", "equal ports", "repeated owner"} {
		t.Run(name, func(t *testing.T) {
			first, second := hostPortListeners(t)
			muxes := []UDPMux{first, second}
			rules := hostPortRules("127.0.0.1", "127.0.0.2")
			want := []string{"203.0.113.1:4321", "203.0.113.1:4322"}
			switch name {
			case "reverse":
				muxes[0], muxes[1] = second, first
			case "equal ports":
				rules[1].NewPort = 4321
			case "repeated owner":
				muxes = []UDPMux{first, first, second}
			}
			if name == "equal ports" || capabilityErr != nil {
				want = want[:1]
				if name == "reverse" {
					want[0] = "203.0.113.1:4322"
				}
			}
			mux, err := NewMultiUDPMuxDefault(muxes...)
			require.NoError(t, err)
			stored := gatherHostPorts(t, hostPortAgent(t, mux, rules...), want...)
			if name == "equal ports" {
				requireHostReaders(t, first, 1)
				requireHostReaders(t, second, 0)
				return
			}
			if capabilityErr != nil {
				t.Skipf("ordinary acquisition checked, positive classification unavailable: %v", capabilityErr)
			}
			requireHostReaders(t, first, 1)
			requireHostReaders(t, second, 1)
			if name != "repeated owner" {
				verifyHostPortSources(t, stored, first, second)
			}
		})
	}

	for _, name := range []string{"opaque first", "opaque between", "unknown", "broadcast", "competing owners", "append last", "append first"} {
		t.Run(name, func(t *testing.T) {
			first, second := hostPortListeners(t)
			port := first.LocalAddr().(*net.UDPAddr).Port
			muxes := []UDPMux{first, second}
			rules := hostPortRules("127.0.0.1", "127.0.0.2")
			want := []string{"203.0.113.1:4321"}
			firstReaders, secondReaders := 1, 0
			var other *UDPMuxDefault
			var opaque *mockUDPMux
			switch name {
			case "opaque first", "opaque between":
				addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: port}
				opaque = newMockUDPMux([]net.Addr{addr})
				if name == "opaque first" {
					muxes = []UDPMux{opaque, first, second}
					rules = append(rules, AddressRewriteRule{Local: "127.0.0.3", External: []string{"203.0.113.1"}, NewPort: 4323})
					want = []string{"203.0.113.1:4323"}
					firstReaders = 0
				} else {
					muxes = []UDPMux{first, opaque, second}
					want = append(want, addr.String())
				}
			case "unknown", "broadcast":
				ip := "127.255.255.255"
				if name == "unknown" {
					ip = "127.0.0.3"
				}
				other = consentListener(t, ip, port)
				if name == "unknown" {
					other.eligibleBinding = netip.AddrPort{}
				}
				t.Logf("third listener %s", other.LocalAddr())
				muxes = append(muxes, other)
				want = append(want, other.LocalAddr().String())
			case "competing owners":
				var err error
				other, err = NewUDPMuxDefault(UDPMuxParams{UDPConn: first.params.UDPConn})
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, other.Close()) })
				// Both occurrences of the first address route to the last owner.
				muxes = append(muxes, other)
				firstReaders = 0
			case "append last", "append first":
				rules[1].Mode = AddressRewriteAppend
				want = append(want, "127.0.0.2:4322")
				secondReaders = 1
				if name == "append first" {
					muxes = []UDPMux{second, first}
					want[0] = "203.0.113.1:4322"
					firstReaders, secondReaders = 0, 2
				}
			}
			mux, err := NewMultiUDPMuxDefault(muxes...)
			require.NoError(t, err)
			gatherHostPorts(t, hostPortAgent(t, mux, rules...), want...)
			requireHostReaders(t, first, firstReaders)
			requireHostReaders(t, second, secondReaders)
			if other != nil {
				requireHostReaders(t, other, 1)
			}
			if opaque != nil {
				require.Equal(t, 1, opaque.connCount())
			}
		})
	}

	for _, name := range []string{"same key", "different key", "closed", "detached", "opaque detached"} {
		t.Run(name, func(t *testing.T) {
			first, second := hostPortListeners(t)
			port := first.LocalAddr().(*net.UDPAddr).Port
			later := consentListener(t, "127.0.0.3", port)
			mux, err := NewMultiUDPMuxDefault(first, second, later)
			require.NoError(t, err)
			agent := hostPortAgent(t, mux, hostPortRules("127.0.0.1", "127.0.0.2")...)
			config := mustGatherConfigForAgent(t, agent, WithNetworkTypes([]NetworkType{NetworkTypeUDP4}))
			config.localUfrag = "local-ufrag"
			want := []string{"203.0.113.1:4321", later.LocalAddr().String()}
			var detached net.PacketConn
			refs := 0
			if name == "closed" {
				require.NoError(t, second.Close())
			} else {
				key := config.localUfrag
				if name == "different key" {
					key = "other-ufrag"
				}
				held, err := second.GetConn(key, second.LocalAddr())
				require.NoError(t, err)
				if name == "detached" || name == "opaque detached" {
					if name == "opaque detached" {
						held = struct{ net.PacketConn }{held}
					}
					sender, err := NewCandidateHost(&CandidateHostConfig{Network: udp, Address: "203.0.113.1", Port: 4323, Component: ComponentRTP})
					require.NoError(t, err)
					sender.setResolvedAddr(&net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: port})
					require.NoError(t, agent.AddVirtualCandidate(sender, held))
					second.RemoveConnByUfrag(key)
					requireHostReaders(t, second, 0)
					detached = held
					want = append(want, "203.0.113.1:4323")
				} else {
					t.Cleanup(func() { require.NoError(t, held.Close()) })
					refs = 1
				}
			}
			require.NoError(t, agent.gatherCandidatesLocalUDPMux(t.Context(), config, agent.gatherGeneration))
			stored, err := agent.GetLocalCandidates()
			require.NoError(t, err)
			requireHostPorts(t, stored, want...)
			requireHostReaders(t, second, refs)
			if detached != nil {
				n, err := detached.WriteTo([]byte("held"), later.LocalAddr())
				require.NoError(t, err)
				require.Equal(t, 4, n)
				requireHostReaders(t, second, 0)
			}
		})
	}
}
