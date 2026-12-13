// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package ice

import (
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v5"
	"github.com/stretchr/testify/require"
)

type registrationPacket struct {
	source *net.UDPAddr
	data   []byte
}

type registrationSocket struct {
	scriptedUDPPC
	packets chan registrationPacket
}

func (s *registrationSocket) ReadFrom(buf []byte) (int, net.Addr, error) {
	pkt, ok := <-s.packets
	if !ok {
		return 0, nil, io.EOF
	}
	return copy(buf, pkt.data), pkt.source, nil
}

func (s *registrationSocket) WriteTo(buf []byte, _ net.Addr) (int, error) {
	return len(buf), nil
}

func (s *registrationSocket) Close() error {
	close(s.packets)
	return nil
}

func TestUDPRegistrationLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		socket := &registrationSocket{
			scriptedUDPPC: scriptedUDPPC{local: &net.UDPAddr{IP: net.IPv4zero}},
			packets:       make(chan registrationPacket),
		}
		var dropped []netip.AddrPort
		mux, err := NewUDPMuxDefault(UDPMuxParams{
			UDPConn:           socket,
			OnUnhandledPacket: func(_ []byte, source netip.AddrPort) { dropped = append(dropped, source) },
		})
		require.NoError(t, err)
		defer func() { require.NoError(t, mux.Close()) }()
		local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
		peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
		fresh := &net.UDPAddr{IP: peer.IP, Port: 5678}
		check, err := stun.Build(stun.BindingRequest, stun.NewUsername("local:remote"))
		require.NoError(t, err)
		acquire := func() net.PacketConn {
			t.Helper()
			conn, err := mux.GetConn("local", local)
			require.NoError(t, err)
			return conn
		}
		deliver := func(conn net.PacketConn, src *net.UDPAddr, data []byte) {
			t.Helper()
			socket.packets <- registrationPacket{source: src, data: data}
			synctest.Wait()
			require.Empty(t, dropped)
			// Delivery is complete. Read only a packet already queued.
			require.NoError(t, conn.SetReadDeadline(time.Now()))
			buf := make([]byte, receiveMTU)
			n, addr, err := conn.ReadFrom(buf)
			require.NoError(t, err)
			require.Equal(t, src, addr)
			require.Equal(t, data, buf[:n])
		}
		old := acquire()
		defer func() { require.NoError(t, old.Close()) }()
		_, err = old.WriteTo(check.Raw, peer)
		require.NoError(t, err)
		// Race lookup with removal while the original handle stays open. If
		// lookup wins it legitimately retains A, so obtain B after removal.
		removed := make(chan struct{})
		go func() {
			mux.RemoveConnByUfrag("local")
			close(removed)
		}()
		next := acquire()
		if registration(t, next) == registration(t, old) {
			require.NoError(t, next.Close())
			<-removed
			next = acquire()
		}
		defer func() { require.NoError(t, next.Close()) }()
		deliver(next, peer, check.Raw)
		<-removed
		require.NoError(t, old.SetReadDeadline(time.Now()))
		_, _, err = old.ReadFrom(make([]byte, receiveMTU))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		_, err = next.WriteTo(check.Raw, peer)
		require.NoError(t, err)
		late := &net.UDPAddr{IP: peer.IP, Port: 6789}
		_, err = next.WriteTo(check.Raw, late)
		require.NoError(t, err)
		// A delayed write from the detached owner must not steal B's route.
		_, err = old.WriteTo(check.Raw, late)
		require.NoError(t, err)
		deliver(next, late, []byte("after stale learn"))
		require.NoError(t, old.Close())
		synctest.Wait()
		deliver(next, fresh, check.Raw)
		deliver(next, peer, []byte("reply"))

		sibling, err := mux.GetConn("local", &net.UDPAddr{IP: net.IPv6loopback})
		require.NoError(t, err)
		defer func() { require.NoError(t, sibling.Close()) }()
		universal := &UniversalUDPMuxDefault{UDPMuxDefault: mux}
		urlConn, err := universal.GetConnForURL("local", "stun:example.org", local)
		require.NoError(t, err)
		defer func() { require.NoError(t, urlConn.Close()) }()
		server := &net.UDPAddr{IP: peer.IP, Port: 3478}
		_, err = urlConn.WriteTo(check.Raw, server)
		require.NoError(t, err)

		shared := acquire()
		require.NoError(t, next.Close())
		require.NoError(t, next.Close())
		deliver(shared, peer, []byte("still shared"))
		require.NoError(t, shared.Close())
		reused := acquire()
		defer func() { require.NoError(t, reused.Close()) }()
		_, err = reused.WriteTo(check.Raw, peer)
		require.NoError(t, err)
		deliver(reused, peer, []byte("immediate"))
		v6 := &net.UDPAddr{IP: net.IPv6loopback, Port: 1234}
		deliver(sibling, v6, check.Raw)

		mux.RemoveConnByUfrag("local")
		deliver(urlConn, server, []byte("url"))
		replaced6, err := mux.GetConn("local", v6)
		require.NoError(t, err)
		defer func() { require.NoError(t, replaced6.Close()) }()
		require.NotSame(t, registration(t, sibling), registration(t, replaced6))
		deliver(replaced6, v6, check.Raw)

		first, second := acquire(), acquire()
		require.NotSame(t, registration(t, reused), registration(t, first))
		start := make(chan struct{})
		results := make(chan error, 2)
		for _, conn := range []net.PacketConn{first, second} {
			go func() {
				<-start
				_, err := conn.WriteTo(check.Raw, peer)
				results <- err
			}()
		}
		synctest.Wait()
		close(start)
		require.NoError(t, <-results)
		require.NoError(t, <-results)
		require.Equal(t, []netip.AddrPort{canonicalAddrPort(peer.AddrPort())}, registration(t, first).addresses)
		require.NoError(t, first.Close())
		require.NoError(t, second.Close())
		synctest.Wait()
		final := acquire()
		deliver(final, peer, check.Raw)
		_, err = final.WriteTo(check.Raw, peer)
		require.NoError(t, err)
		require.NoError(t, mux.Close())
		require.NoError(t, final.Close())
		_, err = mux.GetConn("local", local)
		require.ErrorIs(t, err, io.ErrClosedPipe)
		require.Empty(t, mux.addressMap)
	})
}

func registration(t *testing.T, conn net.PacketConn) *udpMuxedConn {
	t.Helper()
	handle, ok := conn.(*sharedPacketConn)
	require.True(t, ok)
	c, ok := handle.underlying.(*udpMuxedConn)
	require.True(t, ok)
	return c
}
