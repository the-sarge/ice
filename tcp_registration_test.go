// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ice

import (
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v5"
	"github.com/stretchr/testify/require"
)

type registrationListener chan net.Conn

func (l registrationListener) Accept() (net.Conn, error) {
	c, ok := <-l
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l registrationListener) Close() error { close(l); return nil }

func (l registrationListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
}

// A listener can wait for its accepted stream to drain before returning.
type drainingListener struct {
	registrationListener
	peer net.Conn
}

func (l *drainingListener) Close() error {
	err := l.registrationListener.Close()
	_, readErr := l.peer.Read(make([]byte, 1))
	if !errors.Is(readErr, io.EOF) {
		return readErr
	}

	return err
}

type registrationStream struct {
	net.Conn
	local net.Addr
}

func (s registrationStream) LocalAddr() net.Addr { return s.local }

func (s registrationStream) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 5678}
}

func (l registrationListener) connect(t *testing.T, ip net.IP) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	l <- registrationStream{server, &net.TCPAddr{IP: ip, Port: 1234}}
	return client
}

func sendRegistration(t *testing.T, client net.Conn) []byte {
	t.Helper()
	msg, err := stun.Build(stun.BindingRequest, stun.NewUsername("local:peer"))
	require.NoError(t, err)
	n, err := writeStreamingPacket(client, msg.Raw)
	require.NoError(t, err)
	require.Equal(t, len(msg.Raw), n)
	synctest.Wait()
	return msg.Raw
}

func readRegistration(t *testing.T, reader net.PacketConn, want []byte) {
	t.Helper()
	buf := make([]byte, 512)
	n, _, err := reader.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, want, buf[:n])
}

func TestTCPRegistrationLifetime(t *testing.T) {
	ip := net.IPv4(127, 0, 0, 1)
	for name, early := range map[string]bool{"cleanup first": true, "replacement first": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := make(registrationListener)
				m, err := NewTCPMuxDefault(TCPMuxParams{Listener: l})
				require.NoError(t, err)
				defer func() { require.NoError(t, m.Close()) }()
				a, err := m.GetConnByUfrag("local", false, ip)
				require.NoError(t, err)
				m.RemoveConnByUfrag("local")
				synctest.Wait()
				if early {
					require.NoError(t, a.Close())
				}
				b, err := m.GetConnByUfrag("local", false, ip)
				require.NoError(t, err)
				if !early {
					require.NoError(t, a.Close())
				}
				client := l.connect(t, ip)
				readRegistration(t, b, sendRegistration(t, client))
				require.NoError(t, client.Close())
				require.NoError(t, b.Close())
			})
		})
	}

	t.Run("immediate reuse and local isolation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := make(registrationListener)
			m, err := NewTCPMuxDefault(TCPMuxParams{Listener: l})
			require.NoError(t, err)
			defer func() { require.NoError(t, m.Close()) }()
			other := net.IPv4(127, 0, 0, 3)
			sibling, err := m.GetConnByUfrag("local", false, other)
			require.NoError(t, err)
			v6, err := m.GetConnByUfrag("local", true, net.IPv6loopback)
			require.NoError(t, err)
			a, err := m.GetConnByUfrag("local", false, ip)
			require.NoError(t, err)
			require.NoError(t, a.Close())
			b, err := m.GetConnByUfrag("local", false, ip)
			require.NoError(t, err)
			client := l.connect(t, ip)
			readRegistration(t, b, sendRegistration(t, client))
			peer := l.connect(t, other)
			readRegistration(t, sibling, sendRegistration(t, peer))
			m.RemoveConnByUfrag("local")
			for _, reader := range []net.PacketConn{b, sibling, v6} {
				_, _, err = reader.ReadFrom(make([]byte, 512))
				require.ErrorIs(t, err, io.ErrClosedPipe)
				require.NoError(t, reader.Close())
			}
			require.NoError(t, client.Close())
			require.NoError(t, peer.Close())
		})
	})

	for name, claim := range map[string]bool{"claim first": true, "expiry first": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := make(registrationListener)
				m, err := NewTCPMuxDefault(TCPMuxParams{Listener: l, AliveDurationForConnFromStun: time.Second})
				require.NoError(t, err)
				defer func() { require.NoError(t, m.Close()) }()
				client := l.connect(t, ip)
				want := sendRegistration(t, client)
				if !claim {
					time.Sleep(time.Second)
					synctest.Wait()
					_, err = client.Read(make([]byte, 1))
					require.ErrorIs(t, err, io.EOF)
					require.NoError(t, client.Close())
				}
				reader, err := m.GetConnByUfrag("local", false, ip)
				require.NoError(t, err)
				if claim {
					// Run the callback that could already have fired before Timer.Stop.
					wrapper, ok := reader.(*sharedPacketConn)
					require.True(t, ok)
					old, ok := wrapper.underlying.(*tcpPacketConn)
					require.True(t, ok)
					m.expire(old)
				} else {
					client = l.connect(t, ip)
					want = sendRegistration(t, client)
				}
				readRegistration(t, reader, want)
				require.NoError(t, reader.Close())
				require.NoError(t, client.Close())
			})
		})
	}

	t.Run("shutdown before first frame", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := make(registrationListener)
			listener := &drainingListener{registrationListener: l}
			m, err := NewTCPMuxDefault(TCPMuxParams{Listener: listener})
			require.NoError(t, err)
			reader, err := m.GetConnByUfrag("local", false, ip)
			require.NoError(t, err)
			listener.peer = l.connect(t, ip)
			readRegistration(t, reader, sendRegistration(t, listener.peer))

			client := l.connect(t, ip)
			synctest.Wait()
			closed := make(chan error, 1)
			go func() { closed <- m.Close() }()
			synctest.Wait()
			_, err = m.GetConnByUfrag("local", false, ip)
			require.ErrorIs(t, err, io.ErrClosedPipe)
			start := time.Now()
			sendRegistration(t, client)
			require.NoError(t, <-closed)
			require.Equal(t, start, time.Now())
			require.Empty(t, m.conns)
			require.NoError(t, reader.Close())
			require.NoError(t, listener.peer.Close())
			_, err = client.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
			require.NoError(t, client.Close())
		})
	})
}
