// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ice

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v5"
)

// ErrGetTransportAddress can't convert net.Addr to underlying type (UDPAddr or TCPAddr).
var ErrGetTransportAddress = errors.New("failed to get local transport address")

// TCPMux is allows grouping multiple TCP net.Conns and using them like UDP
// net.PacketConns. The main implementation of this is TCPMuxDefault, and this
// interface exists to allow mocking in tests.
type TCPMux interface {
	io.Closer
	GetConnByUfrag(ufrag string, isIPv6 bool, local net.IP) (net.PacketConn, error)
	RemoveConnByUfrag(ufrag string)
}

type tcpLocalKey struct {
	ipv6 bool
	ip   string
}

// TCPMuxDefault muxes TCP net.Conns into net.PacketConns and groups them by
// Ufrag. It is a default implementation of TCPMux interface.
type TCPMuxDefault struct {
	params *TCPMuxParams
	closed bool

	// Registrations are grouped by fragment for explicit bulk removal.
	conns map[string]map[tcpLocalKey]*tcpPacketConn

	mu sync.Mutex
	wg sync.WaitGroup
}

// TCPMuxParams are parameters for TCPMux.
type TCPMuxParams struct {
	Listener       net.Listener
	Logger         logging.LeveledLogger
	ReadBufferSize int

	// Maximum buffer size for write op. 0 means no write buffer, the write op will block until the whole packet is written
	// if the write buffer is full, the subsequent write packet will be dropped until it has enough space.
	// a default 4MB is recommended.
	WriteBufferSize int

	// A new established connection will be removed if the first STUN binding request is not received within this timeout,
	// avoiding the client with bad network or attacker to create a lot of empty connections.
	// Default 30s timeout will be used if not set.
	FirstStunBindTimeout time.Duration

	// TCPMux will create connection from STUN binding request with an unknown username, if
	// the connection is not used in the timeout, it will be removed to avoid resource leak / attack.
	// Default 30s timeout will be used if not set.
	AliveDurationForConnFromStun time.Duration
}

// NewTCPMuxDefault creates a new instance of TCPMuxDefault.
func NewTCPMuxDefault(params TCPMuxParams) (*TCPMuxDefault, error) {
	if params.Listener == nil {
		return nil, errNilTCPMuxParamsListener
	}

	if params.Logger == nil {
		params.Logger = logging.NewDefaultLoggerFactory().NewLogger("ice")
	}

	if params.FirstStunBindTimeout == 0 {
		params.FirstStunBindTimeout = 30 * time.Second
	}

	if params.AliveDurationForConnFromStun == 0 {
		params.AliveDurationForConnFromStun = 30 * time.Second
	}

	mux := &TCPMuxDefault{
		params: &params,

		conns: make(map[string]map[tcpLocalKey]*tcpPacketConn),
	}

	mux.wg.Go(func() {
		mux.start()
	})

	return mux, nil
}

func (m *TCPMuxDefault) start() {
	m.params.Logger.Infof("Listening TCP on %s", m.params.Listener.Addr())
	for {
		conn, err := m.params.Listener.Accept()
		if err != nil {
			m.params.Logger.Infof("Error accepting connection: %s", err)

			return
		}

		m.params.Logger.Debugf("Accepted connection from: %s to %s", conn.RemoteAddr(), conn.LocalAddr())

		m.wg.Go(func() {
			m.handleConn(conn)
		})
	}
}

// LocalAddr returns the listening address of this TCPMuxDefault.
func (m *TCPMuxDefault) LocalAddr() net.Addr {
	return m.params.Listener.Addr()
}

// GetConnByUfrag retrieves an existing or creates a new net.PacketConn. The returned conn
// is a refcounted — repeat calls return connection with increased refcount, so
// the connection's Close method should be called for each GetConn call to avoid leaks.
func (m *TCPMuxDefault) GetConnByUfrag(ufrag string, isIPv6 bool, local net.IP) (net.PacketConn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	conn, err := m.lookup(ufrag, isIPv6, local, false)
	if err != nil {
		return nil, err
	}
	m.stopExpiry(conn)

	return newSharedPacketConn(conn, &conn.refs), nil
}

// lookup runs under m.mu for both callers and inbound streams. A published
// connection with no references is waiting for its first claim.
func (m *TCPMuxDefault) lookup(ufrag string, isIPv6 bool, local net.IP, fromStun bool) (*tcpPacketConn, error) {
	if m.closed {
		return nil, io.ErrClosedPipe
	}
	key := tcpLocalKey{ipv6: isIPv6, ip: local.String()}
	if conn := m.conns[ufrag][key]; conn != nil {
		return conn, nil
	}
	addr, ok := m.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, ErrGetTransportAddress
	}
	localAddr := *addr
	localAddr.IP = local

	conn := newTCPPacketConn(tcpPacketParams{
		ReadBuffer:  m.params.ReadBufferSize,
		WriteBuffer: m.params.WriteBufferSize,
		LocalAddr:   &localAddr,
		Logger:      m.params.Logger,
	})
	conn.mux = m
	conn.ufrag = ufrag
	conn.key = key
	if m.conns[ufrag] == nil {
		m.conns[ufrag] = make(map[tcpLocalKey]*tcpPacketConn)
	}
	m.conns[ufrag][key] = conn
	// Shutdown also drains physical closes already detached by another caller.
	m.wg.Add(1)
	if d := m.params.AliveDurationForConnFromStun; fromStun && d > 0 {
		m.wg.Add(1)
		conn.aliveTimer = time.AfterFunc(d, func() {
			defer m.wg.Done()
			m.expire(conn)
		})
	}
	return conn, nil
}

// stopExpiry runs under m.mu. An already running callback owns its own Done.
func (m *TCPMuxDefault) stopExpiry(conn *tcpPacketConn) {
	if conn.aliveTimer != nil {
		if conn.aliveTimer.Stop() {
			m.wg.Done()
		}
		conn.aliveTimer = nil
	}
}

func (m *TCPMuxDefault) expire(conn *tcpPacketConn) {
	m.mu.Lock()
	expired := conn.refs.Load() == 0 && m.detach(conn)
	m.mu.Unlock()
	if expired {
		m.closeRegistration(conn)
		m.params.Logger.Warn("close tcp packet conn by alive timeout")
	}
}

// release runs once per shared handle. The last handle retires its
// registration before another lookup can claim the same reader.
func (t *tcpPacketConn) release() error {
	m := t.mux
	m.mu.Lock()
	retired := t.refs.Add(-1) == 0 && m.detach(t)
	m.mu.Unlock()
	if retired {
		m.closeRegistration(t)
	}
	return nil
}

// detach retires exactly one registration under m.mu. Only the caller
// that removed it is responsible for closing it after unlocking.
func (m *TCPMuxDefault) detach(conn *tcpPacketConn) bool {
	group := m.conns[conn.ufrag]
	if group[conn.key] != conn {
		return false
	}
	m.stopExpiry(conn)
	delete(group, conn.key)
	if len(group) == 0 {
		delete(m.conns, conn.ufrag)
	}
	return true
}

func (m *TCPMuxDefault) closeRegistration(conn *tcpPacketConn) {
	defer m.wg.Done()
	m.closeAndLogError(conn)
}

func (m *TCPMuxDefault) closeAndLogError(closer io.Closer) {
	err := closer.Close()
	if err != nil {
		m.params.Logger.Warnf("Error closing connection: %s", err)
	}
}

func (m *TCPMuxDefault) handleConn(conn net.Conn) {
	buf := make([]byte, 512)

	if m.params.FirstStunBindTimeout > 0 {
		if err := conn.SetReadDeadline(time.Now().Add(m.params.FirstStunBindTimeout)); err != nil {
			m.params.Logger.Warnf(
				"Failed to set read deadline for first STUN message: %s to %s , err: %s",
				conn.RemoteAddr(),
				conn.LocalAddr(),
				err,
			)
		}
	}
	n, err := readStreamingPacket(conn, buf)
	if err != nil {
		if errors.Is(err, io.ErrShortBuffer) {
			m.params.Logger.Warnf("Buffer too small for first packet from %s: %s", conn.RemoteAddr(), err)
		} else {
			m.params.Logger.Warnf("Error reading first packet from %s: %s", conn.RemoteAddr(), err)
		}
		m.closeAndLogError(conn)

		return
	}
	if err = conn.SetReadDeadline(time.Time{}); err != nil {
		m.params.Logger.Warnf("Failed to reset read deadline from %s: %s", conn.RemoteAddr(), err)
	}

	buf = buf[:n]

	msg := &stun.Message{
		Raw: slices.Clone(buf),
	}
	if err = msg.Decode(); err != nil {
		m.closeAndLogError(conn)
		m.params.Logger.Warnf("Failed to handle decode ICE from %s to %s: %v", conn.RemoteAddr(), conn.LocalAddr(), err)

		return
	}

	if m == nil || msg.Type.Method != stun.MethodBinding { // Not a STUN
		m.closeAndLogError(conn)
		m.params.Logger.Warnf("Not a STUN message from %s to %s", conn.RemoteAddr(), conn.LocalAddr())

		return
	}

	for _, attr := range msg.Attributes {
		m.params.Logger.Debugf("Message attribute: %s", attr.String())
	}

	attr, err := msg.Get(stun.AttrUsername)
	if err != nil {
		m.closeAndLogError(conn)
		m.params.Logger.Warnf(
			"No Username attribute in STUN message from %s to %s",
			conn.RemoteAddr(),
			conn.LocalAddr(),
		)

		return
	}

	ufrag, _, _ := strings.Cut(string(attr), ":")
	m.params.Logger.Debugf("Ufrag: %s", ufrag)

	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		m.closeAndLogError(conn)
		m.params.Logger.Warnf(
			"Failed to get host in STUN message from %s to %s",
			conn.RemoteAddr(),
			conn.LocalAddr(),
		)

		return
	}

	isIPv6 := net.ParseIP(host).To4() == nil

	localAddr, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		m.closeAndLogError(conn)
		m.params.Logger.Warnf(
			"Failed to get local tcp address in STUN message from %s to %s",
			conn.RemoteAddr(),
			conn.LocalAddr(),
		)

		return
	}
	m.mu.Lock()

	packetConn, err := m.lookup(ufrag, isIPv6, localAddr.IP, true)
	m.mu.Unlock()
	if err != nil {
		m.closeAndLogError(conn)
		m.params.Logger.Warnf("Failed to create packetConn for STUN message from %s to %s: %s", conn.RemoteAddr(), conn.LocalAddr(), err)
		return
	}

	if err := packetConn.AddConn(conn, buf); err != nil {
		m.closeAndLogError(conn)
		m.params.Logger.Warnf(
			"Error adding conn to tcpPacketConn from %s to %s: %s",
			conn.RemoteAddr(),
			conn.LocalAddr(),
			err,
		)

		return
	}
}

// Close closes the listener and waits for all goroutines to exit.
func (m *TCPMuxDefault) Close() error {
	m.mu.Lock()
	m.closed = true

	var removed []*tcpPacketConn
	for _, group := range m.conns {
		for _, conn := range group {
			m.detach(conn)
			removed = append(removed, conn)
		}
	}
	m.mu.Unlock()

	// Listener.Close may wait for accepted streams to close.
	for _, conn := range removed {
		m.closeRegistration(conn)
	}
	err := m.params.Listener.Close()
	m.wg.Wait()

	return err
}

// RemoveConnByUfrag closes all local registrations for a fragment.
func (m *TCPMuxDefault) RemoveConnByUfrag(ufrag string) {
	m.mu.Lock()
	var removed []*tcpPacketConn
	for _, conn := range m.conns[ufrag] {
		m.detach(conn)
		removed = append(removed, conn)
	}
	m.mu.Unlock()
	for _, conn := range removed {
		m.closeRegistration(conn)
	}
}

const streamingPacketHeaderLen = 2

// readStreamingPacket reads 1 packet from stream
// read packet  bytes https://tools.ietf.org/html/rfc4571#section-2
// 2-byte length header prepends each packet:
//
//	 0                   1                   2                   3
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	-----------------------------------------------------------------
//	|             LENGTH            |  RTP or RTCP packet ...       |
//	-----------------------------------------------------------------
func readStreamingPacket(conn net.Conn, buf []byte) (int, error) {
	header := make([]byte, streamingPacketHeaderLen)
	var bytesRead, n int
	var err error

	for bytesRead < streamingPacketHeaderLen {
		if n, err = conn.Read(header[bytesRead:streamingPacketHeaderLen]); err != nil {
			return 0, err
		}
		bytesRead += n
	}

	length := int(binary.BigEndian.Uint16(header))

	if length > cap(buf) {
		return length, io.ErrShortBuffer
	}

	bytesRead = 0
	for bytesRead < length {
		if n, err = conn.Read(buf[bytesRead:length]); err != nil {
			return 0, err
		}
		bytesRead += n
	}

	return bytesRead, nil
}

func writeStreamingPacket(conn net.Conn, buf []byte) (int, error) {
	bufCopy := make([]byte, streamingPacketHeaderLen+len(buf))
	binary.BigEndian.PutUint16(bufCopy, uint16(len(buf))) //nolint:gosec // G115
	copy(bufCopy[2:], buf)

	n, err := conn.Write(bufCopy)
	if err != nil {
		return 0, err
	}

	return n - streamingPacketHeaderLen, nil
}
