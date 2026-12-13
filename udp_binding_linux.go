// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ice

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// The private socket has one outstanding request and no subscriptions.
const routeSequence = 1

func localIPv4Binding(socket *net.UDPConn, ip netip.Addr) bool {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(fd) }()
	if !sameRouteContext(socket, fd) {
		return false
	}

	request := struct {
		Header      unix.NlMsghdr
		Route       unix.RtMsg
		Attribute   unix.RtAttr
		Destination [4]byte
	}{
		Header:      unix.NlMsghdr{Len: unix.NLMSG_HDRLEN + unix.SizeofRtMsg + unix.SizeofRtAttr + 4, Type: unix.RTM_GETROUTE, Flags: unix.NLM_F_REQUEST, Seq: routeSequence},
		Route:       unix.RtMsg{Family: unix.AF_INET, Dst_len: 32},
		Attribute:   unix.RtAttr{Len: unix.SizeofRtAttr + 4, Type: unix.RTA_DST},
		Destination: ip.As4(),
	}
	data, err := binary.Append(nil, binary.NativeEndian, request)
	if err != nil || unix.Sendto(fd, data, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return false
	}

	var reply [4096]byte
	n, _, flags, from, err := unix.Recvmsg(fd, reply[:], nil, 0)
	sender, ok := from.(*unix.SockaddrNetlink)
	if err != nil || flags != 0 || !ok || sender.Pid != 0 || sender.Groups != 0 {
		return false
	}
	return localRouteReply(reply[:n], ip)
}

func sameRouteContext(socket *net.UDPConn, fd int) bool {
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if err != nil {
		return false
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return false
	}
	same := false
	err = raw.Control(func(udp uintptr) {
		namespace, nsErr := unix.GetsockoptUint64(int(udp), unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
		device, devErr := unix.GetsockoptInt(int(udp), unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX)
		same = nsErr == nil && namespace == cookie && devErr == nil && device == 0
	})
	return err == nil && same
}

func localRouteReply(reply []byte, ip netip.Addr) bool {
	// Require one complete, aligned message before the standard parsers walk
	// its header and padded attribute lengths.
	if len(reply) < unix.NLMSG_HDRLEN+unix.SizeofRtMsg || len(reply)%unix.NLMSG_ALIGNTO != 0 ||
		uint64(binary.NativeEndian.Uint32(reply)) != uint64(len(reply)) {
		return false
	}
	messages, err := syscall.ParseNetlinkMessage(reply)
	if err != nil || len(messages) != 1 {
		return false
	}
	msg := messages[0]
	if msg.Header.Seq != routeSequence || msg.Header.Type != unix.RTM_NEWROUTE || msg.Header.Flags != 0 {
		return false
	}
	var route unix.RtMsg
	if _, err = binary.Decode(msg.Data, binary.NativeEndian, &route); err != nil ||
		route.Family != unix.AF_INET || route.Dst_len != 32 || route.Type != unix.RTN_LOCAL {
		return false
	}
	attrs, err := syscall.ParseNetlinkRouteAttr(&msg)
	if err != nil {
		return false
	}
	// The preferred source for reaching an alias may differ from the alias.
	found := false
	for _, attr := range attrs {
		if attr.Attr.Type == unix.RTA_DST {
			if found || !bytes.Equal(attr.Value, ip.AsSlice()) {
				return false
			}
			found = true
		}
	}
	return found
}
