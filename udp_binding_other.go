// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !linux

package ice

import (
	"net"
	"net/netip"
)

func localIPv4Binding(_ *net.UDPConn, ip netip.Addr) bool {
	addresses, err := net.InterfaceAddrs()
	return err == nil && assignedIPv4(ip, addresses)
}
