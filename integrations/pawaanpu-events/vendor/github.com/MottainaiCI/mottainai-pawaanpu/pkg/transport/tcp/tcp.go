/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package tcp implements the TCP transport, always protected by the mutual
// TLS.
package tcp

import (
	"context"
	"net"
	"strconv"
	"time"
)

// Listen creates a listener for IPv4 or IPv6. The address 0.0.0.0 is only
// IPv4, :: is IPv6 and (with the default of the kernel) IPv4.
func Listen(address string, port uint32) (net.Listener, error) {
	network := "tcp"
	if ip := net.ParseIP(address); ip != nil && ip.To4() != nil {
		network = "tcp4"
	}
	lc := net.ListenConfig{KeepAlive: 30 * time.Second}
	return lc.Listen(context.Background(), network,
		net.JoinHostPort(address, strconv.FormatUint(uint64(port), 10)))
}

// Dial connects to host:port.
func Dial(ctx context.Context, address string) (net.Conn, error) {
	d := net.Dialer{KeepAlive: 30 * time.Second}
	return d.DialContext(ctx, "tcp", address)
}
