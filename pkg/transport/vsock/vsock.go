/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package vsock implements the AF_VSOCK transport, always protected by the
// mutual TLS. It doesn't require a network interface on the guest.
package vsock

import (
	"context"
	"net"

	"github.com/mdlayher/vsock"
	"golang.org/x/sys/unix"
)

// Listen accepts the connections of every context id (VMADDR_CID_ANY).
func Listen(port uint32) (net.Listener, error) {
	return vsock.ListenContextID(unix.VMADDR_CID_ANY, port, nil)
}

// Dial connects to the port of a context id.
func Dial(ctx context.Context, cid, port uint32) (net.Conn, error) {
	c, err := vsock.DialContext(ctx, cid, port, nil)
	if err != nil {
		return nil, err
	}
	return c, nil
}
