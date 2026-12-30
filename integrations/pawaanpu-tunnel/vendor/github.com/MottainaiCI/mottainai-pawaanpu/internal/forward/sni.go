/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package forward

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"
)

const (
	helloTimeout = 10 * time.Second
	maxHello     = 64 << 10
)

var errHello = errors.New("client hello read")

// helloConn records what is read and discards what is written: the handshake
// is always interrupted before an answer.
type helloConn struct {
	net.Conn
	r io.Reader
}

func (c *helloConn) Read(p []byte) (int, error)      { return c.r.Read(p) }
func (c *helloConn) Write(p []byte) (int, error)     { return len(p), nil }
func (c *helloConn) SetDeadline(time.Time) error     { return nil }
func (c *helloConn) SetReadDeadline(time.Time) error { return nil }

// prefixConn returns the bytes already read before those of the connection.
type prefixConn struct {
	net.Conn
	prefix *bytes.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if c.prefix.Len() > 0 {
		return c.prefix.Read(p)
	}
	return c.Conn.Read(p)
}

// serverName reads the name requested by a TLS client without terminating the
// connection. The connection returned starts from the first byte.
func serverName(c net.Conn) (string, net.Conn, error) {
	if err := c.SetReadDeadline(time.Now().Add(helloTimeout)); err != nil {
		return "", nil, err
	}
	var read bytes.Buffer
	name, found := "", false
	err := tls.Server(&helloConn{Conn: c, r: io.TeeReader(io.LimitReader(c, maxHello), &read)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			name, found = h.ServerName, true
			return nil, errHello
		}}).Handshake()
	if !found {
		return "", nil, err
	}
	return name, &prefixConn{Conn: c, prefix: bytes.NewReader(read.Bytes())}, c.SetReadDeadline(time.Time{})
}
