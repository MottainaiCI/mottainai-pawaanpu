/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package forward

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/session"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// echo is a TLS server that returns what it receives.
func echo(t *testing.T) (string, *pki.CA) {
	ca, err := pki.NewCA("t", time.Hour)
	must(t, err)
	cert, key, err := ca.Issue("vm1", []string{"vm1", "vm2"}, true, time.Hour)
	must(t, err)
	pair, err := tls.X509KeyPair(cert, key)
	must(t, err)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	must(t, err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().String(), ca
}

func TestForward(t *testing.T) {
	upstream, _ := echo(t)
	s, err := Start(Config{Address: "127.0.0.1", MaxConnections: 3, MaxConnectionsPerRuntime: 2}, func(ctx context.Context, id string, _ session.Plane) (net.Conn, error) {
		if id == "unknown" {
			return nil, ErrUnknown
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", upstream)
	}, slog.New(slog.DiscardHandler))
	must(t, err)
	defer s.Close()
	addr := func(p session.Plane) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(s.Port(p)))) }
	dial := func(p session.Plane, name string) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr(p), &tls.Config{ServerName: name, InsecureSkipVerify: true})
	}
	works := func(c *tls.Conn) bool {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 4)
		_, err := c.Write([]byte("ping"))
		if err == nil {
			_, err = io.ReadFull(c, b)
		}
		return err == nil && string(b) == "ping"
	}
	a, err := dial("control", "vm1")
	must(t, err)
	b, err := dial("control", "vm1")
	must(t, err)
	defer b.Close() // Not collected before: it would release its slot.
	if !works(a) || !works(b) {
		t.Fatal("connections not forwarded")
	}
	// Limit of the runtime, that doesn't involve the others nor the planes.
	if _, err := dial("control", "vm1"); err == nil {
		t.Error("limit of the runtime not applied")
	}
	// The slot of the refused connection could be still in use.
	c, err := dial("control", "vm2")
	for i := 0; err != nil && i < 50; i++ {
		time.Sleep(20 * time.Millisecond)
		c, err = dial("control", "vm2")
	}
	must(t, err)
	d, err := dial("events", "vm1")
	must(t, err)
	if !works(c) || !works(d) {
		t.Error("other runtime or plane limited")
	}
	if _, err := dial("control", "vm2"); err == nil {
		t.Error("limit of the plane not applied")
	}
	s.Disconnect("vm1")
	if works(a) || works(d) || !works(c) {
		t.Error("unexpected connections after Disconnect")
	}
	for _, n := range []string{"unknown", "not_valid", "127.0.0.1", ""} {
		if _, err := dial("data", n); err == nil {
			t.Errorf("name %q accepted", n)
		}
	}
	// Without TLS nothing is forwarded.
	p, err := net.Dial("tcp", addr("data"))
	must(t, err)
	defer p.Close()
	_, _ = p.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	_ = p.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := io.Copy(io.Discard, p); n > 0 && err == nil {
		// At most a TLS alert.
		if n > 7 {
			t.Errorf("%d bytes for a plain connection", n)
		}
	}
}
