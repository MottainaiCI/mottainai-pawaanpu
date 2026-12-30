/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package testutil

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// Proxy is a TCP proxy that can interrupt the connections of a plane.
type Proxy struct {
	Port   uint32
	target string
	l      net.Listener

	mu    sync.Mutex
	down  bool
	conns []net.Conn
}

// NewProxy creates a proxy for a local port.
func NewProxy(t testing.TB, target uint32) *Proxy {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	Must(t, err)
	p := &Proxy{l: l, Port: uint32(l.Addr().(*net.TCPAddr).Port),
		target: (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(target)}).String()}
	t.Cleanup(func() { l.Close(); p.Cut(0) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			p.forward(c)
		}
	}()
	return p
}

func (p *Proxy) forward(c net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, err := net.Dial("tcp4", p.target)
	if p.down || err != nil {
		c.Close()
		if s != nil {
			s.Close()
		}
		return
	}
	p.conns = append(p.conns, c, s)
	for _, d := range [][2]net.Conn{{c, s}, {s, c}} {
		go func() { _, _ = io.Copy(d[0], d[1]); d[0].Close(); d[1].Close() }()
	}
}

// Cut closes the connections and refuses the new ones for the duration.
func (p *Proxy) Cut(d time.Duration) {
	p.mu.Lock()
	for _, c := range p.conns {
		c.Close()
	}
	p.conns, p.down = nil, true
	p.mu.Unlock()
	time.Sleep(d)
	p.mu.Lock()
	p.down = false
	p.mu.Unlock()
}
