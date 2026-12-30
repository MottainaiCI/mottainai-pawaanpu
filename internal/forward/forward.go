/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package forward connects the remote clients to the runtimes that they can't
// reach. A client selects a runtime with the TLS server name: the forwarder
// reads only that name and copies the encrypted bytes, so the mutual
// authentication remains between the client and the runtime. A forwarder
// compromised can interrupt the connections but not read them, modify them or
// act as a client.
package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/session"
)

const dialTimeout = 10 * time.Second

// ErrUnknown is returned for a runtime not available.
var ErrUnknown = errors.New("runtime not available")

var idFormat = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidID returns true if the id of a runtime can be used as a server name.
func ValidID(id string) bool { return idFormat.MatchString(id) }

// Dialer connects to a plane of a runtime.
type Dialer func(ctx context.Context, runtimeID string, plane session.Plane) (net.Conn, error)

// Config is the public side of a forwarder.
type Config struct {
	Address string `yaml:"address"`
	Ports   struct {
		Control uint16 `yaml:"control"`
		Data    uint16 `yaml:"data"`
		Events  uint16 `yaml:"events"`
	} `yaml:"ports"`
	// Domain is an optional suffix of the names: with example.org the runtime
	// build-1 is available also as build-1.example.org.
	Domain string `yaml:"domain"`
	// Limits for every plane.
	MaxConnections           int `yaml:"max_connections"`
	MaxConnectionsPerRuntime int `yaml:"max_connections_per_runtime"`
}

// Defaults sets the values not defined.
func (c *Config) Defaults() {
	if c.Address == "" {
		c.Address = "0.0.0.0"
	}
	if c.Ports.Control == 0 && c.Ports.Data == 0 && c.Ports.Events == 0 {
		c.Ports.Control, c.Ports.Data, c.Ports.Events = 8443, 8444, 8445
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = 1024
	}
	if c.MaxConnectionsPerRuntime <= 0 {
		c.MaxConnectionsPerRuntime = 64
	}
}

// Stats are the counters of a plane.
type Stats struct {
	Plane    string `json:"plane"`
	Address  string `json:"address"`
	Active   int    `json:"active"`
	Total    uint64 `json:"total"`
	Refused  uint64 `json:"refused"`
	Received uint64 `json:"received_bytes"` // From the clients.
	Sent     uint64 `json:"sent_bytes"`
}

type plane struct {
	name     session.Plane
	listener net.Listener
	slots    resources.Semaphore

	mu       sync.Mutex
	stats    Stats
	runtimes map[string]int
	conns    map[net.Conn]string // Runtime of the clients connected.
}

// Server is a forwarder. Every plane has its own listener and limits.
type Server struct {
	cfg    Config
	dial   Dialer
	log    *slog.Logger
	planes []*plane
	ctx    context.Context
	stop   context.CancelFunc
	wg     sync.WaitGroup
}

// Start opens the listeners of the three planes. Port 0 with tests only.
func Start(cfg Config, dial Dialer, log *slog.Logger) (*Server, error) {
	s := &Server{cfg: cfg, dial: dial, log: log}
	s.ctx, s.stop = context.WithCancel(context.Background())
	for i, port := range []uint16{cfg.Ports.Control, cfg.Ports.Data, cfg.Ports.Events} {
		l, err := net.Listen("tcp", net.JoinHostPort(cfg.Address, strconv.Itoa(int(port))))
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("error on listen (%s plane): %w", session.Planes[i], err)
		}
		p := &plane{name: session.Planes[i], listener: l, slots: resources.NewSemaphore(cfg.MaxConnections),
			stats:    Stats{Plane: string(session.Planes[i]), Address: l.Addr().String()},
			runtimes: map[string]int{}, conns: map[net.Conn]string{}}
		s.planes = append(s.planes, p)
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.accept(p) }()
	}
	return s, nil
}

func (s *Server) accept(p *plane) {
	for {
		c, err := p.listener.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			s.log.Error("error on accept", "plane", p.name, "error", err)
			time.Sleep(100 * time.Millisecond) // I.e. too many open files.
			continue
		}
		if !p.slots.TryAcquire() {
			p.refuse()
			c.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer p.slots.Release()
			defer c.Close()
			if err := s.serve(p, c); err != nil && s.ctx.Err() == nil {
				p.refuse()
				s.log.Warn("connection refused", "plane", p.name, "client", c.RemoteAddr(), "error", err)
			}
		}()
	}
}

func (p *plane) refuse() { p.mu.Lock(); p.stats.Refused++; p.mu.Unlock() }

// runtimeID returns the runtime selected by a server name.
func (s *Server) runtimeID(name string) (string, error) {
	name = strings.ToLower(name)
	if d := strings.ToLower(s.cfg.Domain); d != "" {
		name = strings.TrimSuffix(name, "."+strings.TrimPrefix(d, "."))
	}
	if !ValidID(name) {
		return "", fmt.Errorf("invalid server name %q", name)
	}
	return name, nil
}

func (p *plane) add(c net.Conn, id string, max int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.runtimes[id] >= max {
		return false
	}
	p.runtimes[id]++
	p.conns[c] = id
	p.stats.Total++
	return true
}

func (p *plane) remove(c net.Conn, id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.conns, c)
	if p.runtimes[id]--; p.runtimes[id] == 0 {
		delete(p.runtimes, id)
	}
}

func (s *Server) serve(p *plane, c net.Conn) error {
	// A client that sends nothing is closed also at the stop.
	defer context.AfterFunc(s.ctx, func() { c.Close() })()
	name, client, err := serverName(c)
	if err != nil {
		return fmt.Errorf("TLS client hello not valid: %w", err)
	}
	id, err := s.runtimeID(name)
	if err != nil {
		return err
	}
	if !p.add(c, id, s.cfg.MaxConnectionsPerRuntime) {
		return fmt.Errorf("too many connections to the runtime %s", id)
	}
	defer p.remove(c, id)
	ctx, cancel := context.WithTimeout(s.ctx, dialTimeout)
	upstream, err := s.dial(ctx, id, p.name)
	cancel()
	if err != nil {
		return fmt.Errorf("runtime %s: %w", id, err)
	}
	defer upstream.Close()
	defer context.AfterFunc(s.ctx, func() { upstream.Close() })()
	received, sent := Pipe(client, upstream)
	p.mu.Lock()
	p.stats.Received += received
	p.stats.Sent += sent
	p.mu.Unlock()
	return nil
}

// Pipe copies the data in both directions until both are closed. The end of a
// direction is propagated without interrupting the other.
func Pipe(client, upstream net.Conn) (received, sent uint64) {
	var wg sync.WaitGroup
	oneWay := func(dst, src net.Conn, n *uint64) {
		defer wg.Done()
		c, err := io.Copy(dst, src)
		*n = uint64(c)
		if err == nil {
			if p, ok := dst.(*prefixConn); ok {
				dst = p.Conn
			}
			if w, ok := dst.(interface{ CloseWrite() error }); ok && w.CloseWrite() == nil {
				return
			}
		}
		// Without a half close, or after an error, the connection is lost.
		client.Close()
		upstream.Close()
	}
	wg.Add(2)
	go oneWay(upstream, client, &received)
	go oneWay(client, upstream, &sent)
	wg.Wait()
	return
}

// Disconnect closes the clients of a runtime, i.e. when it's removed.
func (s *Server) Disconnect(id string) {
	for _, p := range s.planes {
		p.mu.Lock()
		for c, i := range p.conns {
			if i == id {
				c.Close()
			}
		}
		p.mu.Unlock()
	}
}

// Active returns the clients connected to a runtime, on all the planes.
func (s *Server) Active(id string) (n int) {
	for _, p := range s.planes {
		p.mu.Lock()
		n += p.runtimes[id]
		p.mu.Unlock()
	}
	return
}

// Stats returns the counters of the planes.
func (s *Server) Stats() []Stats {
	ans := []Stats{}
	for _, p := range s.planes {
		p.mu.Lock()
		st := p.stats
		st.Active = len(p.conns)
		p.mu.Unlock()
		ans = append(ans, st)
	}
	sort.SliceStable(ans, func(i, j int) bool { return ans[i].Plane < ans[j].Plane })
	return ans
}

// Port returns the port of a plane.
func (s *Server) Port(name session.Plane) uint32 {
	for _, p := range s.planes {
		if p.name == name {
			return uint32(p.listener.Addr().(*net.TCPAddr).Port)
		}
	}
	return 0
}

// Close interrupts all the connections.
func (s *Server) Close() {
	s.stop()
	for _, p := range s.planes {
		p.listener.Close()
	}
	s.wg.Wait()
}
