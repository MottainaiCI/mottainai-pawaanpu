/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package relay receives the outbound connections of the runtimes that can't
// accept incoming ones. A runtime opens a SSH connection for every plane and
// asks to forward the streams of that plane (streamlocal-forward of OpenSSH,
// with the name of the plane as path). The relay copies the encrypted streams
// of the clients: it can't read them.
package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/forward"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/session"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/version"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"

	"golang.org/x/crypto/ssh"
)

const (
	handshakeTimeout  = 15 * time.Second
	keepaliveInterval = 15 * time.Second
	forwardRequest    = "streamlocal-forward@openssh.com"
	forwardCancel     = "cancel-streamlocal-forward@openssh.com"
	forwardChannel    = "forwarded-streamlocal@openssh.com"
	runtimeExtension  = "pawaanpu-runtime"
)

// Runtime is authorized to connect to the relay.
type Runtime struct {
	ID     string            `yaml:"id"`
	Keys   []string          `yaml:"keys"` // Format of authorized_keys.
	Labels map[string]string `yaml:"labels"`
}

// Config of the relay.
type Config struct {
	SSH struct {
		Address        string `yaml:"address"`
		HostKey        string `yaml:"host_key"`
		MaxConnections int    `yaml:"max_connections"`
	} `yaml:"ssh"`
	Public   forward.Config          `yaml:"public"`
	Runtimes []Runtime               `yaml:"runtimes"`
	Status   string                  `yaml:"status"`
	Announce registry.AnnounceConfig `yaml:"announce"`
}

type tunnel struct {
	conn   *ssh.ServerConn
	path   string
	remote string
	since  time.Time
}

type tunnelKey struct {
	id    string
	plane session.Plane
}

// Relay is the server of the tunnels.
type Relay struct {
	cfg      Config
	log      *slog.Logger
	ssh      *ssh.ServerConfig
	listener net.Listener
	public   *forward.Server
	slots    resources.Semaphore
	labels   map[string]map[string]string

	mu      sync.Mutex
	tunnels map[tunnelKey]*tunnel
	conns   map[net.Conn]bool
	closed  bool
	wg      sync.WaitGroup
}

// Start opens the listeners.
func Start(cfg Config, log *slog.Logger) (*Relay, error) {
	if cfg.SSH.Address == "" {
		cfg.SSH.Address = "0.0.0.0:2222"
	}
	if cfg.SSH.MaxConnections <= 0 {
		cfg.SSH.MaxConnections = 1024
	}
	r := &Relay{cfg: cfg, log: log, slots: resources.NewSemaphore(cfg.SSH.MaxConnections),
		labels: map[string]map[string]string{}, tunnels: map[tunnelKey]*tunnel{}, conns: map[net.Conn]bool{}}
	keys := map[string]string{}
	for _, rt := range cfg.Runtimes {
		if !forward.ValidID(rt.ID) || r.labels[rt.ID] != nil {
			return nil, fmt.Errorf("runtime id %q not valid or duplicated", rt.ID)
		}
		if len(rt.Keys) == 0 {
			return nil, fmt.Errorf("runtime %s without keys", rt.ID)
		}
		r.labels[rt.ID] = map[string]string{}
		if rt.Labels != nil {
			r.labels[rt.ID] = rt.Labels
		}
		for _, k := range rt.Keys {
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k))
			if err != nil {
				return nil, fmt.Errorf("runtime %s: invalid key: %w", rt.ID, err)
			}
			if other, ok := keys[string(pub.Marshal())]; ok {
				return nil, fmt.Errorf("the runtimes %s and %s have the same key", other, rt.ID)
			}
			keys[string(pub.Marshal())] = rt.ID
		}
	}
	data, err := os.ReadFile(cfg.SSH.HostKey)
	if err != nil {
		return nil, fmt.Errorf("error on read ssh.host_key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("error on read ssh.host_key: %w", err)
	}
	r.ssh = &ssh.ServerConfig{MaxAuthTries: 3, ServerVersion: "SSH-2.0-pawaanpu-relay_" + version.Version,
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if id, ok := keys[string(k.Marshal())]; ok {
				return &ssh.Permissions{Extensions: map[string]string{runtimeExtension: id}}, nil
			}
			return nil, errors.New("key not authorized")
		}}
	r.ssh.AddHostKey(signer)

	if r.listener, err = net.Listen("tcp", cfg.SSH.Address); err != nil {
		return nil, err
	}
	if r.public, err = forward.Start(cfg.Public, r.Dial, log); err != nil {
		r.listener.Close()
		return nil, err
	}
	r.wg.Add(1)
	go func() { defer r.wg.Done(); r.accept() }()
	return r, nil
}

// SSHAddress returns the address for the runtimes.
func (r *Relay) SSHAddress() string { return r.listener.Addr().String() }

// Public returns the forwarder for the clients.
func (r *Relay) Public() *forward.Server { return r.public }

func (r *Relay) track(c net.Conn, add bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !add {
		delete(r.conns, c)
		return true
	}
	if r.closed {
		return false
	}
	r.conns[c] = true
	return true
}

func (r *Relay) accept() {
	for {
		c, err := r.listener.Accept()
		if err != nil {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if closed {
				return
			}
			r.log.Error("error on accept", "error", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !r.slots.TryAcquire() {
			c.Close()
			continue
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer r.slots.Release()
			defer c.Close()
			if !r.track(c, true) {
				return
			}
			defer r.track(c, false)
			if err := r.serve(c); err != nil {
				r.log.Warn("runtime connection refused", "address", c.RemoteAddr(), "error", err)
			}
		}()
	}
}

func (r *Relay) serve(c net.Conn) error {
	if err := c.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return err
	}
	conn, channels, requests, err := ssh.NewServerConn(c, r.ssh)
	if err != nil {
		return err
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return err
	}
	id := conn.Permissions.Extensions[runtimeExtension]
	go func() { // No shell, command or outgoing connection.
		for ch := range channels {
			_ = ch.Reject(ssh.Prohibited, "only the reverse forwards are permitted")
		}
	}()
	alive := make(chan struct{})
	defer close(alive)
	go keepalive(conn, alive)

	var key *tunnelKey
	defer func() {
		if key != nil {
			r.remove(*key, conn)
		}
	}()
	for req := range requests {
		var p struct{ Path string }
		ok := false
		switch req.Type {
		case forwardRequest:
			// A connection for every plane: they must be independent.
			if err := ssh.Unmarshal(req.Payload, &p); err == nil && key == nil {
				if plane := planeOf(p.Path); plane != "" {
					key, ok = &tunnelKey{id, plane}, true
					r.add(*key, &tunnel{conn: conn, path: p.Path, remote: c.RemoteAddr().String(), since: time.Now()})
				}
			}
			if !ok {
				r.log.Warn("forward refused", "runtime", id, "path", p.Path)
			}
		case forwardCancel:
			if key != nil {
				r.remove(*key, conn)
				key, ok = nil, true
			}
		}
		if req.WantReply {
			_ = req.Reply(ok, nil)
		}
	}
	return nil
}

func planeOf(path string) session.Plane {
	for _, p := range session.Planes {
		if strings.TrimPrefix(path, "/") == string(p) {
			return p
		}
	}
	return ""
}

func keepalive(conn *ssh.ServerConn, done <-chan struct{}) {
	t := time.NewTicker(keepaliveInterval)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		answer := make(chan error, 1)
		go func() {
			_, _, err := conn.SendRequest("keepalive@openssh.com", true, nil)
			answer <- err
		}()
		select {
		case err := <-answer:
			if err == nil {
				continue
			}
		case <-time.After(keepaliveInterval):
		}
		conn.Close()
		return
	}
}

// add registers a tunnel. It replaces the previous one of the same plane: after
// a network failure the relay could still consider it open.
func (r *Relay) add(k tunnelKey, t *tunnel) {
	r.mu.Lock()
	old := r.tunnels[k]
	r.tunnels[k] = t
	r.mu.Unlock()
	if old != nil {
		old.conn.Close()
	}
	r.log.Info("tunnel open", "runtime", k.id, "plane", k.plane, "address", t.remote)
}

func (r *Relay) remove(k tunnelKey, conn *ssh.ServerConn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t := r.tunnels[k]; t != nil && t.conn == conn {
		delete(r.tunnels, k)
		r.log.Info("tunnel closed", "runtime", k.id, "plane", k.plane)
	}
}

// Dial opens a stream to a plane of a runtime.
func (r *Relay) Dial(ctx context.Context, id string, plane session.Plane) (net.Conn, error) {
	r.mu.Lock()
	t := r.tunnels[tunnelKey{id, plane}]
	r.mu.Unlock()
	if t == nil {
		return nil, forward.ErrUnknown
	}
	type result struct {
		ch  ssh.Channel
		err error
	}
	ans := make(chan result, 1)
	go func() {
		ch, reqs, err := t.conn.OpenChannel(forwardChannel, ssh.Marshal(struct{ Path, Reserved string }{Path: t.path}))
		if err == nil {
			go ssh.DiscardRequests(reqs)
		}
		ans <- result{ch, err}
	}()
	select {
	case a := <-ans:
		if a.err != nil {
			return nil, a.err
		}
		return &channelConn{Channel: a.ch, local: t.conn.LocalAddr(), remote: t.conn.RemoteAddr()}, nil
	case <-ctx.Done():
		go func() {
			if a := <-ans; a.err == nil {
				a.ch.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// channelConn is a SSH channel used as a connection, without deadlines.
type channelConn struct {
	ssh.Channel
	local, remote net.Addr
}

func (c *channelConn) LocalAddr() net.Addr              { return c.local }
func (c *channelConn) RemoteAddr() net.Addr             { return c.remote }
func (c *channelConn) SetDeadline(time.Time) error      { return nil }
func (c *channelConn) SetReadDeadline(time.Time) error  { return nil }
func (c *channelConn) SetWriteDeadline(time.Time) error { return nil }

// RuntimeState is the state of the tunnels of a runtime.
type RuntimeState struct {
	ID        string            `json:"id"`
	Labels    map[string]string `json:"labels,omitempty"`
	Connected bool              `json:"connected"` // All the planes.
	Planes    map[string]string `json:"planes"`    // Time of the connection.
}

// Runtimes returns the state of all the runtimes authorized.
func (r *Relay) Runtimes() []RuntimeState {
	r.mu.Lock()
	defer r.mu.Unlock()
	ans := []RuntimeState{}
	for _, rt := range r.cfg.Runtimes {
		s := RuntimeState{ID: rt.ID, Labels: r.labels[rt.ID], Planes: map[string]string{}}
		for _, p := range session.Planes {
			if t := r.tunnels[tunnelKey{rt.ID, p}]; t != nil {
				s.Planes[string(p)] = t.since.UTC().Format(time.RFC3339)
			}
		}
		s.Connected = len(s.Planes) == len(session.Planes)
		ans = append(ans, s)
	}
	return ans
}

// Close interrupts the tunnels and the clients.
func (r *Relay) Close() {
	r.mu.Lock()
	r.closed = true
	for c := range r.conns {
		c.Close()
	}
	r.mu.Unlock()
	r.listener.Close()
	r.public.Close()
	r.wg.Wait()
}

// Drop closes the tunnel of a plane: the runtime opens it again.
func (r *Relay) Drop(id string, plane session.Plane) {
	r.mu.Lock()
	t := r.tunnels[tunnelKey{id, plane}]
	r.mu.Unlock()
	if t != nil {
		t.conn.Close()
	}
}
