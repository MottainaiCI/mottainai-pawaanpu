/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package integration contains what is common to the gateway and to the MCP
// server: the authorization of the users and their clients of the runtimes.
package integration

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/permission"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/identity"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Rule permits to some users the operations on some runtimes. The names are
// patterns with * and ?.
type Rule struct {
	Users    []string          `yaml:"users"`
	Groups   []string          `yaml:"groups"`
	Runtimes []string          `yaml:"runtimes"`
	Labels   map[string]string `yaml:"labels"`
	Allow    []string          `yaml:"allow"`
	Deny     []string          `yaml:"deny"`

	permissions *permission.Set
}

// Access contains the rules: the first one that matches the user and the
// runtime is used. Without a rule the runtime isn't visible.
type Access []*Rule

// Match returns true if a name matches a pattern with * and ?.
func Match(patterns []string, names ...string) bool {
	// The names could contain a slash, that for path.Match is a separator.
	flat := func(s string) string { return strings.ReplaceAll(s, "/", "\x01") }
	for _, p := range patterns {
		for _, n := range names {
			if ok, _ := path.Match(flat(p), flat(n)); ok {
				return true
			}
		}
	}
	return false
}

// Prepare validates the rules.
func (a Access) Prepare() error {
	for i, r := range a {
		if len(r.Users)+len(r.Groups) == 0 || len(r.Runtimes)+len(r.Labels) == 0 {
			return fmt.Errorf("access rule %d: users or groups, and runtimes or labels, are mandatory", i+1)
		}
		for _, p := range slices.Concat(r.Users, r.Groups, r.Runtimes) {
			if _, err := path.Match(p, ""); err != nil {
				return fmt.Errorf("access rule %d: invalid pattern %q", i+1, p)
			}
		}
		var err error
		if r.permissions, err = permission.New(r.Allow, r.Deny); err != nil {
			return fmt.Errorf("access rule %d: %w", i+1, err)
		}
	}
	return nil
}

// Permissions returns the permissions of a user on a runtime, nil if it isn't
// visible.
func (a Access) Permissions(u *identity.User, rt *registry.Runtime) *permission.Set {
	if rt.Users != nil && !rt.Users[u.Name] {
		return nil
	}
	for _, r := range a {
		if !Match(r.Users, u.Name) && !Match(r.Groups, u.Groups...) {
			continue
		}
		if len(r.Runtimes) > 0 && !Match(r.Runtimes, rt.ID) {
			continue
		}
		ok := true
		for k, v := range r.Labels {
			if l, found := rt.Labels[k]; !found || l != v {
				ok = false
			}
		}
		if ok {
			return r.permissions
		}
	}
	return nil
}

// any returns true if a rule of the user has a permission, for the runtimes not
// yet created.
func (a Access) any(u *identity.User, p permission.Permission) bool {
	return slices.ContainsFunc(a, func(r *Rule) bool {
		return (Match(r.Users, u.Name) || Match(r.Groups, u.Groups...)) && r.permissions.Has(p)
	})
}

// Credentials returns the certificate of a user for the runtimes and its
// expiration, zero if it's managed externally.
type Credentials func(user string) (*tls.Certificate, time.Time, error)

// PoolConfig contains the limits of the clients.
type PoolConfig struct {
	MaxClients  int           `yaml:"max_clients"`
	IdleTimeout time.Duration `yaml:"idle_timeout"`
}

type poolKey struct{ runtime, user string }

type poolEntry struct {
	key     poolKey
	ready   chan struct{}
	client  *pawaanpu.Client
	err     error
	refs    int
	used    time.Time
	renew   time.Time // When a new client must be created.
	removed bool
}

// renewBefore requires a new client some time before the end of the certificate:
// the runtime closes the connection there.
func (e *poolEntry) renewBefore(expires time.Time) {
	e.renew = time.Now().Add(time.Until(expires) * 8 / 10)
}

// Pool keeps a client for every user of every runtime: the connections of
// different users are never shared, because the identity belongs to them.
type Pool struct {
	cfg         PoolConfig
	registry    *registry.Registry
	roots       *x509.CertPool
	credentials Credentials
	name        string
	log         *slog.Logger

	mu      sync.Mutex
	entries map[poolKey]*poolEntry
	closed  bool
	stop    chan struct{}
	wg      sync.WaitGroup
}

// ErrBusy is returned over the limit of the clients.
var ErrBusy = errors.New("too many clients connected")

// NewPool creates the pool. ca verifies the certificates of the runtimes.
func NewPool(cfg PoolConfig, reg *registry.Registry, ca, clientName string, c Credentials, log *slog.Logger) (*Pool, error) {
	if cfg.MaxClients <= 0 {
		cfg.MaxClients = 256
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 10 * time.Minute
	}
	roots, err := pki.LoadPool(ca)
	if err != nil {
		return nil, fmt.Errorf("CA of the runtimes: %w", err)
	}
	p := &Pool{cfg: cfg, registry: reg, roots: roots, credentials: c, name: clientName, log: log,
		entries: map[poolKey]*poolEntry{}, stop: make(chan struct{})}
	reg.OnChange(p.Drop)
	p.wg.Add(1)
	go p.clean()
	return p, nil
}

// remove must be called with the mutex. The client is closed with the end of
// the last request.
func (p *Pool) remove(e *poolEntry) {
	if e.removed {
		return
	}
	e.removed = true
	if p.entries[e.key] == e {
		delete(p.entries, e.key)
	}
	if e.refs == 0 {
		p.close(e)
	}
}

func (p *Pool) close(e *poolEntry) {
	if e.client != nil {
		p.wg.Add(1)
		go func() { defer p.wg.Done(); e.client.Close() }()
	}
}

func (p *Pool) clean() {
	defer p.wg.Done()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
		}
		p.mu.Lock()
		now := time.Now()
		for _, e := range p.entries {
			if e.refs == 0 && (now.Sub(e.used) > p.cfg.IdleTimeout || !e.renew.IsZero() && now.After(e.renew)) {
				p.remove(e)
			}
		}
		p.mu.Unlock()
	}
}

// Drop forgets the clients of a runtime.
func (p *Pool) Drop(runtime string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, e := range p.entries {
		if k.runtime == runtime {
			p.remove(e)
		}
	}
}

// DropUser forgets the client of a user, closing its session.
func (p *Pool) DropUser(runtime, user string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.entries[poolKey{runtime, user}]; e != nil {
		p.remove(e)
	}
}

// Get returns the client of a user. release must be called at the end of the
// request.
func (p *Pool) Get(ctx context.Context, runtime, user string) (c *pawaanpu.Client, release func(), err error) {
	k := poolKey{runtime, user}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, errors.New("server stopped")
	}
	e := p.entries[k]
	if e != nil && !e.renew.IsZero() && time.Now().After(e.renew) {
		p.remove(e)
		e = nil
	}
	if e == nil {
		if len(p.entries) >= p.cfg.MaxClients {
			var oldest *poolEntry
			for _, o := range p.entries {
				if o.refs == 0 && (oldest == nil || o.used.Before(oldest.used)) {
					oldest = o
				}
			}
			if oldest == nil {
				p.mu.Unlock()
				return nil, nil, ErrBusy
			}
			p.remove(oldest)
		}
		e = &poolEntry{key: k, ready: make(chan struct{})}
		p.entries[k] = e
		e.refs++ // Of the connection in progress.
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.connect(e)
			close(e.ready)
			p.release(e)
		}()
	}
	e.refs++
	p.mu.Unlock()
	select {
	case <-e.ready:
	case <-ctx.Done():
		p.release(e)
		return nil, nil, ctx.Err()
	}
	if e.err != nil {
		p.release(e)
		return nil, nil, e.err
	}
	return e.client, sync.OnceFunc(func() { p.release(e) }), nil
}

func (p *Pool) release(e *poolEntry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e.refs--
	e.used = time.Now()
	if e.err != nil {
		e.removed = true
		if p.entries[e.key] == e {
			delete(p.entries, e.key)
		}
	} else if e.removed && e.refs == 0 {
		p.close(e)
	}
}

// Credentials returns the certificate of a user.
func (p *Pool) Credentials(user string) (*tls.Certificate, time.Time, error) {
	return p.credentials(user)
}

func (p *Pool) connect(e *poolEntry) {
	rt, err := p.registry.Get(e.key.runtime)
	if err != nil {
		e.err = err
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	endpoint, config := rt.Endpoint.Client(), (*tls.Config)(nil)
	if rt.Connect != nil {
		if endpoint, config, err = rt.Connect(ctx, e.key.user); err != nil {
			e.err = err
			return
		}
		if config != nil && len(config.Certificates) > 0 {
			if c, err := x509.ParseCertificate(config.Certificates[0].Certificate[0]); err == nil {
				e.renewBefore(c.NotAfter)
			}
		}
	} else {
		cert, expires, err := p.credentials(e.key.user)
		if err != nil {
			e.err = err
			return
		}
		if !expires.IsZero() {
			e.renewBefore(expires)
		}
		config = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: p.roots, ServerName: rt.Endpoint.ServerName,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }}
	}
	e.client, e.err = pawaanpu.Dial(ctx, endpoint, pawaanpu.Options{TLS: config, ClientName: p.name, Logger: p.log})
	if e.err != nil {
		if c := status.Code(e.err); c == codes.Unavailable || c == codes.DeadlineExceeded {
			p.registry.SetInfo(rt.ID, nil, e.err)
		}
		return
	}
	p.registry.SetInfo(rt.ID, info(ctx, e.client), nil)
}

// info reads the information of the runtime. It's only informative: the user
// could be without the permission.
func info(ctx context.Context, c *pawaanpu.Client) *registry.Info {
	i, err := c.Runtime.Info(ctx)
	if err != nil {
		return nil
	}
	s, err := c.Runtime.SystemInfo(ctx)
	if err != nil {
		return nil
	}
	o := c.Session()
	return &registry.Info{InstanceID: i.InstanceId, Name: i.Name, Version: i.Version, ProtocolVersion: o.ProtocolVersion,
		Hostname: s.Hostname, OS: s.Os, Arch: s.Arch, Kernel: s.Kernel, CPUs: s.Cpus, MemoryTotal: s.MemoryTotal,
		DiskTotal: s.DiskTotal, Transports: o.Capabilities.GetTransports(), Features: o.Capabilities.GetFeatures()}
}

// Len returns the number of clients.
func (p *Pool) Len() int { p.mu.Lock(); defer p.mu.Unlock(); return len(p.entries) }

// Close closes all the clients.
func (p *Pool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.stop)
	for _, e := range p.entries {
		e.removed = true
		p.close(e)
	}
	p.entries = map[poolKey]*poolEntry{}
	p.mu.Unlock()
	p.wg.Wait()
}
