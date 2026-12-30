/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package registry contains the runtimes known by a gateway. It's a directory
// and not a scheduler: the selection of a runtime belongs to its users.
package registry

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
)

// States of a runtime.
const (
	StatusUnknown = "unknown" // Static, never contacted.
	StatusOnline  = "online"
	StatusOffline = "offline"
)

const (
	defaultTTL = time.Minute
	minTTL     = 10 * time.Second
	maxTTL     = 10 * time.Minute
	// Time after which a runtime offline is forgotten.
	retention = time.Hour
	maxLabels = 32
)

var (
	ErrNotFound = errors.New("runtime not found")
	ErrOwner    = errors.New("the runtime is registered by another client")
	idFormat    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ValidID returns true for the ids, that are also valid DNS labels.
func ValidID(id string) bool { return idFormat.MatchString(id) }

// Ports of the planes, 0 for the defaults.
type Ports struct {
	Control uint32 `json:"control,omitempty" yaml:"control"`
	Data    uint32 `json:"data,omitempty" yaml:"data"`
	Events  uint32 `json:"events,omitempty" yaml:"events"`
}

// Endpoint is an address of a runtime.
type Endpoint struct {
	Transport string `json:"transport" yaml:"transport"` // vsock, tcp or unix (with TLS).
	Host      string `json:"host,omitempty" yaml:"host"`
	CID       uint32 `json:"cid,omitempty" yaml:"cid"`
	Directory string `json:"directory,omitempty" yaml:"directory"`
	Ports     Ports  `json:"ports,omitzero" yaml:"ports"`
	// ServerName is the name on the certificate of the runtime. For the
	// dynamic registrations it's always the id of the runtime.
	ServerName string `json:"server_name,omitempty" yaml:"server_name"`
}

// Client returns the endpoint of the SDK.
func (e Endpoint) Client() pawaanpu.Endpoint {
	return pawaanpu.Endpoint{Transport: e.Transport, Host: e.Host, CID: e.CID, Directory: e.Directory,
		Ports: pawaanpu.PlanePorts(e.Ports)}
}

// Validate verifies the address.
func (e Endpoint) Validate() error {
	ok := false
	switch e.Transport {
	case "tcp":
		ok = e.Host != ""
	case "vsock":
		ok = e.CID > 0
	case "unix":
		ok = e.Directory != ""
	}
	if !ok {
		return fmt.Errorf("invalid endpoint with transport %q", e.Transport)
	}
	return nil
}

// Info is the information read from the runtime by the gateway.
type Info struct {
	InstanceID      string   `json:"instance_id"`
	Name            string   `json:"name"`
	Hostname        string   `json:"hostname"`
	OS              string   `json:"os"`
	Arch            string   `json:"arch"`
	Kernel          string   `json:"kernel"`
	Version         string   `json:"version"`
	ProtocolVersion string   `json:"protocol_version"`
	Transports      []string `json:"transports,omitempty"`
	Features        []string `json:"features,omitempty"`
	CPUs            uint32   `json:"cpus"`
	MemoryTotal     uint64   `json:"memory_total"`
	DiskTotal       uint64   `json:"disk_total"`
}

// Runtime is a registered runtime.
type Runtime struct {
	ID           string            `json:"id" yaml:"id"`
	Labels       map[string]string `json:"labels,omitempty" yaml:"labels"`
	Endpoint     Endpoint          `json:"endpoint" yaml:"endpoint"`
	Static       bool              `json:"static" yaml:"-"`
	Registrar    string            `json:"registrar,omitempty" yaml:"-"`
	Status       string            `json:"status" yaml:"-"`
	Info         *Info             `json:"info,omitempty" yaml:"-"`
	RegisteredAt time.Time         `json:"registered_at" yaml:"-"`
	HeartbeatAt  *time.Time        `json:"last_heartbeat,omitempty" yaml:"-"`
	ExpiresAt    *time.Time        `json:"expires_at,omitempty" yaml:"-"`

	// Users are the only ones that can see the runtime, nil for all: see Attach.
	Users map[string]bool `json:"-" yaml:"-"`
	// Source is who supplied a runtime added with Attach.
	Source string `json:"-" yaml:"-"`
	// Connect, optional, returns the address and the credentials of the
	// user in place of Endpoint and of the common ones.
	Connect func(ctx context.Context, user string) (pawaanpu.Endpoint, *tls.Config, error) `json:"-" yaml:"-"`
}

// Validate verifies the values defined by who registers a runtime.
func (r *Runtime) Validate() error {
	if !ValidID(r.ID) {
		return fmt.Errorf("invalid runtime id %q", r.ID)
	}
	if len(r.Labels) > maxLabels {
		return errors.New("too many labels")
	}
	for k, v := range r.Labels {
		if k == "" || len(k) > 63 || len(v) > 255 {
			return fmt.Errorf("invalid label %q", k)
		}
	}
	return r.Endpoint.Validate()
}

func (r *Runtime) clone() *Runtime {
	c := *r
	c.Labels, c.Users = maps.Clone(r.Labels), maps.Clone(r.Users)
	return &c
}

// Registry is safe for concurrent use.
type Registry struct {
	mu       sync.Mutex
	runtimes map[string]*Runtime
	now      func() time.Time
	onChange []func(id string)
}

func New() *Registry { return &Registry{runtimes: map[string]*Runtime{}, now: time.Now} }

// OnChange registers a function called when the endpoint of a runtime is
// changed or removed: the connections in use are no longer valid.
func (r *Registry) OnChange(f func(id string)) { r.onChange = append(r.onChange, f) }

func (r *Registry) changed(ids ...string) {
	for _, id := range ids {
		for _, f := range r.onChange {
			f(id)
		}
	}
}

// AddStatic adds a runtime of the configuration, that never expires.
func (r *Registry) AddStatic(rt Runtime) error {
	if err := rt.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.runtimes[rt.ID] != nil {
		return fmt.Errorf("runtime %s defined more than once", rt.ID)
	}
	n := rt.clone()
	n.Static, n.Status, n.RegisteredAt = true, StatusUnknown, r.now()
	r.runtimes[rt.ID] = n
	return nil
}

// expire updates the state of the dynamic runtimes. It returns those removed.
func (r *Registry) expire() (removed []string) {
	now := r.now()
	for id, rt := range r.runtimes {
		if rt.Static || rt.ExpiresAt.After(now) {
			continue
		}
		rt.Status = StatusOffline
		if now.Sub(*rt.ExpiresAt) > retention {
			delete(r.runtimes, id)
			removed = append(removed, id)
		}
	}
	return
}

// Register adds a runtime or renews its registration. A runtime belongs to
// the client that registered it until it's forgotten: another one can't
// replace it, neither while it's offline. The TLS name is always the id, so a
// registrar can't assign the id of a runtime to a different one.
func (r *Registry) Register(registrar string, rt Runtime, ttl time.Duration) (*Runtime, error) {
	if err := rt.Validate(); err != nil {
		return nil, err
	}
	if rt.Endpoint.Transport == "unix" {
		return nil, errors.New("the unix endpoints can be only static")
	}
	if ip := net.ParseIP(rt.Endpoint.Host); ip != nil && (ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
		return nil, fmt.Errorf("the address %s isn't reachable by the gateway", ip)
	}
	if ttl <= 0 {
		ttl = defaultTTL
	}
	ttl = min(max(ttl, minTTL), maxTTL)
	rt.Endpoint.ServerName = rt.ID

	r.mu.Lock()
	removed := r.expire()
	old := r.runtimes[rt.ID]
	if old != nil && (old.Static || old.Registrar != registrar) {
		r.mu.Unlock()
		r.changed(removed...)
		return nil, ErrOwner
	}
	now := r.now()
	expires := now.Add(ttl)
	n := rt.clone()
	n.Static, n.Registrar, n.Status, n.Info = false, registrar, StatusOnline, nil
	n.RegisteredAt, n.HeartbeatAt, n.ExpiresAt = now, &now, &expires
	if old != nil {
		n.RegisteredAt = old.RegisteredAt
		if old.Endpoint == n.Endpoint {
			n.Info = old.Info
		} else {
			removed = append(removed, rt.ID)
		}
	}
	r.runtimes[rt.ID] = n
	ans := n.clone()
	r.mu.Unlock()
	r.changed(removed...)
	return ans, nil
}

// Attach adds or renews a runtime for one of its users. The others remain.
func (r *Registry) Attach(rt Runtime, user string, expires time.Time) error {
	if err := rt.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.runtimes[rt.ID]
	if old != nil && (old.Users == nil || old.Source != rt.Source) {
		return ErrOwner
	}
	n := rt.clone()
	n.Users = map[string]bool{}
	if old != nil {
		maps.Copy(n.Users, old.Users)
	}
	n.Users[user] = true
	n.Static, n.Status, n.RegisteredAt, n.ExpiresAt = false, StatusOnline, r.now(), &expires
	if old != nil {
		n.RegisteredAt, n.Info = old.RegisteredAt, old.Info
	}
	r.runtimes[rt.ID] = n
	return nil
}

// Detach removes a user from a runtime added with Attach. Without users it's
// removed.
func (r *Registry) Detach(id, user string) {
	r.mu.Lock()
	rt := r.runtimes[id]
	if rt == nil || !rt.Users[user] {
		r.mu.Unlock()
		return
	}
	if delete(rt.Users, user); len(rt.Users) == 0 {
		delete(r.runtimes, id)
	}
	r.mu.Unlock()
	r.changed(id)
}

// Deregister removes a runtime of the registrar.
func (r *Registry) Deregister(registrar, id string) error {
	r.mu.Lock()
	rt := r.runtimes[id]
	if rt == nil || rt.Static || rt.Registrar != registrar {
		r.mu.Unlock()
		return ErrNotFound
	}
	delete(r.runtimes, id)
	r.mu.Unlock()
	r.changed(id)
	return nil
}

// Get returns a runtime.
func (r *Registry) Get(id string) (*Runtime, error) {
	r.mu.Lock()
	removed := r.expire()
	rt := r.runtimes[id]
	if rt != nil {
		rt = rt.clone()
	}
	r.mu.Unlock()
	r.changed(removed...)
	if rt == nil {
		return nil, ErrNotFound
	}
	return rt, nil
}

// List returns the runtimes with all the labels, sorted by id.
func (r *Registry) List(labels map[string]string) []*Runtime {
	r.mu.Lock()
	removed := r.expire()
	ans := []*Runtime{}
	for _, id := range slices.Sorted(maps.Keys(r.runtimes)) {
		rt, match := r.runtimes[id], true
		for k, v := range labels {
			if l, ok := rt.Labels[k]; !ok || l != v {
				match = false
			}
		}
		if match {
			ans = append(ans, rt.clone())
		}
	}
	r.mu.Unlock()
	r.changed(removed...)
	sort.Slice(ans, func(i, j int) bool { return ans[i].ID < ans[j].ID })
	return ans
}

// SetInfo stores the result of a connection to a runtime. For a dynamic
// runtime the state is that of its registration.
func (r *Registry) SetInfo(id string, info *Info, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rt := r.runtimes[id]
	if rt == nil {
		return
	}
	if info != nil {
		rt.Info = info
	}
	if rt.Static {
		rt.Status = StatusOnline
		if err != nil {
			rt.Status = StatusOffline
		}
	}
}
