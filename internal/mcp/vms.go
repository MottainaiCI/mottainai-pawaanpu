/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package mcp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/permission"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	hostLabel   = "host"              // Of the runtimes created here.
	attachTime  = 30 * 24 * time.Hour // Of the machines without expiration.
	recent      = time.Hour           // Of the removals reported by vm_list.
	maxPages    = 20                  // Of the events of a user.
	syncTimeout = 5 * time.Second

	vmInstructions = `
If no runtime is suitable create a virtual machine with vm_create, from one of vm_flavors: its runtime_id is used by all the other tools. Destroy it with vm_destroy when the work is finished: it's removed with all its files, so save the results before. It's removed also at expires_at: use vm_renew for a longer work. A machine in the state drain or drain-reboot doesn't accept new workspaces: complete the work in progress and use another one, or wait for its reboot.`
)

// Host is a pawaanpu-hostd that creates the machines for the users. It has its
// own rules: the flavors available depend on them.
type Host struct {
	Name    string `yaml:"name"`
	Address string `yaml:"address"` // <name>:<port> of the management.
	CA      string `yaml:"ca"`      // Default runtime_ca.

	roots *x509.CertPool
}

func (s *Server) prepareHosts() error {
	names := map[string]bool{}
	for i := range s.cfg.Hosts {
		h := &s.cfg.Hosts[i]
		if !registry.ValidID(h.Name) || names[h.Name] {
			return fmt.Errorf("host %q: a unique name is mandatory", h.Name)
		}
		names[h.Name] = true
		if n, _, err := net.SplitHostPort(h.Address); err != nil || n == "" {
			return fmt.Errorf("host %s: the address must be <name>:<port>", h.Name)
		}
		if h.CA == "" {
			h.CA = s.cfg.RuntimeCA
		}
		var err error
		if h.roots, err = pki.LoadPool(h.CA); err != nil {
			return fmt.Errorf("host %s: %w", h.Name, err)
		}
	}
	return nil
}

func hostsAvailable(s *Server) bool { return len(s.cfg.Hosts) > 0 }

// connectHost creates the client of a user. The certificate must be the same
// for the whole life of the client: the machines admit its key.
func (s *Server) connectHost(h *Host, user string) (*host.Client, error) {
	cert, _, err := s.backend.Pool.Credentials(user)
	if err != nil {
		return nil, err
	}
	return host.New(h.Address, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: h.roots, Certificates: []tls.Certificate{*cert}})
}

// attach makes a machine available as a runtime of its owner or of a member.
func (s *Server) attach(h *Host, user string, g *host.Guest) {
	if !g.Owned && !g.Shared || !usable(g) {
		return
	}
	expires := time.Now().Add(attachTime)
	if g.ExpiresAt != nil {
		expires = *g.ExpiresAt
	}
	name, _, _ := net.SplitHostPort(h.Address)
	labels := maps.Clone(g.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	labels[hostLabel] = h.Name
	id := g.ID
	rt := registry.Runtime{ID: id, Labels: labels, Endpoint: registry.Endpoint{Transport: "tcp", Host: name}, Source: h.Name,
		Connect: func(ctx context.Context, user string) (pawaanpu.Endpoint, *tls.Config, error) {
			c, err := s.connectHost(h, user)
			if err != nil {
				return pawaanpu.Endpoint{}, nil, err
			}
			defer c.Close()
			g, err := c.Get(ctx, id, 0)
			if err != nil {
				return pawaanpu.Endpoint{}, nil, err
			}
			return c.Runtime(g)
		}}
	if err := s.backend.Registry.Attach(rt, user, expires); err != nil {
		s.log.Warn("machine not available", "runtime", id, "host", h.Name, "error", err)
	}
}

// usable returns true if the runtime of a machine is available, also in drain.
func usable(g *host.Guest) bool {
	return g.State == host.Running || g.State == host.Drain || g.State == host.DrainReboot
}

// acceptsWork returns an error if a machine is in drain. The host verifies it
// again on every request: the state could change at any time.
func (x *session) acceptsWork(ctx context.Context, id string) error {
	rt, err := x.backend.Registry.Get(id)
	if err != nil || rt.Source == "" {
		return nil
	}
	i := slices.Index(x.hostNames(), rt.Source)
	if i < 0 {
		return nil
	}
	c, err := x.connectHost(&x.cfg.Hosts[i], x.user.Name)
	if err != nil {
		return nil
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, syncTimeout)
	defer cancel()
	g, err := c.Get(ctx, id, 0)
	if err != nil || g.State != host.Drain && g.State != host.DrainReboot {
		return nil // An error is reported by the runtime.
	}
	return &integration.HTTPError{Status: http.StatusConflict, Code: "FAILED_PRECONDITION", Message: "the machine doesn't accept new workspaces: " + drainNote(g)}
}

func drainNote(g *host.Guest) string {
	if g.State == host.DrainReboot {
		s := "it will be restarted when the work in progress ends"
		if g.RebootBefore != nil {
			s += ", at most at " + g.RebootBefore.UTC().Format(time.RFC3339)
		}
		return s + ", then it will be available again"
	}
	return "it's in drain, use another one"
}

type hostGuest struct {
	host  *Host
	guest host.Guest
}

// machines returns the machines of the user on all the hosts and updates the
// runtimes, i.e. after a restart of this server. The hosts not available are
// returned as errors.
func (x *session) machines(ctx context.Context) (ans []hostGuest, failed map[string]string) {
	ctx, cancel := context.WithTimeout(ctx, syncTimeout)
	defer cancel()
	failed = map[string]string{}
	for i := range x.cfg.Hosts {
		h := &x.cfg.Hosts[i]
		l, err := func() ([]host.Guest, error) {
			c, err := x.connectHost(h, x.user.Name)
			if err != nil {
				return nil, err
			}
			defer c.Close()
			return c.List(ctx)
		}()
		if err != nil {
			x.log.Warn("host not available", "host", h.Name, "user", x.user.Name, "error", err)
			failed[h.Name] = "not available"
			continue
		}
		found := map[string]bool{}
		for _, g := range l {
			if g.Owned || g.Shared {
				found[g.ID] = true
				ans = append(ans, hostGuest{h, g})
				x.attach(h, x.user.Name, &g)
			}
		}
		for _, rt := range x.backend.Registry.List(map[string]string{hostLabel: h.Name}) {
			if rt.Source == h.Name && rt.Users[x.user.Name] && !found[rt.ID] {
				x.backend.Registry.Detach(rt.ID, x.user.Name)
			}
		}
	}
	return ans, failed
}

func describeVM(h *Host, g *host.Guest) map[string]any {
	ans := map[string]any{"runtime_id": g.ID, "host": h.Name, "flavor": g.Flavor, "state": g.State, "labels": g.Labels}
	if g.ExpiresAt != nil {
		ans["expires_at"] = g.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if g.Persistent {
		ans["persistent"] = true
	}
	if g.Shared {
		ans["shared_by"] = g.Owner
	}
	if g.State == host.Drain || g.State == host.DrainReboot {
		ans["note"] = "new workspaces aren't accepted: " + drainNote(g)
	}
	if g.Error != "" {
		ans["error"] = g.Error
	}
	return ans
}

// removals returns the machines of the user removed from a host, the most recent
// at the end.
func (x *session) removals(ctx context.Context, h *Host, c *host.Client, since time.Time) (ans []map[string]any) {
	after := ""
	for range maxPages {
		l, err := c.Events(ctx, after, 0)
		if err != nil || len(l.Events) == 0 {
			break
		}
		for _, e := range l.Events {
			// An auditor receives also the events of the others.
			if e.Type == host.VMRemoved && e.Owner != "" && e.Time.After(since) {
				ans = append(ans, map[string]any{"runtime_id": e.Guest, "host": h.Name, "state": "removed", "reason": e.Reason,
					"removed_at": e.Time.UTC().Format(time.RFC3339)})
			}
		}
		after = l.Cursor
	}
	return
}

// modifiable refuses the changes of the persistent machines.
func (x *session) modifiable(g *host.Guest) error {
	if g.Persistent && !x.cfg.PersistentVMs {
		return &host.Error{Code: "PERMISSION_DENIED", Message: "the persistent machines can be used but not modified by this server"}
	}
	return nil
}

// runVM creates the handler of a tool that uses the hosts.
func runVM[In any](f func(ctx context.Context, x *session, in In) (any, string, error)) func(*session, *sdk.Server, tool) {
	return func(x *session, srv *sdk.Server, t tool) {
		sdk.AddTool(srv, t.definition(), func(ctx context.Context, _ *sdk.CallToolRequest, in In) (_ *sdk.CallToolResult, ans any, err error) {
			start, runtime := time.Now(), ""
			defer func() {
				code := ""
				if err != nil {
					code = "ERROR"
					var e *host.Error
					if errors.As(err, &e) {
						code = e.Code
					}
				}
				x.log.Info("operation", "audit", true, "user", x.user.Name, "operation", t.name, "runtime", runtime,
					"error_code", code, "duration_ms", time.Since(start).Milliseconds())
			}()
			if !x.slots.TryAcquire() {
				return nil, nil, errors.New("RESOURCE_EXHAUSTED: too many requests in progress")
			}
			defer x.slots.Release()
			if ans, runtime, err = f(ctx, x, in); err != nil {
				var e *host.Error
				if !errors.As(err, &e) {
					x.log.Error("operation failed", "operation", t.name, "user", x.user.Name, "error", err)
					err = errors.New("UNAVAILABLE: the host isn't available")
				}
			}
			return nil, ans, err
		})
	}
}

func invalid(format string, args ...any) error {
	return &host.Error{Code: "INVALID_ARGUMENT", Message: fmt.Sprintf(format, args...)}
}

// onVM executes an operation on a machine of the user, on the host that has it.
func (x *session) onVM(ctx context.Context, id string, f func(h *Host, c *host.Client, g *host.Guest) (any, error)) (any, string, error) {
	var last error
	for i := range x.cfg.Hosts {
		h := &x.cfg.Hosts[i]
		c, err := x.connectHost(h, x.user.Name)
		if err != nil {
			return nil, id, err
		}
		defer c.Close()
		g, err := c.Get(ctx, id, 0)
		if err != nil {
			if !host.IsNotFound(err) {
				last = err
			}
			continue
		}
		if !g.Owned && !g.Shared { // Neither if a rule of the host permits it.
			break
		}
		ans, err := f(h, c, g)
		return ans, id, err
	}
	if last != nil {
		return nil, id, last
	}
	return nil, id, &host.Error{Code: "NOT_FOUND", Message: "virtual machine " + id + " not found: see vm_list"}
}

// waitVM waits for the end of a creation, up to the limit of the answers.
func (x *session) waitVM(ctx context.Context, h *Host, c *host.Client, g *host.Guest) (any, error) {
	for end := time.Now().Add(x.cfg.Limits.Wait); starting(g) && time.Until(end) > time.Second; {
		var err error
		if g, err = c.Get(ctx, g.ID, time.Until(end)); err != nil {
			return nil, err
		}
	}
	if g.State == host.Failed {
		return nil, &host.Error{Code: "VM_FAILED", Message: g.Error}
	}
	x.attach(h, x.user.Name, g)
	ans := describeVM(h, g)
	if starting(g) {
		ans["note"] = "the machine is still starting: call vm_status"
	}
	return ans, nil
}

func starting(g *host.Guest) bool { return g.State == host.Creating || g.State == host.Starting }

func (x *session) hostNames() (ans []string) {
	for _, h := range x.cfg.Hosts {
		ans = append(ans, h.Name)
	}
	return
}

func ttl(minutes uint32) (time.Duration, error) {
	if minutes > math.MaxUint32/60 { // The host decides the maximum.
		return 0, invalid("ttl_minutes too long")
	}
	return time.Duration(minutes) * time.Minute, nil
}

func persistentAvailable(s *Server) bool { return hostsAvailable(s) && s.cfg.PersistentVMs }

func isNotFound(err error) bool {
	var e *host.Error
	return errors.As(err, &e) && e.Code == "NOT_FOUND"
}

type vmCreate struct {
	Flavor     string `json:"flavor" jsonschema:"see vm_flavors"`
	Host       string `json:"host,omitempty" jsonschema:"mandatory if there is more than one host"`
	TTLMinutes uint32 `json:"ttl_minutes,omitempty" jsonschema:"duration, default that of the host"`
}

func (x *session) createVM(ctx context.Context, in vmCreate, persistent bool) (any, string, error) {
	if in.Host == "" && len(x.cfg.Hosts) == 1 {
		in.Host = x.cfg.Hosts[0].Name
	}
	i := slices.Index(x.hostNames(), in.Host)
	if i < 0 {
		return nil, "", invalid("select the host: %v", x.hostNames())
	}
	d, err := ttl(in.TTLMinutes)
	if err != nil {
		return nil, "", err
	}
	h := &x.cfg.Hosts[i]
	c, err := x.connectHost(h, x.user.Name)
	if err != nil {
		return nil, "", err
	}
	defer c.Close()
	g, err := c.Create(ctx, host.Create{Flavor: in.Flavor, TTLSeconds: uint32(d / time.Second), Persistent: persistent})
	if err != nil {
		return nil, "", err
	}
	ans, err := x.waitVM(ctx, h, c, g)
	return ans, g.ID, err
}

type vmTarget struct {
	RuntimeID string `json:"runtime_id" jsonschema:"id of the virtual machine, see vm_list"`
}

func init() {
	// In init because the tools use the list of the tools.
	tools = append(tools, []tool{
		{name: "vm_flavors", description: "List the types of virtual machines that can be created, for every host.",
			permission: permission.RuntimeRead, readOnly: true, available: hostsAvailable,
			register: runVM(func(ctx context.Context, x *session, _ struct{}) (any, string, error) {
				l, failed := []any{}, map[string]string{}
				for i := range x.cfg.Hosts {
					h := &x.cfg.Hosts[i]
					c, err := x.connectHost(h, x.user.Name)
					if err != nil {
						return nil, "", err
					}
					hctx, cancel := context.WithTimeout(ctx, syncTimeout)
					flavors, err := c.Flavors(hctx)
					cancel()
					c.Close()
					if err != nil {
						x.log.Warn("host not available", "host", h.Name, "user", x.user.Name, "error", err)
						failed[h.Name] = "not available"
						continue
					}
					for _, f := range flavors {
						if f.PersistentOnly && !x.cfg.PersistentVMs {
							continue
						}
						m := map[string]any{"host": h.Name, "flavor": f.Name, "type": f.Type, "description": f.Description, "labels": f.Labels,
							"arch": f.Arch, "cpus": f.CPUs, "memory_mib": f.MemoryMiB, "disk": f.Disk, "network": f.Network}
						if f.State != "" && f.State != host.FlavorReady {
							m["state"] = f.State // It can't be used yet.
						}
						if x.cfg.PersistentVMs {
							m["persistent"], m["temporary"] = f.Persistent, !f.PersistentOnly
						}
						l = append(l, m)
					}
				}
				ans := limited(x, "flavors", l)
				if len(failed) > 0 {
					ans["hosts_failed"] = failed
				}
				return ans, "", nil
			})},
		{name: "vm_create", description: "Create a disposable virtual machine from a flavor and wait until it's ready. Its runtime_id is used by all the other tools, i.e. workspace_create. It's destroyed with all its files at expires_at.",
			permission: permission.WorkspaceCreate, available: hostsAvailable,
			register: func(x *session, srv *sdk.Server, t tool) {
				if !x.cfg.PersistentVMs { // The option isn't visible.
					runVM(func(ctx context.Context, x *session, in vmCreate) (any, string, error) {
						return x.createVM(ctx, in, false)
					})(x, srv, t)
					return
				}
				t.description += " A persistent one doesn't expire and restarts with the host: create it only if the user asks for it."
				runVM(func(ctx context.Context, x *session, in struct {
					vmCreate
					Persistent bool `json:"persistent,omitempty" jsonschema:"without expiration, only for the flavors with persistent true"`
				}) (any, string, error) {
					return x.createVM(ctx, in.vmCreate, in.Persistent)
				})(x, srv, t)
			}},
		{name: "vm_list", description: "List your virtual machines, those shared with you and those removed in the last hour with the reason.", permission: permission.RuntimeRead, readOnly: true, available: hostsAvailable,
			register: runVM(func(ctx context.Context, x *session, _ struct{}) (any, string, error) {
				l, failed := x.machines(ctx)
				ans := limited(x, "machines", convert(l, func(g hostGuest) any { return describeVM(g.host, &g.guest) }))
				if len(failed) > 0 {
					ans["hosts_failed"] = failed
				}
				removed := []map[string]any{}
				for i := range x.cfg.Hosts {
					h := &x.cfg.Hosts[i]
					if c, err := x.connectHost(h, x.user.Name); err == nil && failed[h.Name] == "" {
						hctx, cancel := context.WithTimeout(ctx, syncTimeout)
						removed = append(removed, x.removals(hctx, h, c, time.Now().Add(-recent))...)
						cancel()
						c.Close()
					}
				}
				if n := len(removed) - x.cfg.Limits.Items; n > 0 {
					removed = removed[n:]
				}
				if len(removed) > 0 {
					ans["removed"] = removed
				}
				return ans, "", nil
			})},
		{name: "vm_status", description: "State of a virtual machine. If it's starting it waits until it's ready. For a machine removed it returns the reason.", permission: permission.RuntimeRead, readOnly: true,
			available: hostsAvailable, register: runVM(func(ctx context.Context, x *session, in vmTarget) (any, string, error) {
				ans, id, err := x.onVM(ctx, in.RuntimeID, func(h *Host, c *host.Client, g *host.Guest) (any, error) { return x.waitVM(ctx, h, c, g) })
				if !isNotFound(err) {
					return ans, id, err
				}
				for i := range x.cfg.Hosts {
					h := &x.cfg.Hosts[i]
					c, cerr := x.connectHost(h, x.user.Name)
					if cerr != nil {
						return nil, id, cerr
					}
					hctx, cancel := context.WithTimeout(ctx, syncTimeout)
					l := x.removals(hctx, h, c, time.Time{})
					cancel()
					c.Close()
					for _, m := range l {
						if m["runtime_id"] == id {
							return m, id, nil
						}
					}
				}
				return nil, id, err
			})},
		{name: "vm_renew", description: "Move the expiration of a virtual machine, from now.", permission: permission.WorkspaceCreate, available: hostsAvailable,
			register: runVM(func(ctx context.Context, x *session, in struct {
				vmTarget
				TTLMinutes uint32 `json:"ttl_minutes,omitempty" jsonschema:"default that of the host"`
			}) (any, string, error) {
				d, err := ttl(in.TTLMinutes)
				if err != nil {
					return nil, in.RuntimeID, err
				}
				return x.onVM(ctx, in.RuntimeID, func(h *Host, c *host.Client, _ *host.Guest) (any, error) {
					g, err := c.Renew(ctx, in.RuntimeID, d)
					if err != nil {
						return nil, err
					}
					x.attach(h, x.user.Name, g)
					return describeVM(h, g), nil
				})
			})},
		{name: "vm_destroy", description: "Destroy a virtual machine with all its workspaces and files. It can't be undone.", permission: permission.WorkspaceDestroy, destructive: true,
			available: hostsAvailable, register: runVM(func(ctx context.Context, x *session, in vmTarget) (any, string, error) {
				return x.onVM(ctx, in.RuntimeID, func(_ *Host, c *host.Client, g *host.Guest) (any, error) {
					if err := x.modifiable(g); err != nil {
						return nil, err
					}
					if err := c.Destroy(ctx, in.RuntimeID); err != nil {
						return nil, err
					}
					x.backend.Registry.Detach(in.RuntimeID, x.user.Name)
					return ok, nil
				})
			})},
		{name: "vm_power", description: "Start, stop or restart a persistent virtual machine: its files remain. The work in progress is interrupted, see vm_drain.",
			permission: permission.WorkspaceDestroy, destructive: true, available: persistentAvailable,
			register: runVM(func(ctx context.Context, x *session, in struct {
				vmTarget
				Action string `json:"action" jsonschema:"start, stop or reboot"`
			}) (any, string, error) {
				if !slices.Contains([]string{"start", "stop", "reboot"}, in.Action) {
					return nil, in.RuntimeID, invalid("unknown action %q", in.Action)
				}
				return x.onVM(ctx, in.RuntimeID, func(h *Host, c *host.Client, _ *host.Guest) (any, error) {
					if err := c.Action(ctx, in.RuntimeID, in.Action); err != nil {
						return nil, err
					}
					x.backend.Pool.Drop(in.RuntimeID)
					g, err := c.Get(ctx, in.RuntimeID, 0)
					if err != nil {
						return nil, err
					}
					return x.waitVM(ctx, h, c, g)
				})
			})},
		{name: "vm_drain", description: "Stop the new work on a virtual machine: that in progress continues. With reboot it's restarted at the end of the work, then it's available again.",
			permission: permission.WorkspaceDestroy, available: persistentAvailable,
			register: runVM(func(ctx context.Context, x *session, in struct {
				vmTarget
				Reboot         bool   `json:"reboot,omitempty"`
				MaxWaitMinutes uint32 `json:"max_wait_minutes,omitempty" jsonschema:"with reboot, restart it anyway after this time, default 60"`
			}) (any, string, error) {
				if in.MaxWaitMinutes > 60*24*7 {
					return nil, in.RuntimeID, invalid("max_wait_minutes too long")
				}
				return x.onVM(ctx, in.RuntimeID, func(h *Host, c *host.Client, _ *host.Guest) (any, error) {
					g, err := c.Drain(ctx, in.RuntimeID, host.DrainOptions{Reboot: in.Reboot, MaxWaitSeconds: in.MaxWaitMinutes * 60})
					if err != nil {
						return nil, err
					}
					return describeVM(h, g), nil
				})
			})},
		{name: "vm_undrain", description: "Make available again a virtual machine in drain.", permission: permission.WorkspaceDestroy,
			available: persistentAvailable, register: runVM(func(ctx context.Context, x *session, in vmTarget) (any, string, error) {
				return x.onVM(ctx, in.RuntimeID, func(h *Host, c *host.Client, _ *host.Guest) (any, error) {
					if err := c.Action(ctx, in.RuntimeID, "undrain"); err != nil {
						return nil, err
					}
					return ok, nil
				})
			})},
	}...)
}
