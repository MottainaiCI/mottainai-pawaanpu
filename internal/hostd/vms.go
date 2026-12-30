/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/vm"
)

const (
	minTTL      = time.Minute
	maxLifetime = 29 * 24 * time.Hour // Lower than the validity of the certificates.
	keepFailed  = 5 * time.Minute     // The error remains visible.
	maxMembers  = 32
	// The daemon of the machine can't know that a member was removed: its
	// certificate must expire. A client asks for a new one for every connection.
	memberValidity = time.Hour
)

// FlavorQEMU is the only type of flavor available.
const FlavorQEMU = "qemu"

// Flavor is a type of machine that the clients can create. They select only
// its name.
type Flavor struct {
	// Type is the hypervisor. It's mandatory: each one has its own section.
	Type        string            `yaml:"type"`
	Description string            `yaml:"description"`
	Labels      map[string]string `yaml:"labels"`
	QEMU        *vm.QEMU          `yaml:"qemu"`
}

// VMs contains the limits of the machines created.
type VMs struct {
	// Enabled false blocks the creation and the removal of the machines: the
	// flavors are ignored. Default true.
	Enabled    *bool         `yaml:"enabled"`
	StateDir   string        `yaml:"state_dir"`    // Disks of the machines.
	Max        int           `yaml:"max"`          // Default 4.
	MaxPerUser int           `yaml:"max_per_user"` // Default 2.
	TTL        time.Duration `yaml:"ttl"`          // Default 1h.
	MaxTTL     time.Duration `yaml:"max_ttl"`      // Default 8h, also of a renewal.
	// The persistent machines have their own limits. Also those stopped are
	// counted: they use the disk.
	MaxPersistent        int `yaml:"max_persistent"`          // Default 4.
	MaxPersistentPerUser int `yaml:"max_persistent_per_user"` // Default 2.
	// StopTimeout is the max time for the shutdown of a persistent machine
	// before it's interrupted. Default 1m.
	StopTimeout time.Duration `yaml:"stop_timeout"`
}

func (c *Config) validateFlavors() error {
	if c.VMs.Enabled != nil && !*c.VMs.Enabled {
		c.Flavors = nil // Neither QEMU nor the images are needed.
	}
	if len(c.Flavors) == 0 {
		return nil
	}
	v := &c.VMs
	if v.StateDir == "" {
		v.StateDir = "/var/lib/pawaanpu-hostd/vms"
	}
	if v.Max == 0 {
		v.Max = 4
	}
	if v.MaxPerUser == 0 {
		v.MaxPerUser = 2
	}
	if v.MaxPersistent == 0 {
		v.MaxPersistent = 4
	}
	if v.MaxPersistentPerUser == 0 {
		v.MaxPersistentPerUser = 2
	}
	if v.StopTimeout == 0 {
		v.StopTimeout = time.Minute
	}
	if v.MaxTTL == 0 {
		v.MaxTTL = 8 * time.Hour
	}
	if v.TTL == 0 {
		v.TTL = min(time.Hour, v.MaxTTL)
	}
	switch {
	case c.Manage.Address == "":
		return errors.New("the flavors need manage.address")
	case !filepath.IsAbs(v.StateDir):
		return errors.New("vms.state_dir must be absolute")
	case v.Max < 0 || v.MaxPerUser < 0 || v.MaxPersistent < 0 || v.MaxPersistentPerUser < 0:
		return errors.New("vms: the limits of the machines can't be negative")
	case v.StopTimeout < time.Second:
		return errors.New("vms: stop_timeout must be at least 1s")
	case v.TTL < minTTL || v.TTL > v.MaxTTL || v.MaxTTL > maxLifetime:
		return fmt.Errorf("vms: ttl must be between %s and max_ttl, that is at most %s", minTTL, maxLifetime)
	}
	for name, f := range c.Flavors {
		err := func() error {
			// The id of the machines is <flavor>-<8 characters>.
			if !registry.ValidID(name) || len(name) > 50 {
				return errors.New("invalid name")
			}
			if f == nil || f.Type != FlavorQEMU {
				return errors.New("type is mandatory: only qemu is available")
			}
			if f.QEMU == nil {
				return errors.New("the section qemu is mandatory")
			}
			if err := f.QEMU.Validate(); err != nil {
				return err
			}
			if err := (&registry.Runtime{ID: name, Labels: f.Labels, Endpoint: registry.Endpoint{Transport: "tcp", Host: "x"}}).Validate(); err != nil {
				return err
			}
			for _, p := range []string{f.QEMU.Qemu, "qemu-img"} {
				if _, err := exec.LookPath(p); err != nil {
					return err
				}
			}
			i, err := os.Open(f.QEMU.Image)
			if err != nil {
				return err
			}
			return i.Close()
		}()
		if err != nil {
			return fmt.Errorf("flavor %s: %w", name, err)
		}
	}
	return nil
}

// machine is a guest created from a flavor.
type machine struct {
	flavor, owner    string
	members          []string           // Protected by the mutex of the host.
	created, expires time.Time          // Without expiration if it's zero.
	ctx              context.Context    // Ended by the removal.
	cancel           context.CancelFunc // Of ctx.
	ready            chan struct{}      // Closed at the end of a start.
	vm               *vm.Machine        // Only if it's running.
	qemu             vm.QEMU            // Of the flavor, at the creation.
	life             sync.Mutex         // Held during start, stop and removal. Before that of the host.

	persistent bool
	stored     bool        // Its state is on the disk.
	stopped    bool        // By a user or by its system.
	warned     *vm.Machine // The expiration of its certificates was reported.
}

func newMachine(flavor, owner string) *machine {
	m := &machine{flavor: flavor, owner: owner, ready: make(chan struct{})}
	m.ctx, m.cancel = context.WithCancel(context.Background())
	return m
}

func (m *machine) member(user string) bool { return slices.Contains(m.members, user) }

// identity is the name of a user inside the machines: the daemon reserves the
// prefix of the identities of a gateway.
func identity(user string) string { return strings.TrimPrefix(user, security.DelegatedPrefix) }

// add adds a member.
func (m *machine) add(user string) error {
	bad := func(format string, args ...any) error {
		return &apiError{http.StatusBadRequest, "INVALID_ARGUMENT", fmt.Sprintf(format, args...)}
	}
	if m.member(user) {
		return nil
	}
	if identity(user) == "" || len(user) > 256 || strings.ContainsFunc(user, unicode.IsControl) {
		return bad("invalid name of the user")
	}
	if len(m.members) >= maxMembers {
		return bad("a machine can have at most %d other users", maxMembers)
	}
	// They would be the same user for the daemon.
	for _, u := range append([]string{m.owner}, m.members...) {
		if identity(u) == identity(user) {
			return bad("the user %s can already enter as %s", user, u)
		}
	}
	m.members = append(m.members, user)
	return nil
}

// vmHost contains the state of the creations.
type vmHost struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func (h *Host) startVMs() error {
	if len(h.cfg.Flavors) > 0 {
		if err := os.MkdirAll(h.cfg.VMs.StateDir, 0700); err != nil {
			return err
		}
		vm.Clean(h.cfg.VMs.StateDir) // Of a daemon killed.
		h.loadVMs()
	} else if l, _ := filepath.Glob(filepath.Join(h.cfg.VMs.StateDir, persistentDir, "*", machineFile)); h.cfg.VMs.StateDir != "" && len(l) > 0 {
		h.log.Warn("the machines aren't enabled: the persistent ones aren't started", "machines", len(l))
	}
	h.vms.wg.Add(1)
	go func() { defer h.vms.wg.Done(); h.tick(h.vms.ctx) }()
	return nil
}

// Close shuts down the persistent machines and destroys the others: they are
// processes of this daemon.
func (h *Host) Close() {
	h.closing.Do(h.close)
}

func (h *Host) close() {
	h.vms.cancel()
	h.mu.Lock()
	all := []*guest{}
	for _, g := range h.guests {
		if g.machine != nil {
			all = append(all, g)
		}
	}
	h.mu.Unlock()
	for _, g := range all {
		h.vms.wg.Add(1)
		go func() {
			defer h.vms.wg.Done()
			g.machine.life.Lock() // The end of a start in progress.
			h.mu.Lock()
			stored := g.machine.stored
			h.mu.Unlock()
			g.machine.life.Unlock()
			if stored {
				h.stopVM(g, "", "host daemon stopped", true)
			} else {
				h.removeVM(g.ID, "", "host daemon stopped")
			}
		}()
	}
	h.vms.wg.Wait()
	h.public.Close()
	h.events.close()
}

func (h *Host) expireVMs() {
	h.mu.Lock()
	ids := []string{}
	for id, g := range h.guests {
		if g.machine != nil && !g.machine.expires.IsZero() && time.Now().After(g.machine.expires) {
			ids = append(ids, id)
		}
	}
	h.mu.Unlock()
	for _, id := range ids {
		h.vms.wg.Add(1)
		go func() { defer h.vms.wg.Done(); h.removeVM(id, "", "expired") }()
	}
}

// removeVM destroys a machine. It returns false if it's already removed.
func (h *Host) removeVM(id, user, reason string) bool {
	h.mu.Lock()
	g := h.guests[id]
	if g == nil || g.machine == nil {
		h.mu.Unlock()
		return false
	}
	delete(h.guests, id)
	h.endDrain(id)
	m := g.machine
	h.mu.Unlock()
	h.public.Disconnect(id)
	m.cancel()
	m.life.Lock()
	defer m.life.Unlock()
	h.mu.Lock()
	v := m.vm
	m.vm = nil
	h.mu.Unlock()
	if m.persistent {
		// Without its state it's removed also if this daemon is interrupted.
		dir := filepath.Join(h.vmsDir(m), id)
		_ = os.Remove(filepath.Join(dir, machineFile))
		defer func() {
			if err := os.RemoveAll(dir); err != nil {
				h.log.Error("error on remove the files of the machine", "guest", id, "error", err)
			}
		}()
	}
	if v != nil {
		v.Destroy()
	}
	h.emit(g, host.Event{Type: host.VMRemoved, Actor: user, Reason: reason})
	h.log.Info("vm removed", "guest", id, "owner", m.owner, "reason", reason, "age", time.Since(m.created).Round(time.Second).String())
	return true
}

// vmsEnabled returns an error if the machines can't be created.
func (h *Host) vmsEnabled() error {
	if len(h.cfg.Flavors) == 0 {
		return &apiError{http.StatusNotImplemented, "NOT_AVAILABLE", "the creation and the removal of the machines aren't enabled on this host"}
	}
	return nil
}

func (h *Host) ttl(seconds uint32) (time.Duration, error) {
	d := time.Duration(seconds) * time.Second
	if d == 0 {
		return h.cfg.VMs.TTL, nil
	}
	if d < minTTL || d > h.cfg.VMs.MaxTTL {
		return 0, &apiError{http.StatusBadRequest, "INVALID_ARGUMENT", fmt.Sprintf("ttl_seconds must be between %.0f and %.0f",
			minTTL.Seconds(), h.cfg.VMs.MaxTTL.Seconds())}
	}
	return d, nil
}

// createVM starts the creation of a machine and returns its id.
func (h *Host) createVM(user string, r host.Create) (string, error) {
	if err := h.vmsEnabled(); err != nil {
		return "", err
	}
	f := h.cfg.Flavors[r.Flavor]
	temporary, persistent := h.cfg.Manage.flavor(user, r.Flavor)
	switch {
	case f == nil || !temporary && !persistent:
		return "", &apiError{http.StatusNotFound, "NOT_FOUND", "flavor " + r.Flavor + " not found"}
	case r.Persistent && !persistent:
		return "", &apiError{http.StatusForbidden, "PERMISSION_DENIED", "persistent machines of the flavor " + r.Flavor + " not permitted"}
	case !r.Persistent && !temporary:
		return "", &apiError{http.StatusForbidden, "PERMISSION_DENIED", "only persistent machines of the flavor " + r.Flavor + " are permitted"}
	case r.Persistent && r.TTLSeconds != 0:
		return "", &apiError{http.StatusBadRequest, "INVALID_ARGUMENT", "a persistent machine doesn't expire: remove ttl_seconds"}
	}
	ttl, err := h.ttl(r.TTLSeconds)
	if err != nil {
		return "", err
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := r.Flavor + "-" + hex.EncodeToString(b)
	labels := maps.Clone(f.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	labels["flavor"] = r.Flavor

	m := newMachine(r.Flavor, user)
	m.persistent, m.qemu = r.Persistent, *f.QEMU
	for _, u := range r.Members {
		if err := m.add(u); err != nil {
			return "", err
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.vms.ctx.Err() != nil {
		return "", &apiError{http.StatusServiceUnavailable, "UNAVAILABLE", "the host daemon is stopping"}
	}
	total, own := 0, 0
	for _, g := range h.guests {
		// A persistent machine failed after its creation uses the disk.
		if g.machine != nil && g.machine.persistent == r.Persistent && (g.State != host.Failed || g.machine.stored) {
			total++
			if g.machine.owner == user {
				own++
			}
		}
	}
	limit, userLimit := h.cfg.VMs.Max, h.cfg.VMs.MaxPerUser
	if r.Persistent {
		limit, userLimit = h.cfg.VMs.MaxPersistent, h.cfg.VMs.MaxPersistentPerUser
	}
	switch {
	case h.guests[id] != nil:
		return "", &apiError{http.StatusServiceUnavailable, "UNAVAILABLE", "retry the request"}
	case own >= userLimit:
		return "", &apiError{http.StatusTooManyRequests, "RESOURCE_EXHAUSTED", fmt.Sprintf("limit of %d machines of the user reached", userLimit)}
	case total >= limit:
		return "", &apiError{http.StatusTooManyRequests, "RESOURCE_EXHAUSTED", "limit of the machines of the host reached"}
	}
	m.created = time.Now()
	if !m.persistent {
		m.expires = m.created.Add(ttl)
	}
	g := &guest{Guest: Guest{ID: id, Labels: labels, State: host.Creating}, machine: m}
	h.guests[id] = g
	h.emit(g, host.Event{Type: host.VMCreated, Actor: user})
	h.vms.wg.Add(1)
	go func() { defer h.vms.wg.Done(); _ = h.bootVM(g, true, user, "") }()
	return id, nil
}

// bootVM starts a machine and waits until it's ready. The state must be already
// creating or starting, or stopped after a shutdown.
func (h *Host) bootVM(g *guest, create bool, user, reason string) error {
	m := g.machine
	m.life.Lock()
	defer m.life.Unlock()
	h.mu.Lock()
	defer close(m.ready)
	if !create {
		g.State, g.err = host.Starting, ""
	}
	h.mu.Unlock()
	log := h.log.With("guest", g.ID, "flavor", m.flavor, "owner", m.owner)
	start := time.Now()
	ctx, cancel := context.WithCancel(m.ctx)
	defer cancel()
	defer context.AfterFunc(h.vms.ctx, cancel)()
	f := vm.Start
	if create {
		f = vm.Create
	}
	v, err := f(ctx, vm.Options{Definition: &vm.Definition{QEMU: m.qemu}, Dir: h.vmsDir(m), ID: g.ID, ServerName: g.ID, Persistent: m.persistent,
		Report: func(s string) { log.Warn(s) }})
	h.mu.Lock()
	if err == nil && create && m.persistent {
		m.stored = true
		if err = h.save(g); err != nil { // It would be lost at the next start.
			m.stored = false
			h.mu.Unlock()
			v.Destroy()
			h.mu.Lock()
		}
	}
	if err != nil {
		defer h.mu.Unlock()
		if ctx.Err() != nil { // Removed, or the daemon is stopping.
			g.State = host.Stopped
			return &apiError{http.StatusServiceUnavailable, "UNAVAILABLE", "start of " + g.ID + " interrupted"}
		}
		// The details, i.e. the console, are only for the administrator.
		g.State, g.err = host.Failed, "the machine didn't start: the details are in the log of the host"
		if create {
			m.expires = time.Now().Add(keepFailed)
			log.Error("vm creation failed", "error", err)
		} else {
			log.Error("vm start failed", "error", err)
		}
		h.emit(g, host.Event{Type: host.VMFailed, Actor: user, Reason: "the machine didn't start"})
		return &apiError{http.StatusBadGateway, "VM_FAILED", g.err}
	}
	e := v.Endpoint
	g.Endpoint = registry.Endpoint{Transport: e.Transport, Host: e.Host, CID: e.CID, Ports: registry.Ports(e.Ports)}
	g.State, g.healthy, g.checked, g.err, m.vm = host.Running, true, time.Now(), "", v
	if d := h.drains[g.ID]; !create && d != nil && d.Reboot {
		h.endDrain(g.ID) // This was its reboot.
	}
	h.mu.Unlock()
	kind, msg := host.VMStarted, "vm started"
	if create {
		kind, msg = host.VMReady, "vm ready"
	}
	log.Info(msg, "endpoint", e.Transport, "persistent", m.persistent, "duration_ms", time.Since(start).Milliseconds())
	h.emit(g, host.Event{Type: kind, Actor: user, Reason: reason})
	h.vms.wg.Add(1)
	go func() {
		defer h.vms.wg.Done()
		<-v.Exited() // Also after its destruction.
		h.exitedVM(g, v)
	}()
	return nil
}

// waitVM waits for the end of a creation.
func (h *Host) waitVM(ctx context.Context, id string, d time.Duration) {
	h.mu.Lock()
	g := h.guests[id]
	if g == nil || g.machine == nil || d <= 0 {
		h.mu.Unlock()
		return
	}
	ready := g.machine.ready
	h.mu.Unlock()
	select {
	case <-ready:
	case <-ctx.Done():
	case <-time.After(min(d, host.MaxWait)):
	}
}

// describe returns a guest for a user, false if it isn't visible. With key the
// answer contains what the owner or a member needs to connect.
func (h *Host) describe(user, id string, key crypto.PublicKey) (*host.Guest, bool, error) {
	allowed, visible := h.cfg.Manage.allowed(user, id)
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.guests[id]
	if g == nil {
		return nil, false, nil
	}
	m := g.machine
	owned := m != nil && m.owner == user
	shared := m != nil && m.member(user)
	if !visible && !owned && !shared {
		return nil, false, nil
	}
	ans := &host.Guest{ID: id, Labels: g.Labels, State: g.State, Healthy: g.healthy, Actions: []string{}}
	if d := h.drains[id]; d != nil && g.running() {
		n := h.public.Active(id)
		ans.State, ans.Connections = d.state(), &n
		if d.Reboot {
			deadline := d.Deadline
			ans.RebootBefore = &deadline
		}
	}
	for _, a := range h.supported(g) {
		if owned || slices.Contains(allowed, a) {
			ans.Actions = append(ans.Actions, a)
		}
	}
	if m == nil {
		return ans, true, nil
	}
	created := m.created
	ans.Flavor, ans.Owner, ans.Owned, ans.CreatedAt, ans.Persistent = m.flavor, m.owner, owned, &created, m.persistent
	if expires := m.expires; !expires.IsZero() {
		ans.ExpiresAt = &expires
	}
	ans.Shared = shared
	if owned || shared {
		ans.Members = slices.Clone(m.members)
	}
	if owned && !m.persistent {
		ans.Actions = append(ans.Actions, "renew")
	}
	if owned {
		ans.Actions = append(ans.Actions, "share")
	}
	if owned || slices.Contains(allowed, Destroy) {
		ans.Actions = append(ans.Actions, Destroy)
	}
	if g.State == host.Failed {
		ans.Error = g.err
	}
	if !owned && !shared || key == nil || m.vm == nil {
		return ans, true, nil
	}
	valid := time.Duration(0)
	if shared {
		valid = memberValidity
	}
	cert, err := m.vm.Permit(identity(user), key, valid)
	if err != nil {
		return nil, false, err
	}
	ans.Access = &host.Access{CA: string(m.vm.CA()), Certificate: string(cert), Ports: h.ports()}
	return ans, true, nil
}

// owned returns a machine for an operation of its owner. It must be called with
// the mutex.
func (h *Host) owned(user, id string) (*guest, error) {
	g := h.guests[id]
	switch {
	case g != nil && g.machine != nil && g.machine.member(user):
		return nil, &apiError{http.StatusForbidden, "PERMISSION_DENIED", "only the owner of " + id + " can do it"}
	case g == nil || g.machine == nil || g.machine.owner != user:
		return nil, &apiError{http.StatusNotFound, "NOT_FOUND", "guest " + id + " not found between the machines of the user"}
	case g.State == host.Failed && !g.machine.stored:
		return nil, &apiError{http.StatusConflict, "FAILED_PRECONDITION", "the machine isn't running"}
	}
	return g, nil
}

// shareVM adds or removes a member of a machine.
func (h *Host) shareVM(user, id, member string, add bool) error {
	if err := h.vmsEnabled(); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	g, err := h.owned(user, id)
	if err != nil {
		return err
	}
	if add {
		if g.machine.member(member) {
			return nil
		}
		if err := g.machine.add(member); err != nil {
			return err
		}
		_ = h.save(g)
		h.emit(g, host.Event{Type: host.VMShared, Actor: user, Member: member})
		return nil
	}
	i := slices.Index(g.machine.members, member)
	if i < 0 {
		return &apiError{http.StatusNotFound, "NOT_FOUND", "the machine isn't shared with " + member}
	}
	g.machine.members = slices.Delete(g.machine.members, i, i+1)
	_ = h.save(g)
	h.emit(g, host.Event{Type: host.VMUnshared, Actor: user, Member: member})
	return nil
}

func (h *Host) renewVM(user, id string, seconds uint32) error {
	if err := h.vmsEnabled(); err != nil {
		return err
	}
	ttl, err := h.ttl(seconds)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	g, err := h.owned(user, id)
	if err != nil {
		return err
	}
	if g.machine.persistent {
		return &apiError{http.StatusConflict, "FAILED_PRECONDITION", "a persistent machine doesn't expire"}
	}
	expires := time.Now().Add(ttl)
	if limit := g.machine.created.Add(maxLifetime); expires.After(limit) {
		expires = limit
	}
	g.machine.expires = expires
	h.emit(g, host.Event{Type: host.VMRenewed, Actor: user, Reason: "expires at " + expires.UTC().Format(time.RFC3339)})
	return nil
}

// destroyVM verifies the permission too: the owner, or an explicit rule.
func (h *Host) destroyVM(user, id string) error {
	if err := h.vmsEnabled(); err != nil {
		return err
	}
	allowed, visible := h.cfg.Manage.allowed(user, id)
	h.mu.Lock()
	g := h.guests[id]
	shared := g != nil && g.machine != nil && g.machine.member(user)
	h.mu.Unlock()
	owned := g != nil && g.machine != nil && g.machine.owner == user
	visible = visible || shared
	switch {
	case g == nil || !owned && !visible:
		return &apiError{http.StatusNotFound, "NOT_FOUND", "guest " + id + " not found"}
	case !owned && !slices.Contains(allowed, Destroy):
		return &apiError{http.StatusForbidden, "PERMISSION_DENIED", "destroy of " + id + " not permitted"}
	case g.machine == nil:
		return &apiError{http.StatusNotImplemented, "NOT_AVAILABLE", "only the machines created from a flavor can be destroyed"}
	}
	h.removeVM(id, user, "destroyed by "+user)
	return nil
}

// flavors returns those permitted to a user.
func (h *Host) flavors(user string) []host.Flavor {
	ans := []host.Flavor{}
	for _, n := range slices.Sorted(maps.Keys(h.cfg.Flavors)) {
		temporary, persistent := h.cfg.Manage.flavor(user, n)
		if !temporary && !persistent {
			continue
		}
		f := h.cfg.Flavors[n]
		q := f.QEMU
		ans = append(ans, host.Flavor{Name: n, Type: f.Type, Description: f.Description, Labels: f.Labels, Arch: q.Arch, CPUs: q.CPUs,
			MemoryMiB: q.Memory, Disk: q.Disk, Network: q.Network, Persistent: persistent, PersistentOnly: !temporary})
	}
	return ans
}

// flavor returns which machines of a flavor can be created by a user.
func (m *Manage) flavor(user, name string) (temporary, persistent bool) {
	for _, r := range m.Access {
		if integration.Match(r.Users, user) {
			temporary = temporary || integration.Match(r.Flavors, name)
			persistent = persistent || integration.Match(r.Persistent, name)
		}
	}
	return
}
