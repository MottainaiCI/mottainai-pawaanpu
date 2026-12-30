/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package hostd gives access to the runtimes of the guests of a host, that
// are reachable only with vsock or with a local socket. The clients use a
// stable id and never the CID, that could be assigned to another guest: the
// runtime must have a certificate with its id, verified by the client.
package hostd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/cmdutil"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/forward"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/relay"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/session"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/tcp"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/unix"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/vsock"
)

const maxDiscovery = 1 << 20

// Guest is a runtime of the host.
type Guest struct {
	ID       string            `json:"id" yaml:"id"`
	Labels   map[string]string `json:"labels" yaml:"labels"`
	Endpoint registry.Endpoint `json:"endpoint" yaml:"endpoint"`
	// State is supplied by the discovery: running (default), stopped or
	// paused. Without it a guest stopped couldn't be started by the hooks.
	State string `json:"state,omitempty" yaml:"-"`
}

func (g *Guest) running() bool { return g.State == "" || g.State == "running" }

func (g *Guest) state() string {
	if g.State == "" {
		return host.Running
	}
	return g.State
}

// Config of the daemon.
type Config struct {
	file string // Absolute path, for the hooks.

	Public forward.Config `yaml:"public"`
	Guests []Guest        `yaml:"guests"`
	// Discovery executes a command of the provider (libvirt, Incus...) that
	// writes the JSON list of the guests on the stdout.
	Discovery struct {
		Command  []string      `yaml:"command"`
		Interval time.Duration `yaml:"interval"`
		Timeout  time.Duration `yaml:"timeout"`
	} `yaml:"discovery"`
	Hooks Hooks `yaml:"hooks"`
	// StateDir contains the events and the guests in drain. Default
	// /var/lib/pawaanpu-hostd.
	StateDir string `yaml:"state_dir"`
	Events   Events `yaml:"events"`
	// Flavors are the machines that the clients can create, with the limits
	// of VMs.
	Flavors        map[string]*Flavor      `yaml:"flavors"`
	VMs            VMs                     `yaml:"vms"`
	Manage         Manage                  `yaml:"manage"`
	HealthInterval time.Duration           `yaml:"health_interval"`
	Status         string                  `yaml:"status"`
	Announce       registry.AnnounceConfig `yaml:"announce"`
}

type guest struct {
	Guest
	static  bool
	machine *machine // Only if created from a flavor.
	healthy bool
	err     string
	checked time.Time
}

// Host contains the guests.
type Host struct {
	cfg    Config
	log    *slog.Logger
	public *forward.Server

	mu     sync.Mutex
	guests map[string]*guest
	derr   string            // Of the last discovery.
	busy   map[string]string // Action in progress of the guests.
	drains map[string]*drain // Also of guests temporarily not available.

	refresh  chan struct{}
	vms      vmHost
	events   *journal
	stateDir string // Empty: only in memory.
	closing  sync.Once
	polls    context.Context // Of who waits for the events.
	endPolls context.CancelFunc
}

func (g *Guest) validate() error {
	switch g.State {
	case "", "running", "stopped", "paused":
	default:
		return fmt.Errorf("guest %s: invalid state %q", g.ID, g.State)
	}
	if g.State == "stopped" && g.Endpoint == (registry.Endpoint{}) {
		// I.e. the CID is assigned at the start.
		if !registry.ValidID(g.ID) {
			return fmt.Errorf("invalid guest id %q", g.ID)
		}
		return nil
	}
	if err := (&registry.Runtime{ID: g.ID, Labels: g.Labels, Endpoint: g.Endpoint}).Validate(); err != nil {
		return err
	}
	if d := g.Endpoint.Directory; d != "" && !filepath.IsAbs(d) {
		return fmt.Errorf("guest %s: the directory must be absolute", g.ID)
	}
	return nil
}

// Start opens the listeners.
func Start(cfg Config, log *slog.Logger) (*Host, error) {
	h := &Host{cfg: cfg, log: log, guests: map[string]*guest{}, busy: map[string]string{}, drains: map[string]*drain{}, refresh: make(chan struct{}, 1)}
	if err := h.cfg.Manage.validate(&h.cfg.Hooks); err != nil {
		return nil, err
	}
	if err := h.cfg.validateFlavors(); err != nil {
		return nil, err
	}
	for _, g := range cfg.Guests {
		if err := g.validate(); err != nil {
			return nil, err
		}
		if h.guests[g.ID] != nil {
			return nil, fmt.Errorf("guest %s defined more than once", g.ID)
		}
		h.guests[g.ID] = &guest{Guest: g, static: true}
	}
	h.vms.ctx, h.vms.cancel = context.WithCancel(context.Background())
	h.polls, h.endPolls = context.WithCancel(h.vms.ctx)
	err := h.prepareState()
	if err != nil {
		return nil, err
	}
	if h.public, err = forward.Start(cfg.Public, h.Dial, log); err != nil {
		h.events.close()
		return nil, err
	}
	if err = h.startVMs(); err != nil {
		h.Close()
		return nil, err
	}
	return h, nil
}

// prepareState opens the files with the events and the guests in drain. They are
// used only with the management.
func (h *Host) prepareState() (err error) {
	dir := h.cfg.StateDir
	if h.cfg.Manage.Address == "" {
		dir = ""
	} else if dir == "" {
		dir = "/var/lib/pawaanpu-hostd"
		if err := os.MkdirAll(dir, 0700); err != nil {
			h.log.Warn("state_dir not available: the events and the drains are lost with the daemon", "error", err)
			dir = ""
		}
	} else if !filepath.IsAbs(dir) {
		return errors.New("state_dir must be absolute")
	} else if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	h.stateDir = dir
	if err := h.loadDrains(); err != nil {
		return err
	}
	h.events, err = openJournal(dir, h.cfg.Events.MaxSize, h.log)
	return err
}

// Public returns the forwarder for the clients.
func (h *Host) Public() *forward.Server { return h.public }

// Dial connects to a plane of a guest.
func (h *Host) Dial(ctx context.Context, id string, plane session.Plane) (net.Conn, error) {
	h.mu.Lock()
	g := h.guests[id]
	var e registry.Endpoint
	ok := g != nil && g.running()
	if ok {
		e = g.Endpoint
	}
	h.mu.Unlock()
	if !ok {
		return nil, forward.ErrUnknown
	}
	return dial(ctx, e, plane)
}

func dial(ctx context.Context, e registry.Endpoint, plane session.Plane) (net.Conn, error) {
	port := func(control, data, events uint32) uint32 {
		n, def := e.Ports.Control, control
		switch plane {
		case session.DataPlane:
			n, def = e.Ports.Data, data
		case session.EventsPlane:
			n, def = e.Ports.Events, events
		}
		if n == 0 {
			return def
		}
		return n
	}
	switch e.Transport {
	case "vsock":
		return vsock.Dial(ctx, e.CID, port(5000, 5001, 5002))
	case "unix":
		return unix.Dial(ctx, filepath.Join(e.Directory, string(plane)+".sock"))
	}
	return tcp.Dial(ctx, net.JoinHostPort(e.Host, fmt.Sprint(port(8443, 8444, 8445))))
}

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxDiscovery {
		return 0, errors.New("output too long")
	}
	return b.Buffer.Write(p)
}

// Discover executes the command and replaces the guests that aren't static.
// If it fails the guests known remain available.
func (h *Host) Discover(ctx context.Context) error {
	d := h.cfg.Discovery
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, d.Command[0], d.Command[1:]...)
	var out limitedBuffer
	cmd.Stdout, cmd.WaitDelay = &out, time.Second
	err := cmd.Run()
	var found []Guest
	if err == nil {
		dec := json.NewDecoder(&out)
		dec.DisallowUnknownFields()
		err = dec.Decode(&found)
	}
	ids := map[string]bool{}
	for _, g := range found {
		if verr := g.validate(); verr != nil && err == nil {
			err = verr
		}
		if ids[g.ID] && err == nil {
			err = fmt.Errorf("guest %s duplicated", g.ID)
		}
		ids[g.ID] = true
	}
	h.mu.Lock()
	h.derr = ""
	if err != nil {
		h.derr = err.Error()
		h.mu.Unlock()
		return fmt.Errorf("discovery failed: %w", err)
	}
	stale := []string{}
	for id, g := range h.guests {
		if !g.static && g.machine == nil && !ids[id] {
			delete(h.guests, id)
			stale = append(stale, id)
			h.emit(g, host.Event{Type: host.GuestLost})
		}
	}
	for _, g := range found {
		old := h.guests[g.ID]
		switch {
		case old == nil:
			n := &guest{Guest: g}
			h.guests[g.ID] = n
			h.emit(n, host.Event{Type: host.GuestDiscovered, State: n.state()})
		case old.machine != nil: // Its id is reserved.
		case old.static:
			old.State = g.State
		case old.Endpoint != g.Endpoint:
			// I.e. the guest was restarted with another CID.
			n := &guest{Guest: g}
			h.guests[g.ID] = n
			stale = append(stale, g.ID)
			h.emit(n, host.Event{Type: host.GuestChanged, State: n.state(), Reason: "endpoint changed"})
		default:
			if old.state() != g.state() {
				h.emit(old, host.Event{Type: host.GuestChanged, State: g.state(), Reason: "it was " + old.state()})
			}
			old.Labels, old.State = g.Labels, g.State
		}
	}
	h.mu.Unlock()
	for _, id := range stale {
		h.log.Info("guest changed or removed", "guest", id)
		h.public.Disconnect(id)
	}
	return nil
}

// Check verifies that the planes of all the guests accept connections.
func (h *Host) Check(ctx context.Context) {
	h.mu.Lock()
	all := map[*guest]registry.Endpoint{}
	for _, g := range h.guests {
		if g.running() {
			all[g] = g.Endpoint
			continue
		}
		if g.machine != nil {
			continue
		}
		if g.healthy {
			h.log.Info("guest state changed", "guest", g.ID, "healthy", false, "state", g.State)
		}
		g.healthy, g.err, g.checked = false, "", time.Now()
	}
	h.mu.Unlock()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 16)
	for g, endpoint := range all {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			var err error
			for _, p := range session.Planes {
				cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				c, derr := dial(cctx, endpoint, p)
				cancel()
				if derr != nil {
					err = errors.Join(err, fmt.Errorf("%s: %w", p, derr))
					continue
				}
				c.Close()
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			if !g.running() || g.Endpoint != endpoint { // Stopped or restarted in the meantime.
				return
			}
			if healthy := err == nil; healthy != g.healthy {
				h.log.Info("guest state changed", "guest", g.ID, "healthy", healthy, "error", err)
			}
			g.healthy, g.err, g.checked = err == nil, "", time.Now()
			if err != nil {
				g.err = err.Error()
			}
		}()
	}
	wg.Wait()
}

// GuestState is the state of a guest.
type GuestState struct {
	Guest
	Healthy bool `json:"healthy"`
	Created bool `json:"created,omitempty"` // From a flavor.
	// Drain is drain or drain-reboot.
	Drain     string    `json:"drain,omitempty"`
	Error     string    `json:"error,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

// State returns the guests and the error of the last discovery.
func (h *Host) State() ([]GuestState, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ans := []GuestState{}
	for _, g := range h.guests {
		s := GuestState{Guest: g.Guest, Healthy: g.healthy, Created: g.machine != nil, Error: g.err, CheckedAt: g.checked}
		if d := h.drains[g.ID]; d != nil {
			s.Drain = d.state()
		}
		ans = append(ans, s)
	}
	sort.Slice(ans, func(i, j int) bool { return ans[i].ID < ans[j].ID })
	return ans, h.derr
}

func (h *Host) loop(ctx context.Context) {
	every := func(d, def time.Duration) time.Duration {
		if d < time.Second {
			return def
		}
		return d
	}
	discovery := time.NewTicker(every(h.cfg.Discovery.Interval, 30*time.Second))
	health := time.NewTicker(every(h.cfg.HealthInterval, 15*time.Second))
	defer discovery.Stop()
	defer health.Stop()
	discover := func() {
		if len(h.cfg.Discovery.Command) == 0 {
			return
		}
		if err := h.Discover(ctx); err != nil && ctx.Err() == nil {
			h.log.Error(err.Error())
		}
	}
	discover()
	h.Check(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-discovery.C:
			discover()
		case <-health.C:
			h.Check(ctx)
		case <-h.refresh:
			discover()
			h.Check(ctx)
		}
	}
}

// Run executes the daemon until the end of the context.
func Run(ctx context.Context, file string, log *slog.Logger) error {
	cfg := Config{Status: "127.0.0.1:9465"}
	if err := cmdutil.LoadYAML(file, &cfg); err != nil {
		return err
	}
	var err error
	if cfg.file, err = filepath.Abs(file); err != nil {
		return err
	}
	cfg.Public.Defaults()
	h, err := Start(cfg, log)
	if err != nil {
		return err
	}
	defer h.Close()
	_, stop, err := cmdutil.Status(cfg.Status, func() interface{} {
		guests, derr := h.State()
		return map[string]interface{}{"guests": guests, "discovery_error": derr, "planes": h.public.Stats()}
	})
	if err != nil {
		return err
	}
	defer stop()
	_, stopManage, err := h.StartManage()
	if err != nil {
		return err
	}
	defer stopManage()
	log.Info("host daemon started", "planes", h.public.Stats())
	done := make(chan struct{})
	go func() { h.loop(ctx); close(done) }()
	err = relay.Announce(ctx, cfg.Announce, h.public, log, func() []registry.Runtime {
		ans := []registry.Runtime{}
		guests, _ := h.State()
		for _, g := range guests {
			// Those created have their own CA and only their owner.
			if g.Healthy && !g.Created {
				ans = append(ans, registry.Runtime{ID: g.ID, Labels: g.Labels})
			}
		}
		return ans
	})
	if err == nil {
		<-done
	}
	return err
}
