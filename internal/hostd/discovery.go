/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
)

const maxDiscovery = 1 << 20

// Discovery is a source of guests: a command of a provider (libvirt, Incus...)
// that writes their JSON list on the stdout.
type Discovery struct {
	Name     string        `yaml:"name"`
	Command  []string      `yaml:"command"`
	Interval time.Duration `yaml:"interval"` // Default 30s.
	Timeout  time.Duration `yaml:"timeout"`  // Default 20s.
	// Labels are added to those of the guests, with the priority.
	Labels map[string]string `yaml:"labels"`
	// Hooks replace, all together, those of the host for these guests.
	Hooks *Hooks `yaml:"hooks"`
}

// source is the state of a Discovery.
type source struct {
	Discovery
	refresh chan struct{}
	run     sync.Mutex // A command at a time.

	// With the mutex of the host.
	err     string
	updated time.Time
}

// SourceState is the state of a source on the status address.
type SourceState struct {
	Name      string     `json:"name"`
	Guests    int        `json:"guests"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"` // Last success.
	Error     string     `json:"error,omitempty"`
}

func (c *Config) validateDiscovery() error {
	names := map[string]bool{}
	for i := range c.Discovery {
		d := &c.Discovery[i]
		if !registry.ValidID(d.Name) {
			return fmt.Errorf("discovery[%d]: invalid name %q", i, d.Name)
		}
		fail := func(err error) error { return fmt.Errorf("discovery %s: %w", d.Name, err) }
		if names[d.Name] {
			return fail(errors.New("defined more than once"))
		}
		names[d.Name] = true
		if len(d.Command) == 0 || d.Command[0] == "" {
			return fail(errors.New("command is mandatory"))
		}
		if d.Interval == 0 {
			d.Interval = 30 * time.Second
		}
		if d.Timeout == 0 {
			d.Timeout = 20 * time.Second
		}
		if d.Interval < time.Second || d.Timeout < 0 {
			return fail(errors.New("invalid interval or timeout: the min interval is 1s"))
		}
		if err := (&registry.Runtime{ID: d.Name, Labels: d.Labels, Endpoint: registry.Endpoint{Transport: "vsock", CID: 3}}).Validate(); err != nil {
			return fail(err)
		}
		if d.Hooks != nil {
			if err := d.Hooks.validate(); err != nil {
				return fail(err)
			}
			if c.Manage.Address == "" && len(d.Hooks.available()) > 0 {
				return fail(errors.New("the hooks need manage.address"))
			}
		}
	}
	return nil
}

// hooksOf returns the scripts for a guest: those of its source, or those of the
// host.
func (h *Host) hooksOf(g *guest) *Hooks {
	if g.source != nil && g.source.Hooks != nil {
		return g.source.Hooks
	}
	return &h.cfg.Hooks
}

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxDiscovery {
		return 0, errors.New("output too long")
	}
	return b.Buffer.Write(p)
}

// list executes the command.
func (s *source) list(ctx context.Context) ([]Guest, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.Command[0], s.Command[1:]...)
	var out limitedBuffer
	cmd.Stdout, cmd.WaitDelay = &out, time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			err = fmt.Errorf("timeout after %s", s.Timeout)
		}
		return nil, err
	}
	var found []Guest
	dec := json.NewDecoder(&out)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&found); err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for i := range found {
		g := &found[i]
		if len(s.Labels) > 0 {
			if g.Labels == nil {
				g.Labels = map[string]string{}
			}
			maps.Copy(g.Labels, s.Labels)
		}
		if err := g.validate(); err != nil {
			return nil, err
		}
		if ids[g.ID] {
			return nil, fmt.Errorf("guest %s duplicated", g.ID)
		}
		ids[g.ID] = true
	}
	return found, nil
}

// Discover updates the guests of all the sources. The commands are executed at
// the same time, but the results are used in the order of the configuration: at
// the start it decides who has an id returned by more sources.
func (h *Host) Discover(ctx context.Context) error {
	errs := make([]error, len(h.sources))
	previous := make(chan struct{})
	close(previous)
	for i, s := range h.sources {
		done := make(chan struct{})
		go func(previous <-chan struct{}) {
			defer close(done)
			errs[i] = h.discover(ctx, s, previous)
		}(previous)
		previous = done
	}
	<-previous
	return errors.Join(errs...)
}

// discover replaces the guests of a source, never those of the others. If it
// fails they remain available. The result is used after the end of previous.
func (h *Host) discover(ctx context.Context, s *source, previous <-chan struct{}) error {
	s.run.Lock()
	defer s.run.Unlock()
	found, err := s.list(ctx)
	if previous != nil {
		<-previous
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	stale, conflicts := []string{}, []error{}
	h.mu.Lock()
	if err == nil {
		stale, conflicts = h.replace(s, found)
		s.updated = time.Now()
	}
	err = errors.Join(append(conflicts, err)...)
	old := s.err
	if s.err = ""; err != nil {
		err = fmt.Errorf("discovery %s: %w", s.Name, err)
		s.err = err.Error()
	}
	current := s.err
	h.mu.Unlock()
	// An error that persists is written only one time.
	switch {
	case current != "" && current != old:
		h.log.Error("error on discovery", "source", s.Name, "error", current)
	case current == "" && old != "":
		h.log.Info("discovery available again", "source", s.Name)
	}
	for _, id := range stale {
		h.log.Info("guest changed or removed", "guest", id, "source", s.Name)
		h.public.Disconnect(id)
	}
	return err
}

// replace requires the mutex. It returns the guests to disconnect, and the
// errors for those that are already of another source: an action on them must
// never reach the wrong provider.
func (h *Host) replace(s *source, found []Guest) (stale []string, conflicts []error) {
	ids := map[string]bool{}
	for _, g := range found {
		ids[g.ID] = true
	}
	for id, g := range h.guests {
		switch {
		case g.source != s || ids[id]:
		case g.static:
			g.source, g.State = nil, ""
		default:
			delete(h.guests, id)
			stale = append(stale, id)
			h.emit(g, host.Event{Type: host.GuestLost})
		}
	}
	for _, g := range found {
		old := h.guests[g.ID]
		switch {
		case old == nil:
			n := &guest{Guest: g, source: s}
			h.guests[g.ID] = n
			h.emit(n, host.Event{Type: host.GuestDiscovered, State: n.state()})
		case old.machine != nil: // Its id is reserved.
		case old.source != nil && old.source != s:
			conflicts = append(conflicts, fmt.Errorf("guest %s ignored: it's already of the source %s", g.ID, old.source.Name))
		case old.static:
			old.source, old.State = s, g.State
		case old.Endpoint != g.Endpoint:
			// I.e. the guest was restarted with another CID.
			n := &guest{Guest: g, source: s}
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
	return stale, conflicts
}

// follow executes a source at its interval, and after the actions on its guests.
func (h *Host) follow(ctx context.Context, s *source) {
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = h.discover(ctx, s, nil)
		case <-s.refresh:
			_ = h.discover(ctx, s, nil)
			signal(h.refresh)
		}
	}
}

// signal doesn't wait if there is already a request.
func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// Sources returns the state of the discovery.
func (h *Host) Sources() []SourceState {
	h.mu.Lock()
	defer h.mu.Unlock()
	ans := []SourceState{}
	for _, s := range h.sources {
		x := SourceState{Name: s.Name, Error: s.err}
		if !s.updated.IsZero() {
			updated := s.updated
			x.UpdatedAt = &updated
		}
		for _, g := range h.guests {
			if g.source == s {
				x.Guests++
			}
		}
		ans = append(ans, x)
	}
	return ans
}

// discoveryError requires the mutex.
func (h *Host) discoveryError() string {
	errs := []string{}
	for _, s := range h.sources {
		if s.err != "" {
			errs = append(errs, s.err)
		}
	}
	return strings.Join(errs, "\n")
}
