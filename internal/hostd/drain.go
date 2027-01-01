/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"

	"gopkg.in/yaml.v3"
)

const (
	defaultDrain = time.Hour
	maxDrain     = 7 * 24 * time.Hour
)

var (
	// A client could connect again between two operations.
	drainIdle = 5 * time.Second
	// The state after the hook could be still that before the reboot.
	drainSettle = 10 * time.Second
)

// drain is a guest that must not receive new work. The host can't enforce it:
// the traffic is encrypted, and the work in progress needs new connections.
type drain struct {
	User  string    `yaml:"user"`
	Since time.Time `yaml:"since"`
	// Reboot restarts the guest without connections, or at the deadline.
	Reboot    bool      `yaml:"reboot"`
	Deadline  time.Time `yaml:"deadline,omitempty"`
	Rebooting bool      `yaml:"rebooting,omitempty"`

	idle, rebooted time.Time
}

func (d *drain) state() string {
	if d.Reboot {
		return host.DrainReboot
	}
	return host.Drain
}

func (h *Host) loadDrains() error {
	if h.stateDir == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(h.stateDir, "drains.yml"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = yaml.Unmarshal(data, &h.drains)
	}
	if err != nil {
		return fmt.Errorf("error on read the guests in drain: %w", err)
	}
	for id, d := range h.drains {
		if d == nil {
			delete(h.drains, id)
			continue
		}
		if d.Rebooting { // The hook was already executed.
			d.rebooted = time.Now()
		}
	}
	if h.drains == nil {
		h.drains = map[string]*drain{}
	}
	return nil
}

// saveDrains must be called with the mutex.
func (h *Host) saveDrains() {
	if h.stateDir == "" {
		return
	}
	if err := writeFile(filepath.Join(h.stateDir, "drains.yml"), h.drains); err != nil {
		h.log.Error("error on store the guests in drain", "error", err)
	}
}

// drainGuest starts the drain of a guest. The permission is already verified.
func (h *Host) drainGuest(user, id string, o host.DrainOptions) error {
	wait := time.Duration(o.MaxWaitSeconds) * time.Second
	switch {
	case wait > 0 && !o.Reboot:
		return &apiError{http.StatusBadRequest, "INVALID_ARGUMENT", "max_wait_seconds is only for the reboot"}
	case wait > maxDrain:
		return &apiError{http.StatusBadRequest, "INVALID_ARGUMENT", fmt.Sprintf("max_wait_seconds must be at most %.0f", maxDrain.Seconds())}
	case wait == 0:
		wait = defaultDrain
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.guests[id]
	switch {
	case g == nil:
		return &apiError{http.StatusNotFound, "NOT_FOUND", "guest " + id + " not found"}
	case !g.running():
		return &apiError{http.StatusConflict, "FAILED_PRECONDITION", "the guest " + id + " isn't running"}
	case o.Reboot && g.machine != nil && !g.machine.persistent:
		return &apiError{http.StatusNotImplemented, "NOT_AVAILABLE", "a temporary machine can't be restarted"}
	case o.Reboot && g.machine == nil && h.hooksOf(g).Reboot == "":
		return &apiError{http.StatusNotImplemented, "NOT_AVAILABLE", "the host doesn't define the hook reboot"}
	}
	old := h.drains[id]
	if old != nil && old.Rebooting {
		return &apiError{http.StatusConflict, "BUSY", "guest " + id + ": reboot in progress"}
	}
	d := &drain{User: user, Since: time.Now().UTC(), Reboot: o.Reboot}
	reason := ""
	if o.Reboot {
		d.Deadline = d.Since.Add(wait)
		reason = "reboot within " + wait.String()
	}
	h.drains[id] = d
	h.saveDrains()
	h.log.Info("guest in drain", "guest", id, "user", user, "state", d.state(), "reason", reason)
	h.emit(g, host.Event{Type: host.VMDraining, Actor: user, State: d.state(), Reason: reason})
	return nil
}

func (h *Host) undrainGuest(user, id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	d := h.drains[id]
	switch {
	case d == nil:
		return nil
	case d.Rebooting && h.busy[id] != "":
		return &apiError{http.StatusConflict, "BUSY", "guest " + id + ": reboot in progress"}
	}
	h.endDrain(id)
	h.log.Info("guest available", "guest", id, "user", user)
	h.emit(h.guests[id], host.Event{Type: host.VMUndrained, Actor: user})
	return nil
}

// endDrain must be called with the mutex.
func (h *Host) endDrain(id string) {
	if h.drains[id] != nil {
		delete(h.drains, id)
		h.saveDrains()
	}
}

// checkDrains restarts the guests that completed their work.
func (h *Host) checkDrains() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	for id, d := range h.drains {
		g := h.guests[id]
		if !d.Reboot || g == nil || h.busy[id] != "" {
			continue
		}
		if d.Rebooting {
			// Only with a hook: the machines are ready at the end of the start.
			if g.running() && g.healthy && g.checked.After(d.rebooted.Add(drainSettle)) {
				h.endDrain(id)
				h.log.Info("guest available", "guest", id, "reason", "reboot completed")
				h.emit(g, host.Event{Type: host.VMStarted, Actor: d.User, Reason: "reboot after the drain completed"})
			}
			continue
		}
		reason := "without connections"
		if n := h.public.Active(id); g.running() && n > 0 {
			d.idle = time.Time{}
			if now.Before(d.Deadline) {
				continue
			}
			reason = fmt.Sprintf("max wait reached with %d connections", n)
		} else if g.running() {
			if d.idle.IsZero() {
				d.idle = now
			}
			if now.Sub(d.idle) < drainIdle && now.Before(d.Deadline) {
				continue
			}
		} else if g.machine == nil || g.State != host.Stopped {
			continue // The hook could fail: the administrator is working on it.
		} else {
			reason = "shut down by its system"
		}
		d.Rebooting = true
		h.saveDrains()
		h.vms.wg.Add(1)
		go func() { defer h.vms.wg.Done(); h.rebootDrained(g, d, "drain: "+reason) }()
	}
}

func (h *Host) rebootDrained(g *guest, d *drain, reason string) {
	h.log.Info("reboot after the drain", "guest", g.ID, "user", d.User, "reason", reason)
	var err error
	if g.machine != nil {
		action := "reboot"
		h.mu.Lock()
		if g.State == host.Stopped {
			action = "start"
		}
		h.mu.Unlock()
		err = h.powerVM(g.ID, action, d.User, reason) // bootVM ends the drain.
	} else {
		h.emit(g, host.Event{Type: host.VMRebooting, Actor: d.User, Reason: reason})
		err = h.hook(h.vms.ctx, g.ID, "reboot", d.User)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.drains[g.ID] != d {
		return
	}
	var e *apiError
	switch {
	case err == nil:
		d.rebooted = time.Now()
	case errors.As(err, &e) && (e.Code == "BUSY" || e.Code == "UNAVAILABLE"):
		d.Rebooting = false // The next time.
	default:
		// Without this the reboot would be repeated.
		h.log.Error("reboot after the drain failed", "guest", g.ID, "error", err)
		d.Reboot, d.Rebooting = false, false
		if g.machine == nil {
			h.emit(g, host.Event{Type: host.VMFailed, Actor: d.User, Reason: "the reboot after the drain failed: the guest remains in drain"})
		}
	}
	h.saveDrains()
}

// tick is executed every second.
func (h *Host) tick(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.expireVMs()
			h.warnExpirations()
			h.checkDrains()
			h.retryRevocations()
		}
	}
}
