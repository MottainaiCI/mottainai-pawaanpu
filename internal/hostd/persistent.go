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
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/vm"

	"gopkg.in/yaml.v3"
)

const (
	persistentDir = "persistent" // Inside vms.state_dir.
	machineFile   = "machine.yml"
	maxStarts     = 4 // At the same time, at the start of the daemon.
	// The certificates are renewed only by a start of the machine.
	warnExpiration = 30 * 24 * time.Hour
)

// machineState is what remains of a machine with its disk. The options of the
// flavor are those of the creation: a change of the flavor doesn't modify the
// existing machines. The temporary machines are stored to know what must be
// removed if the daemon is killed.
type machineState struct {
	ID      string            `yaml:"id"`
	Flavor  string            `yaml:"flavor"`
	Owner   string            `yaml:"owner"`
	Members []string          `yaml:"members,omitempty"`
	Labels  map[string]string `yaml:"labels,omitempty"`
	Created time.Time         `yaml:"created"`
	Expires *time.Time        `yaml:"expires,omitempty"` // Only if temporary.
	Stopped bool              `yaml:"stopped"`           // It isn't started with the daemon.
	// Revocations are the members removed that the machine doesn't know yet.
	Revocations map[string]time.Time `yaml:"revocations,omitempty"`
	QEMU        vm.QEMU              `yaml:"qemu"`
}

// writeFile replaces a file also if the host is interrupted.
func writeFile(path string, v any) error {
	data, err := yaml.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(path+".tmp", path)
	}
	if err != nil {
		return err
	}
	// Without it the previous file could return after a power loss.
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// errNotSaved is the answer to a change refused because it would be lost at the
// next start. The reason is only in the log.
func errNotSaved(id string) error {
	return &apiError{http.StatusInternalServerError, "INTERNAL", "the state of " + id + " can't be saved: nothing was changed"}
}

func (h *Host) vmsDir(m *machine) string {
	if m.persistent {
		return filepath.Join(h.cfg.VMs.StateDir, persistentDir)
	}
	return h.cfg.VMs.StateDir
}

// save stores the state of a machine. It must be called with the mutex.
func (h *Host) save(g *guest) error {
	m := g.machine
	if !m.stored && !m.recorded {
		return nil
	}
	var expires *time.Time
	if !m.expires.IsZero() {
		expires = &m.expires
	}
	err := writeFile(filepath.Join(h.vmsDir(m), g.ID, machineFile), &machineState{ID: g.ID, Flavor: m.flavor, Owner: m.owner,
		Members: m.members, Labels: g.Labels, Created: m.created, Expires: expires, Stopped: m.stopped, Revocations: m.pending, QEMU: m.qemu})
	if err != nil {
		h.log.Error("error on store the state of the machine", "guest", g.ID, "error", err)
	}
	return err
}

// cleanVMs destroys the temporary machines of a daemon killed: their owners find
// the reason in the events. It doesn't depend on the flavors, that could have been
// removed.
func (h *Host) cleanVMs() {
	dirs, _ := filepath.Glob(filepath.Join(h.cfg.VMs.StateDir, "*"))
	for _, dir := range dirs {
		s, id := machineState{}, filepath.Base(dir)
		data, err := os.ReadFile(filepath.Join(dir, machineFile))
		known := err == nil && yaml.Unmarshal(data, &s) == nil && s.ID == id
		if !vm.CleanDir(dir) {
			if known {
				h.log.Error("temporary machine of a previous execution not removed: it's still active, or its files can't be removed", "guest", id, "directory", dir)
			}
			continue
		}
		if !known {
			h.log.Warn("files of a temporary machine of a previous execution removed", "directory", dir)
			continue
		}
		reason := "host daemon interrupted"
		if s.Expires != nil && time.Now().After(*s.Expires) {
			reason += ", expired"
		}
		m := newMachine(s.Flavor, s.Owner)
		m.cancel()
		h.emit(&guest{Guest: Guest{ID: id}, machine: m}, host.Event{Type: host.VMRemoved, Reason: reason})
		h.mu.Lock()
		h.endDrain(id)
		h.mu.Unlock()
		h.log.Info("vm removed", "guest", id, "owner", s.Owner, "reason", reason, "age", time.Since(s.Created).Round(time.Second).String())
	}
}

// loadVMs starts the persistent machines of a previous execution.
func (h *Host) loadVMs() {
	files, _ := filepath.Glob(filepath.Join(h.cfg.VMs.StateDir, persistentDir, "*"))
	slots := make(chan struct{}, maxStarts)
	for _, dir := range files {
		id := filepath.Base(dir)
		log := h.log.With("guest", id)
		s := machineState{}
		data, err := os.ReadFile(filepath.Join(dir, machineFile))
		if errors.Is(err, fs.ErrNotExist) {
			if vm.CleanDir(dir) {
				log.Warn("machine not completed removed")
			}
			continue
		}
		if err == nil {
			err = yaml.Unmarshal(data, &s)
		}
		if err == nil {
			err = s.QEMU.Validate()
		}
		if err == nil && (s.ID != id || !registry.ValidID(id) || s.Owner == "") {
			err = errors.New("invalid state")
		}
		if err == nil && h.guests[id] != nil {
			err = errors.New("the id is used by another guest")
		}
		if err != nil {
			log.Error("persistent machine ignored: its files remain", "directory", dir, "error", err)
			continue
		}
		m := newMachine(s.Flavor, s.Owner)
		m.persistent, m.stored, m.stopped, m.members, m.created, m.qemu = true, true, s.Stopped, s.Members, s.Created, s.QEMU
		m.pending = s.Revocations // Completed by retryRevocations: the CA is another.
		g := &guest{Guest: Guest{ID: id, Labels: s.Labels, State: host.Stopped}, machine: m}
		h.mu.Lock()
		h.guests[id] = g
		if m.stopped {
			close(m.ready)
			h.mu.Unlock()
			continue
		}
		g.State = host.Starting
		h.mu.Unlock()
		h.vms.wg.Add(1)
		go func() {
			defer h.vms.wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			_ = h.bootVM(g, false, "", "host daemon started")
		}()
	}
}

// reserve marks an operation in progress on a guest: release ends it. It must be
// called with the mutex.
func (h *Host) reserve(id, action string) (release func(), err error) {
	if a := h.busy[id]; a != "" {
		return nil, &apiError{http.StatusConflict, "BUSY", "guest " + id + ": " + a + " in progress"}
	}
	h.busy[id] = action
	return func() {
		h.mu.Lock()
		delete(h.busy, id)
		h.mu.Unlock()
	}, nil
}

// powerVM starts, stops or restarts a persistent machine and waits for the end.
func (h *Host) powerVM(id, action, user, reason string) error {
	h.mu.Lock()
	g := h.guests[id]
	conflict := func(s string) error {
		h.mu.Unlock()
		return &apiError{http.StatusConflict, "FAILED_PRECONDITION", "the machine " + s}
	}
	switch {
	case g == nil || g.machine == nil:
		h.mu.Unlock()
		return &apiError{http.StatusNotFound, "NOT_FOUND", "guest " + id + " not found"}
	case !g.machine.persistent || action != "start" && action != "stop" && action != "reboot":
		h.mu.Unlock()
		return &apiError{http.StatusNotImplemented, "NOT_AVAILABLE", action + " isn't available for this machine"}
	case h.vms.ctx.Err() != nil:
		h.mu.Unlock()
		return &apiError{http.StatusServiceUnavailable, "UNAVAILABLE", "the host daemon is stopping"}
	case !g.machine.stored:
		return conflict("isn't ready")
	case action == "start" && g.machine.vm != nil:
		return conflict("is already running")
	case action != "start" && g.machine.vm == nil && g.State != host.Failed:
		return conflict("isn't running")
	}
	release, err := h.reserve(id, action)
	if err != nil {
		h.mu.Unlock()
		return err
	}
	defer release()
	m := g.machine
	stopped := m.stopped
	m.stopped = action == "stop"
	if h.save(g) != nil {
		m.stopped = stopped
		h.mu.Unlock()
		return errNotSaved(id)
	}
	if d := h.drains[id]; action == "stop" && d != nil && d.Reboot {
		// Otherwise it would be started again.
		d.Reboot, d.Rebooting = false, false
		h.saveDrains()
	}
	if action != "stop" {
		// Who waits for the machine waits also for its restart.
		m.ready = make(chan struct{})
	}
	h.mu.Unlock()
	if action == "reboot" {
		h.emit(g, host.Event{Type: host.VMRebooting, Actor: user, Reason: reason})
	}
	if action != "start" {
		h.stopVM(g, user, reason, action == "stop")
	}
	if action == "stop" {
		return nil
	}
	return h.bootVM(g, false, user, reason)
}

// stopVM shuts down a persistent machine. Without event it's a reboot.
func (h *Host) stopVM(g *guest, user, reason string, event bool) {
	m := g.machine
	m.life.Lock()
	defer m.life.Unlock()
	h.mu.Lock()
	v := m.vm
	if v == nil {
		if g.State == host.Failed && m.stopped {
			g.State, g.err = host.Stopped, ""
		}
		h.mu.Unlock()
		return
	}
	g.State, g.healthy = host.Stopping, false
	h.mu.Unlock()
	ctx, cancel := context.WithTimeout(m.ctx, h.cfg.VMs.StopTimeout)
	defer cancel()
	start := time.Now()
	clean := v.Shutdown(ctx)
	h.mu.Lock()
	if m.vm, g.State = nil, host.Stopped; !event {
		g.State = host.Starting
	}
	h.mu.Unlock()
	h.public.Disconnect(g.ID)
	if !clean && m.ctx.Err() == nil {
		h.log.Warn("the system of the machine didn't shut down: it was interrupted", "guest", g.ID, "timeout", h.cfg.VMs.StopTimeout.String())
		if reason != "" {
			reason += ", "
		}
		reason += "forced after " + h.cfg.VMs.StopTimeout.String()
	}
	h.log.Info("vm stopped", "guest", g.ID, "user", user, "reason", reason, "clean", clean, "duration_ms", time.Since(start).Milliseconds())
	if event {
		h.emit(g, host.Event{Type: host.VMStopped, Actor: user, Reason: reason})
	}
}

// exitedVM manages the end of a machine not requested to the host.
func (h *Host) exitedVM(g *guest, v *vm.Machine) {
	if !g.machine.persistent {
		h.removeVM(g.ID, "", "machine terminated")
		return
	}
	m := g.machine
	m.life.Lock()
	defer m.life.Unlock()
	h.mu.Lock()
	if m.vm != v { // By stopVM or removeVM.
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()
	guest := v.ByGuest()
	v.Shutdown(context.Background()) // Already ended: it releases the files.
	h.mu.Lock()
	m.vm, g.healthy = nil, false
	if guest {
		g.State, m.stopped = host.Stopped, true
		_ = h.save(g)
	} else {
		// It's started again with the daemon.
		g.State, g.err = host.Failed, "the machine terminated unexpectedly: the details are on the host"
	}
	h.mu.Unlock()
	h.public.Disconnect(g.ID)
	if guest {
		h.log.Info("vm stopped", "guest", g.ID, "reason", "shut down by its system")
		h.emit(g, host.Event{Type: host.VMStopped, Reason: "shut down by its system"})
		return
	}
	h.log.Error("vm terminated unexpectedly", "guest", g.ID, "log", filepath.Join(h.vmsDir(m), g.ID, "qemu.log"))
	h.emit(g, host.Event{Type: host.VMFailed, Reason: "terminated unexpectedly"})
}

// warnExpirations reports the machines with certificates near the expiration.
func (h *Host) warnExpirations() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, g := range h.guests {
		if m := g.machine; m != nil && m.persistent && m.vm != nil && m.warned != m.vm && time.Until(m.vm.Expires()) < warnExpiration {
			m.warned = m.vm
			date := m.vm.Expires().UTC().Format(time.DateOnly)
			h.log.Warn("the certificates of the machine are expiring: reboot it", "guest", g.ID, "expires", date)
			h.emit(g, host.Event{Type: host.VMExpiring, Reason: fmt.Sprintf("the certificates expire on %s: a reboot renews them", date)})
		}
	}
}
