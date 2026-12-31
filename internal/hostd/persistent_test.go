/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/forward"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	"github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"gopkg.in/yaml.v3"
)

// lab is a host that can be restarted with the same files.
type lab struct {
	*testing.T
	cfg  Config
	base string
	log  *syncBuffer
	h    *Host
	stop func()
	addr string
}

func newLab(t *testing.T, set func(*Config)) *lab {
	l := &lab{T: t, log: &syncBuffer{}}
	h, _, call := managed(t, "true", func(c *Config) { set(c); l.cfg = *c })
	h.Close()
	l.base = filepath.Dir(l.cfg.Manage.Cert)
	for _, u := range []string{"alice", "bob", "olga", "root", "audit"} {
		call(u, "GET", "")
	}
	l.start()
	t.Cleanup(func() { l.close() })
	return l
}

func (l *lab) start() {
	l.Helper()
	cfg := l.cfg
	cfg.Public = forward.Config{Address: "127.0.0.1", MaxConnections: 50, MaxConnectionsPerRuntime: 20}
	h, err := Start(cfg, slog.New(slog.NewJSONHandler(l.log, nil)))
	testutil.Must(l, err)
	l.h = h
	l.addr, l.stop, err = h.StartManage()
	testutil.Must(l, err)
}

func (l *lab) close() { l.stop(); l.h.Close() }

func (l *lab) client(user string) *host.Client {
	l.Helper()
	c, err := pki.ClientTLS(filepath.Join(l.base, user+".crt"), filepath.Join(l.base, user+".key"), l.cfg.Manage.ClientCA, "")
	testutil.Must(l, err)
	ans, err := host.New(l.addr, c)
	testutil.Must(l, err)
	l.Cleanup(ans.Close)
	return ans
}

func (l *lab) fails(err error, code string) {
	l.Helper()
	var e *host.Error
	if !errors.As(err, &e) || e.Code != code {
		l.Errorf("unexpected error %v in place of %s", err, code)
	}
}

func (l *lab) state(c *host.Client, id, state string) *host.Guest {
	l.Helper()
	var g *host.Guest
	testutil.Eventually(l, "the state "+state+" of "+id, func() bool {
		var err error
		g, err = c.Get(context.Background(), id, 0)
		return err == nil && g.State == state
	})
	return g
}

func (l *lab) types(c *host.Client, id string) (ans []string) {
	l.Helper()
	e, err := c.Events(context.Background(), "", 0)
	testutil.Must(l, err)
	for _, x := range e.Events {
		if id == "" || x.Guest == id {
			ans = append(ans, x.Type)
		}
	}
	return
}

func persistentConfig(dir, state string) func(*Config) {
	return func(c *Config) {
		c.Flavors = map[string]*Flavor{"small": flavor(dir), "builder": flavor(dir)}
		c.VMs = VMs{StateDir: state, StopTimeout: 3 * time.Second, MaxPersistentPerUser: 1}
		c.Manage.Access = []ManageRule{
			{Users: []string{"alice"}, Persistent: []string{"builder"}},
			{Users: []string{"alice", "bob"}, Flavors: []string{"small"}},
			{Users: []string{"olga"}, Guests: []string{"*"}, Actions: []string{"start", "stop", "reboot", "drain", "undrain"}},
			{Users: []string{"audit"}, Guests: []string{"*"}, Actions: []string{"events"}},
			{Users: []string{"root"}, Guests: []string{"*"}, Actions: []string{"*", "destroy"}}}
	}
}

func TestPersistent(t *testing.T) {
	dir, state := testutil.FakeQEMU(t), filepath.Join(t.TempDir(), "vms")
	l := newLab(t, persistentConfig(dir, state))
	ctx := testutil.Context(t)
	alice, bob, olga, root := l.client("alice"), l.client("bob"), l.client("olga"), l.client("root")

	if f, err := alice.Flavors(ctx); err != nil || len(f) != 2 || !f[0].PersistentOnly || !f[0].Persistent || f[1].Persistent {
		t.Errorf("unexpected flavors %+v %v", f, err)
	}
	_, err := bob.Create(ctx, host.Create{Flavor: "small", Persistent: true})
	l.fails(err, "PERMISSION_DENIED")
	_, err = bob.Create(ctx, host.Create{Flavor: "builder", Persistent: true})
	l.fails(err, "NOT_FOUND")
	_, err = alice.Create(ctx, host.Create{Flavor: "builder"})
	l.fails(err, "PERMISSION_DENIED")
	_, err = alice.Create(ctx, host.Create{Flavor: "builder", Persistent: true, TTLSeconds: 600})
	l.fails(err, "INVALID_ARGUMENT")

	g, err := alice.Create(ctx, host.Create{Flavor: "builder", Persistent: true, Members: []string{"bob"}})
	testutil.Must(t, err)
	id := g.ID
	g, err = alice.Wait(ctx, id)
	testutil.Must(t, err)
	if !g.Persistent || g.ExpiresAt != nil || slices.Contains(g.Actions, "renew") || !slices.Contains(g.Actions, "reboot") {
		t.Errorf("unexpected machine %+v", g)
	}
	_, err = alice.Create(ctx, host.Create{Flavor: "builder", Persistent: true})
	l.fails(err, "RESOURCE_EXHAUSTED")
	temporary, err := alice.Create(ctx, host.Create{Flavor: "small"}) // Its limits are different.
	testutil.Must(t, err)
	_, err = alice.Wait(ctx, temporary.ID)
	testutil.Must(t, err)
	_, err = alice.Renew(ctx, id, time.Hour)
	l.fails(err, "FAILED_PRECONDITION")

	enter := func(c *host.Client) {
		t.Helper()
		g, err := c.Get(ctx, id, 0)
		testutil.Must(t, err)
		e, tc, err := c.Runtime(g)
		testutil.Must(t, err)
		r, err := pawaanpu.Dial(ctx, e, pawaanpu.Options{TLS: tc})
		testutil.Must(t, err)
		r.Close()
	}
	enter(alice)
	enter(bob)
	oldCA := g.Access.CA
	disk := filepath.Join(state, "persistent", id, "disk.qcow2")
	inode := func() os.FileInfo { i, err := os.Stat(disk); testutil.Must(t, err); return i }
	first := inode()
	if data, _ := os.ReadFile(disk); strings.Contains(string(data), "base.img") {
		t.Error("the disk depends on the image")
	}

	// The operator doesn't enter and doesn't remove.
	l.fails(bob.Action(ctx, id, "stop"), "PERMISSION_DENIED")
	l.fails(olga.Destroy(ctx, id), "PERMISSION_DENIED")
	l.fails(olga.Action(ctx, id, "start"), "FAILED_PRECONDITION")
	l.fails(root.Action(ctx, id, "pause"), "NOT_AVAILABLE")
	l.fails(olga.Action(ctx, temporary.ID, "reboot"), "NOT_AVAILABLE")
	testutil.Must(t, olga.Action(ctx, id, "reboot"))
	enter(alice)
	if g := l.state(alice, id, host.Running); g.Access.CA == oldCA {
		t.Error("certificates not renewed")
	}
	testutil.Must(t, olga.Action(ctx, id, "stop"))
	l.fails(olga.Action(ctx, id, "stop"), "FAILED_PRECONDITION")
	if g := l.state(olga, id, host.Stopped); g.Access != nil || g.Healthy {
		t.Errorf("unexpected machine %+v", g)
	}
	// It remains stopped after a restart, and the temporary one is removed.
	l.close()
	l.start()
	alice, bob, olga, root = l.client("alice"), l.client("bob"), l.client("olga"), l.client("root")
	l.state(alice, id, host.Stopped)
	if _, err := alice.Get(ctx, temporary.ID, 0); !host.IsNotFound(err) {
		t.Errorf("unexpected error %v", err)
	}
	testutil.Must(t, olga.Action(ctx, id, "start"))
	enter(bob)

	// It starts again with the daemon, also after a daemon killed: neither the
	// state of the flavor nor its image are needed.
	l.close()
	testutil.Must(t, os.WriteFile(filepath.Join(dir, "base.img"), []byte("other"), 0644))
	delete(l.cfg.Flavors, "builder")
	broken := filepath.Join(state, "persistent", "builder-broken")
	testutil.Must(t, os.MkdirAll(broken, 0700))
	testutil.Must(t, os.WriteFile(filepath.Join(broken, "machine.yml"), []byte("id: other"), 0600))
	partial := filepath.Join(state, "persistent", "builder-partial")
	testutil.Must(t, os.MkdirAll(partial, 0700))
	testutil.Must(t, os.WriteFile(filepath.Join(partial, "lock"), nil, 0600))
	l.start()
	alice, bob, olga, root = l.client("alice"), l.client("bob"), l.client("olga"), l.client("root")
	l.state(alice, id, host.Running)
	enter(alice)
	enter(bob)
	if !os.SameFile(first, inode()) {
		t.Error("disk replaced")
	}
	if _, err := os.Stat(broken); err != nil {
		t.Error("files of a machine with an invalid state removed")
	}
	if _, err := os.Stat(partial); err == nil {
		t.Error("files of a machine not completed not removed")
	}

	// Shutdown asked inside the machine, an error of QEMU and a system that
	// doesn't answer.
	testutil.Must(t, os.WriteFile(filepath.Join(dir, "off-mottainai-"+id), nil, 0644))
	l.state(alice, id, host.Stopped)
	testutil.Must(t, alice.Action(ctx, id, "start"))
	l.h.mu.Lock()
	v := l.h.guests[id].machine.vm
	l.h.mu.Unlock()
	pids, _ := os.ReadFile(filepath.Join(dir, "pids"))
	list := strings.Fields(string(pids))
	p := list[len(list)-1]
	kill(t, p)
	<-v.Exited()
	if g := l.state(alice, id, host.Failed); g.Error == "" {
		t.Error("error not reported")
	}
	testutil.Must(t, alice.Share(ctx, id, "carol"))
	testutil.Must(t, olga.Action(ctx, id, "start"))
	testutil.Must(t, os.WriteFile(filepath.Join(dir, "ignore"), nil, 0644))
	start := time.Now()
	testutil.Must(t, olga.Action(ctx, id, "stop"))
	if d := time.Since(start); d < 3*time.Second || !strings.Contains(l.log.String(), "forced after 3s") {
		t.Errorf("unexpected stop after %s", d)
	}
	testutil.Must(t, os.Remove(filepath.Join(dir, "ignore")))
	testutil.Must(t, olga.Action(ctx, id, "start"))
	testutil.Must(t, root.Destroy(ctx, id))
	if _, err := os.Stat(filepath.Dir(disk)); err == nil {
		t.Error("files not removed")
	}
	l.close()
	l.start()
	alice = l.client("alice")
	if _, err := alice.Get(ctx, id, 0); !host.IsNotFound(err) {
		t.Errorf("machine started again after its removal: %v", err)
	}
	want := "vm.created vm.ready vm.rebooting vm.started vm.stopped vm.started vm.stopped vm.started vm.stopped vm.started vm.failed vm.shared " +
		"vm.started vm.stopped vm.started vm.removed"
	got := l.types(alice, id)
	if s := strings.Join(slices.DeleteFunc(got, func(s string) bool { return s == host.VMDenied }), " "); s != want {
		t.Errorf("unexpected events\n%s\n%s", s, want)
	}
	testutil.Machines(t, dir)
}

func TestPersistentConfig(t *testing.T) {
	for _, u := range []string{"*", "delegated:*", "al?ce", ""} {
		m := Manage{Address: "x", Access: []ManageRule{{Users: []string{"alice", u}, Persistent: []string{"*"}}}}
		if err := m.validate(&Hooks{}); err == nil || !strings.Contains(err.Error(), "must be complete") {
			t.Errorf("%q: unexpected error %v", u, err)
		}
	}
	m := Manage{Address: "x", Access: []ManageRule{{Users: []string{"delegated:token:ci"}, Persistent: []string{"*"}}}}
	testutil.Must(t, m.validate(&Hooks{}))
}

func TestDrain(t *testing.T) {
	defer func(a, b time.Duration) { drainIdle, drainSettle = a, b }(drainIdle, drainSettle)
	drainIdle, drainSettle = 2*time.Second, time.Second
	dir, state := testutil.FakeQEMU(t), filepath.Join(t.TempDir(), "vms")
	l := newLab(t, persistentConfig(dir, state))
	ctx := testutil.Context(t)
	alice, olga, bob := l.client("alice"), l.client("olga"), l.client("bob")
	g, err := alice.Create(ctx, host.Create{Flavor: "builder", Persistent: true})
	testutil.Must(t, err)
	id := g.ID
	g, err = alice.Wait(ctx, id)
	testutil.Must(t, err)
	tmp, err := alice.Create(ctx, host.Create{Flavor: "small"})
	testutil.Must(t, err)
	_, err = alice.Wait(ctx, tmp.ID)
	testutil.Must(t, err)

	_, err = bob.Drain(ctx, id, host.DrainOptions{})
	l.fails(err, "NOT_FOUND")
	_, err = alice.Drain(ctx, id, host.DrainOptions{MaxWaitSeconds: 5})
	l.fails(err, "INVALID_ARGUMENT")
	_, err = alice.Drain(ctx, tmp.ID, host.DrainOptions{Reboot: true})
	l.fails(err, "NOT_AVAILABLE")
	if g, err := alice.Drain(ctx, tmp.ID, host.DrainOptions{}); err != nil || g.State != host.Drain {
		t.Errorf("%+v %v", g, err)
	}

	// With a connection open the machine isn't restarted.
	e, tc, err := alice.Runtime(g)
	testutil.Must(t, err)
	r, err := pawaanpu.Dial(ctx, e, pawaanpu.Options{TLS: tc})
	testutil.Must(t, err)
	defer r.Close()
	d, err := olga.Drain(ctx, id, host.DrainOptions{Reboot: true})
	testutil.Must(t, err)
	if d.State != host.DrainReboot || d.Connections == nil || *d.Connections == 0 || time.Until(*d.RebootBefore) < 59*time.Minute {
		t.Errorf("unexpected machine %+v", d)
	}
	time.Sleep(4 * time.Second)
	l.state(alice, id, host.DrainReboot)
	if _, err := r.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{}); err != nil {
		t.Errorf("work in progress interrupted: %v", err)
	}
	ca := g.Access.CA
	r.Close()
	testutil.Eventually(t, "the reboot", func() bool {
		g, err := alice.Get(ctx, id, 0)
		return err == nil && g.State == host.Running && g.Access != nil && g.Access.CA != ca
	})

	// Max time, with a connection.
	g, err = alice.Get(ctx, id, 0)
	testutil.Must(t, err)
	e, tc, err = alice.Runtime(g)
	testutil.Must(t, err)
	r, err = pawaanpu.Dial(ctx, e, pawaanpu.Options{TLS: tc})
	testutil.Must(t, err)
	defer r.Close()
	_, err = alice.Drain(ctx, id, host.DrainOptions{Reboot: true, MaxWaitSeconds: 2})
	testutil.Must(t, err)
	testutil.Eventually(t, "the forced reboot", func() bool {
		n, err := alice.Get(ctx, id, 0)
		return err == nil && n.State == host.Running && n.Access != nil && n.Access.CA != g.Access.CA
	})

	// The simple drain remains also after a restart of the daemon. Its reboot is
	// also that of a drain-reboot.
	_, err = olga.Drain(ctx, id, host.DrainOptions{})
	testutil.Must(t, err)
	l.close()
	l.start()
	alice, olga = l.client("alice"), l.client("olga")
	l.state(alice, id, host.Drain)
	testutil.Must(t, olga.Action(ctx, id, "undrain"))
	testutil.Must(t, olga.Action(ctx, id, "undrain"))
	l.state(alice, id, host.Running)
	_, err = alice.Drain(ctx, id, host.DrainOptions{Reboot: true})
	testutil.Must(t, err)
	l.close()
	l.start()
	alice = l.client("alice")
	l.state(alice, id, host.Running)
	// A stop requested wins over the reboot.
	_, err = alice.Drain(ctx, id, host.DrainOptions{Reboot: true})
	testutil.Must(t, err)
	testutil.Must(t, alice.Action(ctx, id, "stop"))
	time.Sleep(4 * time.Second)
	l.state(alice, id, host.Stopped)
	_, err = alice.Drain(ctx, id, host.DrainOptions{})
	l.fails(err, "FAILED_PRECONDITION")
	for _, s := range []string{"drain: without connections", "drain: max wait reached with"} {
		if !strings.Contains(l.log.String(), s) {
			t.Errorf("%q not found in the log", s)
		}
	}
	l.close()
	testutil.Machines(t, dir)
}

// A temporary machine is registered: if the daemon is killed the next one
// destroys it, also without its flavor, and its owner knows it.
func TestTemporaryLeft(t *testing.T) {
	dir, state := testutil.FakeQEMU(t), filepath.Join(t.TempDir(), "vms")
	l := newLab(t, persistentConfig(dir, state))
	ctx := testutil.Context(t)
	alice := l.client("alice")
	g, err := alice.Create(ctx, host.Create{Flavor: "small", TTLSeconds: 600})
	testutil.Must(t, err)
	_, err = alice.Wait(ctx, g.ID)
	testutil.Must(t, err)
	file := filepath.Join(state, g.ID, "machine.yml")
	read := func() (s machineState) {
		data, err := os.ReadFile(file)
		testutil.Must(t, err)
		testutil.Must(t, yaml.Unmarshal(data, &s))
		return
	}
	before := read()
	_, err = alice.Renew(ctx, g.ID, 2*time.Hour)
	testutil.Must(t, err)
	testutil.Must(t, alice.Share(ctx, g.ID, "bob"))
	after := read()
	if before.Owner != "alice" || before.Expires == nil || !after.Expires.After(before.Expires.Add(time.Hour)) || len(after.Members) != 1 {
		t.Errorf("unexpected states %+v %+v", before, after)
	}
	data, err := os.ReadFile(file)
	testutil.Must(t, err)
	l.close()
	if _, err := os.Stat(filepath.Dir(file)); err == nil {
		t.Error("files not removed by the stop")
	}

	// As after a kill, with the QEMU of a script still running.
	testutil.Must(t, os.MkdirAll(filepath.Dir(file), 0700))
	testutil.Must(t, os.WriteFile(file, data, 0600))
	testutil.Must(t, os.WriteFile(filepath.Join(filepath.Dir(file), "lock"), nil, 0600))
	unknown := filepath.Join(state, "mine")
	testutil.Must(t, os.MkdirAll(unknown, 0700))
	cmd := exec.Command("bash", "-c", "while sleep 0.2; do :; done", "qemu", "-name", "mottainai-"+g.ID, "file="+filepath.Join(filepath.Dir(file), "disk.qcow2"))
	testutil.Must(t, cmd.Start())
	l.cfg.Flavors = nil
	l.start()
	if err := cmd.Wait(); err == nil {
		t.Error("process not terminated")
	}
	if _, err := os.Stat(filepath.Dir(file)); err == nil {
		t.Error("files not removed")
	}
	if _, err := os.Stat(unknown); err != nil {
		t.Error("directory of others removed")
	}
	e, err := l.client("alice").Events(ctx, "", 0)
	testutil.Must(t, err)
	if len(e.Events) == 0 || e.Events[len(e.Events)-1].Type != host.VMRemoved || e.Events[len(e.Events)-1].Reason != "host daemon interrupted" {
		t.Errorf("unexpected events %+v", e.Events)
	}
}
