/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/vm"
	"github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

func flavor(dir string) *Flavor {
	return &Flavor{Type: "qemu", Description: "Test", Labels: map[string]string{"os": "alpine"}, QEMU: &vm.QEMU{Image: filepath.Join(dir, "base.img"),
		Format: "raw", Accel: "tcg", Transport: "tcp", Qemu: filepath.Join(dir, "qemu"), BootTimeout: 10 * time.Second,
		Args: []string{"-chardev", "null,id={name}", "-L", "{dir}/x"}}}
}

func TestFlavors(t *testing.T) {
	dir := testutil.FakeQEMU(t)
	state := filepath.Join(t.TempDir(), "vms")
	var cfg *Config
	h, log, call := managed(t, "true", func(c *Config) {
		cfg = c
		c.Flavors = map[string]*Flavor{"small": flavor(dir), "large": flavor(dir)}
		c.VMs = VMs{StateDir: state, Max: 3, MaxPerUser: 1}
		c.Manage.Access = append(c.Manage.Access, ManageRule{Users: []string{"alice", "bob"}, Flavors: []string{"small"}},
			ManageRule{Users: []string{"olga"}, Guests: []string{"*"}, Actions: []string{"*"}},
			ManageRule{Users: []string{"root"}, Guests: []string{"*"}, Actions: []string{"*", "destroy"}})
	})
	for _, u := range []string{"alice", "bob", "olga", "root", "mallory"} {
		call(u, "GET", "") // Creates the certificate.
	}
	base := filepath.Dir(cfg.Manage.Cert)
	addr, stop, err := h.StartManage()
	testutil.Must(t, err)
	defer stop()
	client := func(user string) *host.Client {
		c, err := pki.ClientTLS(filepath.Join(base, user+".crt"), filepath.Join(base, user+".key"), cfg.Manage.ClientCA, "")
		testutil.Must(t, err)
		ans, err := host.New(addr, c)
		testutil.Must(t, err)
		t.Cleanup(ans.Close)
		return ans
	}
	alice, bob, olga, root := client("alice"), client("bob"), client("olga"), client("root")
	ctx := testutil.Context(t)
	fails := func(err error, code string) {
		t.Helper()
		var e *host.Error
		if !errors.As(err, &e) || e.Code != code {
			t.Errorf("unexpected error %v in place of %s", err, code)
		}
	}
	l, err := alice.Flavors(ctx)
	if err != nil || len(l) != 1 || l[0].Name != "small" || l[0].Type != "qemu" || l[0].CPUs != 2 {
		t.Fatalf("%v %v", l, err)
	}
	if l, err := olga.Flavors(ctx); err != nil || len(l) != 0 {
		t.Errorf("%v %v", l, err)
	}
	_, err = alice.Create(ctx, host.Create{Flavor: "large"})
	fails(err, "NOT_FOUND")
	_, err = olga.Create(ctx, host.Create{Flavor: "small"})
	fails(err, "NOT_FOUND")
	_, err = alice.Create(ctx, host.Create{Flavor: "small", TTLSeconds: 1})
	fails(err, "INVALID_ARGUMENT")

	a, err := alice.Create(ctx, host.Create{Flavor: "small"})
	testutil.Must(t, err)
	if a.State != host.Creating || !a.Owned || a.Access != nil {
		t.Errorf("unexpected machine %+v", a)
	}
	_, err = alice.Create(ctx, host.Create{Flavor: "small"})
	fails(err, "RESOURCE_EXHAUSTED")
	b, err := bob.Create(ctx, host.Create{Flavor: "small"})
	testutil.Must(t, err)
	a, err = alice.Wait(ctx, a.ID)
	testutil.Must(t, err)
	b, err = bob.Wait(ctx, b.ID)
	testutil.Must(t, err)
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	if s := string(args); !strings.Contains(s, "id=mottainai-small-") || strings.Contains(s, "{dir}") {
		t.Errorf("unexpected arguments %s", s)
	}

	// The owner uses the machine through the public listeners.
	e, c, err := alice.Runtime(a)
	testutil.Must(t, err)
	r, err := pawaanpu.Dial(ctx, e, pawaanpu.Options{TLS: c})
	testutil.Must(t, err)
	if n := r.Session().Session.Identity.Name; n != "cert:alice" {
		t.Errorf("unexpected identity %s", n)
	}
	w, err := r.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{})
	if err != nil || w.ID == "" {
		t.Errorf("%v %v", w, err)
	}
	r.Close()
	// Neither the certificate of another machine is accepted.
	other, bc, err := bob.Runtime(b)
	testutil.Must(t, err)
	bc.ServerName, bc.RootCAs = c.ServerName, c.RootCAs
	short, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if r, err := pawaanpu.Dial(short, other, pawaanpu.Options{TLS: bc}); err == nil {
		r.Close()
		t.Error("machine accessible to another user")
	}
	_, err = bob.Get(ctx, a.ID, 0)
	fails(err, "NOT_FOUND")
	fails(bob.Destroy(ctx, a.ID), "NOT_FOUND")
	fails(olga.Destroy(ctx, a.ID), "PERMISSION_DENIED")
	_, err = root.Renew(ctx, a.ID, time.Hour)
	fails(err, "NOT_FOUND")
	fails(alice.Action(ctx, a.ID, "stop"), "NOT_AVAILABLE")
	fails(root.Destroy(ctx, "vm1"), "NOT_AVAILABLE")
	if g, err := olga.Get(ctx, a.ID, 0); err != nil || g.Access != nil || g.Owned || g.Owner != "alice" || strings.Join(g.Actions, " ") != "drain undrain" {
		t.Errorf("%+v %v", g, err)
	}
	g, err := alice.Renew(ctx, a.ID, 2*time.Hour)
	if err != nil || time.Until(*g.ExpiresAt) < 119*time.Minute {
		t.Errorf("%+v %v", g, err)
	}
	h.Check(ctx)
	if g, _ := alice.Get(ctx, a.ID, 0); !g.Healthy {
		t.Error("machine not healthy")
	}
	testutil.Must(t, alice.Destroy(ctx, a.ID))
	if _, err := alice.Get(ctx, a.ID, 0); !host.IsNotFound(err) {
		t.Errorf("unexpected error %v", err)
	}
	testutil.Must(t, root.Destroy(ctx, b.ID))
	if d, _ := filepath.Glob(filepath.Join(state, "*")); len(d) != 0 {
		t.Errorf("files not removed: %v", d)
	}
	if n := testutil.Machines(t, dir); n != 2 {
		t.Errorf("unexpected machines %d", n)
	}

	// Expiration, end of the machine and stop of the daemon.
	expired, err := alice.Create(ctx, host.Create{Flavor: "small"})
	testutil.Must(t, err)
	stopped, err := bob.Create(ctx, host.Create{Flavor: "small"})
	testutil.Must(t, err)
	_, err = alice.Wait(ctx, expired.ID)
	testutil.Must(t, err)
	_, err = bob.Wait(ctx, stopped.ID)
	testutil.Must(t, err)
	h.mu.Lock()
	h.guests[expired.ID].machine.expires = time.Now()
	h.mu.Unlock()
	testutil.Eventually(t, "the expiration", func() bool { _, err := alice.Get(ctx, expired.ID, 0); return host.IsNotFound(err) })
	testutil.Must(t, os.WriteFile(filepath.Join(dir, "before"), []byte("echo 'private detail'; exit 1\n"), 0644))
	bad, err := alice.Create(ctx, host.Create{Flavor: "small"})
	testutil.Must(t, err)
	_, err = alice.Wait(ctx, bad.ID)
	fails(err, "VM_FAILED")
	if strings.Contains(err.Error(), "private") || !strings.Contains(log.String(), "private detail") {
		t.Errorf("unexpected error %v", err)
	}
	testutil.Must(t, os.WriteFile(filepath.Join(dir, "before"), []byte("exec sleep 60\n"), 0644))
	slow, err := alice.Create(ctx, host.Create{Flavor: "small"}) // The failed one isn't counted.
	testutil.Must(t, err)
	_ = slow
	stop()
	h.Close()
	if n := testutil.Machines(t, dir); n < 5 {
		t.Errorf("unexpected machines %d", n)
	}
	if d, _ := filepath.Glob(filepath.Join(state, "*")); len(d) != 0 {
		t.Errorf("files not removed: %v", d)
	}
	for _, s := range []string{`"reason":"expired"`, `"reason":"host daemon stopped"`, `"reason":"destroyed by root"`, `"action":"create"`} {
		if !strings.Contains(log.String(), s) {
			t.Errorf("%s not found in the log", s)
		}
	}
}

// The owner is a name, also with more keys. The members have their identity.
func TestShare(t *testing.T) {
	dir := testutil.FakeQEMU(t)
	var cfg *Config
	h, log, call := managed(t, "true", func(c *Config) {
		cfg = c
		c.Flavors = map[string]*Flavor{"small": flavor(dir)}
		c.VMs = VMs{StateDir: filepath.Join(t.TempDir(), "vms")}
		c.Manage.Access = []ManageRule{{Users: []string{"alice"}, Flavors: []string{"small"}}}
	})
	addr, stop, err := h.StartManage()
	testutil.Must(t, err)
	defer stop()
	base := filepath.Dir(cfg.Manage.Cert)
	client := func(user string) *host.Client {
		call(user, "GET", "")
		c, err := pki.ClientTLS(filepath.Join(base, user+".crt"), filepath.Join(base, user+".key"), cfg.Manage.ClientCA, "")
		testutil.Must(t, err)
		ans, err := host.New(addr, c)
		testutil.Must(t, err)
		return ans
	}
	ctx := testutil.Context(t)
	_, bob, carol := client("alice"), client("bob"), client("carol")
	testutil.Must(t, os.Rename(filepath.Join(base, "alice.crt"), filepath.Join(base, "old.crt")))
	testutil.Must(t, os.Rename(filepath.Join(base, "alice.key"), filepath.Join(base, "old.key")))
	laptop := client("alice") // Another key.
	c, err := pki.ClientTLS(filepath.Join(base, "old.crt"), filepath.Join(base, "old.key"), cfg.Manage.ClientCA, "")
	testutil.Must(t, err)
	alice, err := host.New(addr, c)
	testutil.Must(t, err)

	fails := func(err error, code string) {
		t.Helper()
		var e *host.Error
		if !errors.As(err, &e) || e.Code != code {
			t.Errorf("unexpected error %v in place of %s", err, code)
		}
	}
	for _, m := range [][]string{{"alice"}, {""}, {"delegated:alice"}, {"bob", "delegated:bob"}, {"a\nb"}} {
		_, err := alice.Create(ctx, host.Create{Flavor: "small", Members: m})
		fails(err, "INVALID_ARGUMENT")
	}
	g, err := alice.Create(ctx, host.Create{Flavor: "small", Members: []string{"bob"}})
	testutil.Must(t, err)
	id := g.ID
	_, err = alice.Wait(ctx, id)
	testutil.Must(t, err)
	enter := func(c *host.Client, name string) *pawaanpu.Client {
		t.Helper()
		g, err := c.Get(ctx, id, 0)
		testutil.Must(t, err)
		e, tc, err := c.Runtime(g)
		testutil.Must(t, err)
		if x, _ := x509.ParseCertificate(tc.Certificates[0].Certificate[0]); (time.Until(x.NotAfter) <= time.Hour) != g.Shared {
			t.Errorf("%s: unexpected expiration %s", name, x.NotAfter)
		}
		r, err := pawaanpu.Dial(ctx, e, pawaanpu.Options{TLS: tc})
		testutil.Must(t, err)
		t.Cleanup(func() { r.Close() })
		if n := r.Session().Session.Identity.Name; n != "cert:"+name {
			t.Errorf("unexpected identity %s", n)
		}
		return r
	}
	w, err := enter(alice, "alice").Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{})
	testutil.Must(t, err)
	if _, err := enter(laptop, "alice").Workspaces.Get(ctx, w.ID); err != nil {
		t.Errorf("the other key of the owner: %v", err)
	}
	if _, err := enter(bob, "bob").Workspaces.Get(ctx, w.ID); !pawaanpu.IsNotFound(err) {
		t.Errorf("workspace of the owner accessible: %v", err)
	}
	if g, _ := bob.Get(ctx, id, 0); g.Owned || !g.Shared || len(g.Actions) != 0 || g.Owner != "alice" || len(g.Members) != 1 {
		t.Errorf("unexpected machine %+v", g)
	}
	fails(bob.Share(ctx, id, "carol"), "PERMISSION_DENIED")
	fails(bob.Destroy(ctx, id), "PERMISSION_DENIED")
	_, err = bob.Renew(ctx, id, 0)
	fails(err, "PERMISSION_DENIED")
	_, err = carol.Get(ctx, id, 0)
	fails(err, "NOT_FOUND")
	fails(carol.Share(ctx, id, "carol"), "NOT_FOUND")
	testutil.Must(t, alice.Share(ctx, id, "carol"))
	testutil.Must(t, alice.Share(ctx, id, "carol"))
	enter(carol, "carol")
	testutil.Must(t, alice.Unshare(ctx, id, "bob"))
	fails(alice.Unshare(ctx, id, "bob"), "NOT_FOUND")
	_, err = bob.Get(ctx, id, 0)
	fails(err, "NOT_FOUND")
	testutil.Must(t, laptop.Destroy(ctx, id))
	if !regexp.MustCompile(`"action":"unshare","status":200,"error_code":"","duration_ms":\d+,"member":"bob"`).MatchString(log.String()) {
		t.Error("audit of the member not found")
	}
	testutil.Machines(t, dir)
}

// With enabled false the host has only the hooks, also without QEMU.
func TestVMsDisabled(t *testing.T) {
	off := false
	state := filepath.Join(t.TempDir(), "vms")
	_, _, call := managed(t, "true", func(c *Config) {
		c.Flavors = map[string]*Flavor{"small": {Type: "qemu", QEMU: &vm.QEMU{Image: "/not/found"}}}
		c.VMs = VMs{Enabled: &off, StateDir: state}
		c.Manage.Access = append(c.Manage.Access, ManageRule{Users: []string{"alice"}, Flavors: []string{"*"}})
	})
	for _, x := range []struct {
		method, path string
		status       int
	}{{"POST", "", 501}, {"DELETE", "/vm1", 501}, {"POST", "/vm1/start", 200}, {"GET", "", 200}} {
		if s, b := call("alice", x.method, x.path); s != x.status || s == 501 && !strings.Contains(b, "aren't enabled") {
			t.Errorf("%s %s: unexpected answer %d %s", x.method, x.path, s, b)
		}
	}
	if _, err := os.Stat(state); err == nil {
		t.Error("directory of the machines created")
	}
}

func TestFlavorConfig(t *testing.T) {
	dir := testutil.FakeQEMU(t)
	for name, x := range map[string]struct {
		set func(*Config)
		err string
	}{
		"valid":    {func(*Config) {}, ""},
		"type":     {func(c *Config) { c.Flavors["a"].Type = "libvirt" }, "only qemu"},
		"no type":  {func(c *Config) { c.Flavors["a"].Type = "" }, "type is mandatory"},
		"section":  {func(c *Config) { c.Flavors["a"].QEMU = nil }, "section qemu"},
		"image":    {func(c *Config) { c.Flavors["a"].QEMU.Image = "/not/found" }, "no such file"},
		"binary":   {func(c *Config) { c.Flavors["a"].QEMU.Qemu = "qemu-missing" }, "not found"},
		"name":     {func(c *Config) { c.Flavors["A_b"] = c.Flavors["a"] }, "invalid name"},
		"ttl":      {func(c *Config) { c.VMs.TTL = 9 * time.Hour }, "max_ttl"},
		"manage":   {func(c *Config) { c.Manage.Address = "" }, "manage.address"},
		"relative": {func(c *Config) { c.VMs.StateDir = "vms" }, "absolute"},
	} {
		c := &Config{Flavors: map[string]*Flavor{"a": flavor(dir)}, Manage: Manage{Address: "x"}}
		x.set(c)
		err := c.validateFlavors()
		if x.err == "" && err != nil || x.err != "" && (err == nil || !strings.Contains(err.Error(), x.err)) {
			t.Errorf("%s: unexpected error %v", name, err)
		}
	}
}
