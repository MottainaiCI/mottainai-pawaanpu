/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/duration"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/vm"
	"github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"
)

func flavor(dir string) *Flavor {
	return &Flavor{Type: "qemu", Description: "Test", Labels: map[string]string{"os": "alpine"}, QEMU: &vm.QEMU{Image: vm.Image{Path: filepath.Join(dir, "base.img")},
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

	// The information of the system, for who sees the machine.
	for user, c := range map[string]*host.Client{"alice": alice, "olga": olga} {
		l, err := c.List(ctx)
		testutil.Must(t, err)
		i := slices.IndexFunc(l, func(g host.Guest) bool { return g.ID == a.ID })
		if i < 0 || l[i].System == nil || l[i].System.CPUs != uint32(runtime.NumCPU()) || l[i].System.DiskTotal == 0 {
			t.Errorf("unexpected list of %s: %+v", user, l)
		}
	}
	h.mu.Lock()
	if s := h.guests[b.ID].machine.system; s.declared == nil { // Read for olga.
		t.Error("information of the other machine not read")
	}
	h.guests[a.ID].machine.system.vm = nil // As after a restart.
	h.mu.Unlock()
	if g, err := alice.Get(ctx, a.ID, 0); err != nil || g.System != nil {
		t.Errorf("information of a previous start: %+v %v", g, err)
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
		c.Public.MaxConnections, c.Public.MaxConnectionsPerRuntime = 100, 100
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
	type entry struct {
		e pawaanpu.Endpoint
		c *tls.Config
	}
	access := func(c *host.Client) entry {
		g, err := c.Get(ctx, id, 0)
		testutil.Must(t, err)
		e, tc, err := c.Runtime(g)
		testutil.Must(t, err)
		return entry{e, tc}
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
	// The removal ends what is open, with a command that would continue alone, and
	// refuses the certificate saved. The owner notices nothing.
	owner, member, saved := enter(alice, "alice"), enter(bob, "bob"), access(bob)
	mw, err := member.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{})
	testutil.Must(t, err)
	e, err := member.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: mw.ID, Command: []string{"sleep", "60"}, SessionPolicy: controlpb.SessionPolicy_SESSION_POLICY_KEEP})
	testutil.Must(t, err)
	session := owner.Session().Session.Id
	start := time.Now()
	testutil.Must(t, alice.Unshare(ctx, id, "bob"))
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("slow removal: %s", d)
	}
	if _, err := member.Workspaces.List(ctx); status.Code(err) != codes.Unauthenticated {
		t.Errorf("the connection of a removed member still works: %v", err)
	}
	if _, err := pawaanpu.Dial(ctx, saved.e, pawaanpu.Options{TLS: saved.c}); err == nil {
		t.Error("the certificate of a removed member still works")
	}
	if _, err := owner.Workspaces.Get(ctx, w.ID); err != nil || owner.Session().Session.Id != session {
		t.Errorf("the owner was disconnected: %v", err)
	}
	enter(carol, "carol")
	if !regexp.MustCompile(`"msg":"access revoked".*"user":"bob".*"executions":1`).MatchString(log.String()) {
		t.Errorf("execution %s not cancelled: %s", e.ID, log.String())
	}
	testutil.Must(t, alice.Share(ctx, id, "bob")) // With a new certificate he enters again.
	enter(bob, "bob")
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
		c.Flavors = map[string]*Flavor{"small": {Type: "qemu", QEMU: &vm.QEMU{Image: vm.Image{Path: "/not/found"}}}}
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
		"valid":   {func(*Config) {}, ""},
		"type":    {func(c *Config) { c.Flavors["a"].Type = "libvirt" }, "only qemu"},
		"no type": {func(c *Config) { c.Flavors["a"].Type = "" }, "type is mandatory"},
		"section": {func(c *Config) { c.Flavors["a"].QEMU = nil }, "section qemu"},
		"image":   {func(c *Config) { c.Flavors["a"].QEMU.Image = vm.Image{Path: "/not/found"} }, "no such file"},
		"binary":  {func(c *Config) { c.Flavors["a"].QEMU.Qemu = "qemu-missing" }, "not found"},
		"name":    {func(c *Config) { c.Flavors["A_b"] = c.Flavors["a"] }, "invalid name"},
		"ttl":     {func(c *Config) { c.VMs.TTL = duration.Duration(9 * time.Hour) }, "max_ttl (8h)"},
		"long": {func(c *Config) {
			if err := yaml.Unmarshal([]byte("{ttl: 1d12h, max_ttl: 400d, member_validity: 90d}"), &c.VMs); err != nil {
				t.Error(err)
			}
		}, ""},
		"ca":     {func(c *Config) { c.VMs.CAValidity = duration.Duration(time.Hour) }, "ca_validity (1h) must be at least max_ttl (8h)"},
		"member": {func(c *Config) { c.VMs.MemberValidity = duration.Duration(time.Second) }, "member_validity"},
		"manage": {func(c *Config) { c.Manage.Address = "" }, "manage.address"},
		"remote": {func(c *Config) { c.Flavors["a"].QEMU.Image = remoteImage("x", "https://x/a", "") }, ""},
		"conflict": {func(c *Config) {
			c.Flavors["b"] = flavor(dir)
			c.Flavors["a"].QEMU.Image, c.Flavors["b"].QEMU.Image = remoteImage("x", "https://x/a", "1"), remoteImage("x", "https://x/a", "2")
		}, "different checksums"},
		"hook": {func(c *Config) {
			c.Flavors["a"].QEMU.Setup = &vm.Setup{Hooks: []vm.Hook{{Use: vm.HookDaemon, Source: "/not/found"}}}
		}, "no such file"},
		"firmware": {func(c *Config) { c.Flavors["a"].QEMU.Firmware = "/not/found" }, "no such file"},
		"images":   {func(c *Config) { c.VMs.ImagesDir = "images" }, "absolute"},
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

func remoteImage(name, url, data string) vm.Image {
	h := sha256.Sum256([]byte(data))
	return vm.Image{Name: name, URL: url, SHA256: hex.EncodeToString(h[:])}
}

// The images are downloaded before the requests of the machines.
func TestRemoteImage(t *testing.T) {
	defer func(d time.Duration) { retryImages = d }(retryImages)
	retryImages = 200 * time.Millisecond
	dir := testutil.FakeQEMU(t)
	data, requests, broken, wait := string(make([]byte, 1<<20)), atomic.Int32{}, atomic.Bool{}, make(chan struct{})
	broken.Store(true)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" && broken.Load() {
			http.Error(w, "", http.StatusBadGateway)
			return
		}
		<-wait
		requests.Add(1)
		w.Write([]byte(data))
	}))
	defer s.Close()
	state := filepath.Join(t.TempDir(), "vms")
	set := func(c *Config) {
		small, other := flavor(dir), flavor(dir)
		small.QEMU.Image, other.QEMU.Image = remoteImage("a", s.URL, data), remoteImage("b", s.URL+"/broken", data)
		c.Flavors = map[string]*Flavor{"local": flavor(dir), "other": other, "small": small}
		c.VMs = VMs{StateDir: state}
		c.Manage.Access = append(c.Manage.Access, ManageRule{Users: []string{"alice"}, Flavors: []string{"*"}, Persistent: []string{"*"}})
	}
	h, _, _ := managed(t, "true", set)
	states := func(h *Host) string {
		ans := []string{}
		for _, f := range h.flavors("alice") {
			ans = append(ans, f.State)
		}
		return strings.Join(ans, " ")
	}
	expect := func(h *Host, e string) {
		t.Helper()
		for range 100 {
			if states(h) == e {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("unexpected states %s in place of %s", states(h), e)
	}
	create := func(h *Host, name string, persistent bool, e string) {
		t.Helper()
		id, err := h.createVM("alice", host.Create{Flavor: name, Persistent: persistent})
		if e != "" {
			var a *apiError
			if !errors.As(err, &a) || a.Code != "FLAVOR_NOT_READY" || !strings.Contains(a.Message, e) {
				t.Errorf("unexpected error %v", err)
			}
			return
		}
		testutil.Must(t, err)
		h.mu.Lock()
		g := h.guests[id]
		h.mu.Unlock()
		<-g.machine.ready
		if h.mu.Lock(); g.State != host.Running {
			t.Errorf("%s: unexpected state %s", id, g.State)
		}
		h.mu.Unlock()
	}
	expect(h, "ready failed preparing")
	create(h, "local", false, "")
	create(h, "small", false, "is being prepared")
	create(h, "other", false, "isn't available")
	broken.Store(false)
	close(wait)
	expect(h, "ready ready ready")
	create(h, "small", false, "")
	create(h, "small", true, "")
	h.Close()
	testutil.Machines(t, dir)

	// At the next start they are immediately available.
	h, _, _ = managed(t, "true", set)
	if s := states(h); s != "ready ready ready" || requests.Load() != 2 {
		t.Errorf("unexpected states %s after %d downloads", s, requests.Load())
	}
	h.Close()
}

func TestPrepare(t *testing.T) {
	dir := testutil.FakeQEMU(t)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("disk")) }))
	defer s.Close()
	file := filepath.Join(t.TempDir(), "hostd.yml")
	for name, x := range map[string]struct{ data, err string }{"valid": {"disk", ""}, "wrong": {"other", "flavor small: image a: wrong checksum"}} {
		i := remoteImage("a", s.URL, x.data)
		testutil.Must(t, os.WriteFile(file, []byte("manage: {address: '127.0.0.1:0'}\nvms: {state_dir: "+filepath.Join(t.TempDir(), "vms")+
			"}\nflavors: {small: {type: qemu, qemu: {format: raw, qemu: "+dir+"/qemu, image: {name: a, url: '"+i.URL+"', sha256: "+i.SHA256+"}}}}\n"), 0600))
		err := Prepare(context.Background(), file, slog.New(slog.DiscardHandler))
		if x.err == "" && err != nil || x.err != "" && (err == nil || !strings.Contains(err.Error(), x.err)) {
			t.Errorf("%s: unexpected error %v", name, err)
		}
	}
}
