/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package profiles

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/isolation"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/workspace"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

type fakeWorkspaces struct {
	mu      sync.Mutex
	all     map[string]*workspace.Isolated
	retired []string
}

func (f *fakeWorkspaces) add(id string, p string, s *Store) *workspace.Isolated {
	_, def, release, err := s.Acquire(p)
	if err != nil {
		panic(err)
	}
	defer release()
	w := &workspace.Isolated{ID: id, Owner: "bob", Created: time.Now(), Active: true, LastUsed: time.Now(),
		Spec: &isolation.Spec{Profile: p, Definition: def, Rootfs: s.entries[p].profile.Rootfs}}
	f.mu.Lock()
	f.all[id] = w
	f.mu.Unlock()
	return w
}

func (f *fakeWorkspaces) Isolated() (ans []workspace.Isolated) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, w := range f.all {
		ans = append(ans, *w)
	}
	return ans
}

func (f *fakeWorkspaces) Retire(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.retired = append(f.retired, id)
}

func (f *fakeWorkspaces) Remove(id, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.all[id].Busy && !slices.Contains(f.retired, id) {
		return errs.Precondition("busy")
	}
	delete(f.all, id)
	return nil
}

type fixture struct {
	*Store
	t   *testing.T
	dir string
	ws  *fakeWorkspaces
}

const testConfig = `
isolation_management: true
execution: {cgroup_parent: /sys/fs/cgroup/p}
isolation_profiles: {base: {network: host, read_only: [/srv/tools]}, other: {mode: workspace}}
transports: {unix: {access: {isolation: file, isolation_allowed: [team]}}}
`

const fileProfile = `# Managed by the team
network: proxy   # Only the mirrors
proxy:
  allow: [a.org, b.org]
  # A local registry
  allow_private: ["registry.lan:5000"]

limits: {memory: 2GiB}
`

func open(t *testing.T, dir string, ws *fakeWorkspaces) *fixture {
	t.Helper()
	conf := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(conf, []byte(testConfig+"isolation_profiles_dir: "+dir+"/profiles\nagent: {state_dir: "+dir+"/state}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := config.New(nil)
	if err := c.Load(conf); err != nil {
		t.Fatal(err)
	}
	log := logrus.New()
	log.SetOutput(io.Discard)
	s, err := New(c, log, events.NewManager("run", 64), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Bind(ws, func(context.Context, string) error { return nil })
	return &fixture{s, t, dir, ws}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"profiles", "state"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "profiles/file.yml"), []byte(fileProfile), 0640); err != nil {
		t.Fatal(err)
	}
	return open(t, dir, &fakeWorkspaces{all: map[string]*workspace.Isolated{}})
}

func (f *fixture) read(name string) string {
	data, err := os.ReadFile(f.path(name))
	if err != nil {
		f.t.Helper()
		f.t.Fatal(err)
	}
	return string(data)
}

func (f *fixture) write(name, data string) {
	f.t.Helper()
	if err := os.WriteFile(f.path(name), []byte(data), 0644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) expect(err error, code codes.Code, text string) {
	f.t.Helper()
	if status.Code(err) != code || err != nil && !strings.Contains(err.Error(), text) {
		f.t.Errorf("unexpected error %v instead of %s %q", err, code, text)
	}
}

func (f *fixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func change(c *controlpb.ProfileChange, name string) Operation {
	return Operation{Name: name, Change: c}
}

func TestUpdateFile(t *testing.T) {
	f := newFixture(t)
	f.must(f.Apply("alice", change(&controlpb.ProfileChange{Memory: proto.Uint64(4 << 30), Pids: proto.Uint32(100),
		ProxyAllow: &controlpb.HostList{Hosts: []string{"c.org"}}}, "file")))
	want := `# Managed by the team
network: proxy # Only the mirrors
proxy:
  allow:
    - c.org
  # A local registry
  allow_private: ["registry.lan:5000"]
limits: {memory: 4GiB, pids: 100}
`
	if got := f.read("file"); got != want {
		t.Errorf("unexpected file:\n%s", got)
	}
	if i, _ := os.Stat(f.path("file")); i.Mode() != 0640 {
		t.Errorf("unexpected mode %s", i.Mode())
	}
	f.must(f.Apply("alice", change(&controlpb.ProfileChange{Network: proto.String("none"), Memory: proto.Uint64(0), Pids: proto.Uint32(0)}, "file")))
	if got := f.read("file"); strings.Contains(got, "proxy") || strings.Contains(got, "limits") {
		t.Errorf("unexpected file:\n%s", got)
	}
	p, err := f.Info("file", true)
	if err != nil || p.Network != "none" || p.Memory != 0 || p.File == "" || p.Configured || !p.Assigned || !p.Allowed {
		t.Errorf("unexpected profile %v %v", p, err)
	}

	for _, x := range []struct {
		c    *controlpb.ProfileChange
		code codes.Code
		text string
	}{
		{nil, codes.InvalidArgument, "no changes"},
		{&controlpb.ProfileChange{Network: proto.String("host")}, codes.InvalidArgument, "only on the file"},
		{&controlpb.ProfileChange{Network: proto.String("netns:x")}, codes.InvalidArgument, "only on the file"},
		{&controlpb.ProfileChange{Network: proto.String("proxy")}, codes.InvalidArgument, "hosts are mandatory"},
		{&controlpb.ProfileChange{Root: proto.Bool(true)}, codes.InvalidArgument, "require a rootfs"},
		{&controlpb.ProfileChange{Pids: proto.Uint32(1)}, codes.InvalidArgument, "at least 32"},
	} {
		f.expect(f.Apply("alice", change(x.c, "file")), x.code, x.text)
	}
	f.expect(f.Apply("alice", change(nil, "missing")), codes.NotFound, "missing")

	// A change by hand isn't lost.
	f.write("file", "network: none\nlimits: {pids: 99}\n")
	f.expect(f.Apply("alice", change(&controlpb.ProfileChange{Memory: proto.Uint64(1 << 30)}, "file")), codes.FailedPrecondition, "modified outside")
	r, err := f.Reload("root")
	if err != nil || !slices.Equal(r.Updated, []string{"file"}) || len(r.Errors) > 0 {
		t.Fatalf("unexpected result %v %v", r, err)
	}
	f.must(f.Apply("alice", change(&controlpb.ProfileChange{Memory: proto.Uint64(1 << 30)}, "file")))
	if got := f.read("file"); got != "network: none\nlimits: {pids: 99, memory: 1GiB}\n" {
		t.Errorf("unexpected file:\n%s", got)
	}
	f.write("file", "x: &l {memory: 1GiB}\n")
	if r, err = f.Reload("root"); err != nil || len(r.Errors) != 1 {
		t.Fatalf("unexpected result %v %v", r, err)
	}
	if p, _ := f.Info("file", true); p.Pids != 99 {
		t.Error("the previous profile isn't active")
	}
}

func TestConfiguredProfile(t *testing.T) {
	f := newFixture(t)
	f.must(f.Apply("alice", change(&controlpb.ProfileChange{Pids: proto.Uint32(64)}, "base")))
	got := f.read("base")
	if !strings.Contains(got, "replaces the definition of the configuration") || !strings.Contains(got, "network: host") || !strings.Contains(got, "- /srv/tools") {
		t.Errorf("unexpected file:\n%s", got)
	}
	_, err := f.Remove("alice", "base", nil)
	f.expect(err, codes.FailedPrecondition, "can be modified but not removed")
	f = open(t, f.dir, f.ws) // Restart.
	if p, _ := f.Info("base", true); p.Pids != 64 || !p.Configured {
		t.Errorf("unexpected profile %v", p)
	}
	f.must(os.Remove(f.path("base")))
	if r, err := f.Reload("root"); err != nil || !slices.Equal(r.Updated, []string{"base"}) {
		t.Errorf("unexpected result %v %v", r, err)
	}
	if p, _ := f.Info("base", true); p.Pids != 0 || p.File != "" {
		t.Errorf("unexpected profile %v", p)
	}
	f.must(os.Remove(f.path("file")))
	if r, err := f.Reload("root"); err != nil || len(r.Errors) != 1 || !strings.Contains(r.Errors[0], "default of some clients") {
		t.Errorf("unexpected result %v %v", r, err)
	}
	// A link is of another program.
	f.must(os.WriteFile(filepath.Join(f.dir, "x"), []byte("network: none\n"), 0644))
	f.must(os.Symlink(filepath.Join(f.dir, "x"), f.path("link")))
	if r, err := f.Reload("root"); err != nil || !slices.Equal(r.Created, []string{"link"}) {
		t.Errorf("unexpected result %v %v", r, err)
	}
	f.expect(f.Apply("alice", change(&controlpb.ProfileChange{Pids: proto.Uint32(64)}, "link")), codes.FailedPrecondition, "is a link")
}

func TestCreateRemove(t *testing.T) {
	f := newFixture(t)
	create := func(name, from string) error {
		return f.Apply("alice", Operation{Create: true, Name: name, From: from})
	}
	// The access to the machine can't be copied, also with another network.
	f.expect(create("team", "file"), codes.FailedPrecondition, "allow_private can be defined only")
	f.expect(create("team", "base"), codes.FailedPrecondition, "network: host, read_only can be defined only")
	f.expect(f.Apply("alice", Operation{Create: true, Name: "team", From: "base",
		Change: &controlpb.ProfileChange{Network: proto.String("none")}}), codes.FailedPrecondition, "copied: read_only")
	f.write("plain", "{network: proxy, proxy: {allow: [a.org]}, limits: {memory: 2GiB}}\n")
	if _, err := f.Reload("alice"); err != nil {
		t.Fatal(err)
	}
	f.must(create("team", "plain"))
	if p, _ := f.Info("team", true); p.Network != "proxy" || !p.Allowed || p.Assigned || p.ProxyAllow[0] != "a.org" || p.Memory != 2<<30 {
		t.Errorf("unexpected profile %v", p)
	}
	f.expect(create("team", ""), codes.AlreadyExists, "team")
	f.expect(create("x", "missing"), codes.NotFound, "missing")
	f.expect(create("../x", ""), codes.InvalidArgument, "invalid name")
	f.write("hand", "{}")
	f.expect(create("hand", ""), codes.FailedPrecondition, "modified outside")

	w := f.ws.add("ws1", "team", f.Store)
	_, err := f.Remove("alice", "team", nil)
	f.expect(err, codes.FailedPrecondition, "has 1 workspaces")
	_, err = f.Remove("alice", "file", nil)
	f.expect(err, codes.FailedPrecondition, "default of some clients")

	// The removal waits for the workspaces, also after a restart.
	f.ws.mu.Lock()
	w.Busy = true
	f.ws.mu.Unlock()
	removed, err := f.Remove("alice", "team", &controlpb.CleanOptions{Idle: durationpb.New(0)})
	if removed || err != nil {
		t.Errorf("unexpected result %v %v", removed, err)
	}
	f = open(t, f.dir, f.ws)
	f.clean(t.Context())
	if p, _ := f.Info("team", true); p.GetState() != controlpb.ProfileState_PROFILE_STATE_REMOVING || p.BusyWorkspaces != 1 {
		t.Errorf("unexpected profile %v", p)
	}
	_, _, _, err = f.Acquire("team")
	f.expect(err, codes.FailedPrecondition, "being removed")
	f.expect(f.Apply("alice", change(&controlpb.ProfileChange{Pids: proto.Uint32(64)}, "team")), codes.FailedPrecondition, "being removed")
	f.must(f.Undrain("alice", "team"))
	if _, err := f.Remove("alice", "team", &controlpb.CleanOptions{Idle: durationpb.New(0)}); err != nil {
		t.Error(err)
	}
	f.ws.mu.Lock()
	w.Busy = false
	f.ws.mu.Unlock()
	f.clean(t.Context())
	if _, err := os.Stat(f.path("team")); !os.IsNotExist(err) || len(f.ws.all) > 0 || slices.Contains(f.Names(), "team") {
		t.Errorf("profile not removed: %v", err)
	}
	f.must(create("team", ""))
	if p, _ := f.Info("team", false); p.GetState() != controlpb.ProfileState_PROFILE_STATE_AVAILABLE {
		t.Errorf("unexpected state %v", p)
	}
	if removed, err := f.Remove("alice", "team", nil); !removed || err != nil {
		t.Errorf("unexpected result %v %v", removed, err)
	}
}

func TestDrain(t *testing.T) {
	f := newFixture(t)
	old, busy := f.ws.add("old", "other", f.Store), f.ws.add("busy", "other", f.Store)
	busy.Busy = true
	f.must(f.Drain("alice", "other", nil))
	_, _, _, err := f.Acquire("other")
	f.expect(err, codes.FailedPrecondition, "in drain")
	f.clean(t.Context())
	if len(f.ws.all) != 2 {
		t.Error("a simple drain removed the workspaces")
	}
	f = open(t, f.dir, f.ws)
	if _, _, _, err = f.Acquire("other"); err == nil {
		t.Error("the drain is lost after a restart")
	}
	f.must(f.Drain("alice", "other", &controlpb.CleanOptions{Idle: durationpb.New(time.Minute)}))
	f.clean(t.Context())
	if len(f.ws.all) != 2 {
		t.Error("workspaces removed before their time")
	}
	old.LastUsed = time.Now().Add(-2 * time.Minute)
	f.clean(t.Context())
	if f.ws.all["old"] != nil || f.ws.all["busy"] == nil {
		t.Error("unexpected workspaces")
	}
	f.must(f.Drain("alice", "other", &controlpb.CleanOptions{MaxWait: durationpb.New(0)}))
	f.clean(t.Context())
	if p, _ := f.Info("other", true); len(f.ws.all) != 0 || p.State != controlpb.ProfileState_PROFILE_STATE_DRAIN || p.Cleaning != nil {
		t.Errorf("unexpected state %v", p)
	}
	f.must(f.Undrain("alice", "other"))
	f.expect(f.Drain("alice", "other", &controlpb.CleanOptions{MaxWait: durationpb.New(100 * 24 * time.Hour)}), codes.InvalidArgument, "max")

	// Only the workspaces before the update.
	f.ws.add("a", "other", f.Store)
	op := change(&controlpb.ProfileChange{Pids: proto.Uint32(64)}, "other")
	op.Clean = &controlpb.CleanOptions{Idle: durationpb.New(0)}
	f.must(f.Apply("alice", op))
	f.ws.add("b", "other", f.Store)
	if p, _ := f.Info("other", true); p.Workspaces != 2 || p.PreviousWorkspaces != 1 || !p.Cleaning.GetPreviousOnly() || p.State != controlpb.ProfileState_PROFILE_STATE_AVAILABLE {
		t.Errorf("unexpected profile %v", p)
	}
	f.clean(t.Context())
	if p, _ := f.Info("other", true); f.ws.all["a"] != nil || f.ws.all["b"] == nil || p.Cleaning != nil {
		t.Errorf("unexpected workspaces: %v", p)
	}
}

func TestDisabled(t *testing.T) {
	f := newFixture(t)
	f.cfg.IsolationManagement = false
	_, err := f.Remove("alice", "other", nil)
	_, perr := f.Prepare("alice", change(nil, "other"))
	for _, err := range []error{err, perr, f.Apply("alice", change(nil, "other")), f.Drain("alice", "other", nil), f.Undrain("alice", "other")} {
		f.expect(err, codes.FailedPrecondition, "isolation_management")
	}
	if _, err := f.Reload("root"); err != nil {
		t.Error(err)
	}
}

func TestCollect(t *testing.T) {
	f := newFixture(t)
	hash := func(c string) string { return strings.Repeat(c, hashLength) }
	mk := func(p string) string {
		d := filepath.Join(f.rootfs, p)
		f.must(os.MkdirAll(d, 0755))
		return d
	}
	current, used, unused := mk("team/"+hash("a")), mk("team/"+hash("b")), mk("team/"+hash("c"))
	hand, removed := mk("hand/debian"), mk("gone/"+hash("d"))
	f.write("team", "rootfs: "+current)
	if _, err := f.Reload("root"); err != nil {
		t.Fatal(err)
	}
	f.ws.all["w"] = &workspace.Isolated{ID: "w", Spec: &isolation.Spec{Profile: "team", Rootfs: used}}
	mk(stagingName + "/interrupted")
	f = open(t, f.dir, f.ws)
	f.collect(t.Context())
	for d, want := range map[string]bool{current: true, used: true, hand: true, unused: false, removed: false, filepath.Dir(removed): false,
		filepath.Join(f.rootfs, stagingName, "interrupted"): false} {
		if _, err := os.Stat(d); (err == nil) != want {
			t.Errorf("%s: unexpected state %v", d, err)
		}
	}
	if l, _ := os.ReadDir(filepath.Join(f.rootfs, trashName)); len(l) > 0 {
		t.Error("trash not empty")
	}
	_, err := f.Prepare("alice", Operation{Create: true, Name: "hand"})
	f.expect(err, codes.FailedPrecondition, "not created by the daemon")
}
