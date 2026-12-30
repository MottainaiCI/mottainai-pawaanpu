/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package profiles

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/isolation"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/workspace"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

// upload puts in use a rootfs as the end of an import.
func (f *fixture) upload(name, c string, limit *controlpb.RevisionsLimit) string {
	f.t.Helper()
	sum := strings.Repeat(c, 64)
	stage := filepath.Join(f.rootfs, stagingName, "x")
	f.must(os.MkdirAll(filepath.Join(stage, "content"), 0755))
	i := &Import{s: f.Store, author: "alice", op: Operation{Name: name, Revisions: limit}, found: "amd64"}
	f.must(i.Commit(stage, sum, 10, 1))
	f.must(os.RemoveAll(stage))
	return filepath.Join(f.rootfs, name, sum[:hashLength])
}

// revisions returns the numbers from the last one used, * is that in use.
func (f *fixture) list(name string) string {
	f.t.Helper()
	p, err := f.Info(name, true)
	f.must(err)
	ans := []string{}
	for _, r := range p.Revisions {
		s := fmt.Sprint(r.Number)
		if r.Current {
			s += "*"
		}
		if r.Workspaces > 0 {
			s += fmt.Sprintf("(%d)", r.Workspaces)
		}
		ans = append(ans, s)
	}
	return strings.Join(ans, " ")
}

func (f *fixture) same(what, got, want string) {
	if got != want {
		f.t.Helper()
		f.t.Errorf("%s: %q instead of %q", what, got, want)
	}
}

func exists(dir string) bool {
	_, err := os.Stat(dir)
	return err == nil
}

func limit(n uint32) *controlpb.RevisionsLimit { return &controlpb.RevisionsLimit{Max: &n} }

func TestRevisions(t *testing.T) {
	f := newFixture(t)
	f.expect(f.Rollback("alice", "file", 0, nil), codes.FailedPrecondition, "no previous rootfs")
	a := f.upload("file", "a", nil)
	f.expect(f.Rollback("alice", "file", 0, nil), codes.FailedPrecondition, "no previous rootfs")
	f.ws.add("old", "file", f.Store)
	b := f.upload("file", "b", nil)
	c := f.upload("file", "c", nil)
	f.same("uploads", f.list("file"), "3* 2 1(1)")

	// The default is two previous revisions; the files of a workspace remain.
	d := f.upload("file", "d", nil)
	f.collect(t.Context())
	f.same("limit", f.list("file"), "4* 3 2")
	if !exists(a) || !exists(b) || !exists(c) || !exists(d) {
		t.Error("rootfs deleted")
	}
	f.ws.mu.Lock()
	delete(f.ws.all, "old")
	f.ws.mu.Unlock()
	f.collect(t.Context())
	if exists(a) || !exists(b) {
		t.Error("unexpected rootfs")
	}

	// Backward and forward, without other changes to the profile.
	f.must(f.Rollback("alice", "file", 0, nil))
	f.same("rollback", f.list("file"), "3* 4 2")
	p := f.entries["file"].profile
	if p.Rootfs != c || p.Network != "proxy" || !strings.Contains(f.read("file"), "# Only the mirrors") {
		t.Errorf("unexpected profile %v %s", p, f.read("file"))
	}
	f.must(f.Rollback("alice", "file", 0, nil))
	f.same("second rollback", f.list("file"), "2* 3 4")
	f.expect(f.Rollback("alice", "file", 0, nil), codes.FailedPrecondition, "no previous rootfs")
	f.expect(f.Rollback("alice", "file", 2, nil), codes.FailedPrecondition, "already in use")
	f.expect(f.Rollback("alice", "file", 1, nil), codes.NotFound, "")
	f.must(f.Rollback("alice", "file", 4, nil))
	f.same("forward", f.list("file"), "4* 2 3")

	// The same archive has the same revision, a new one is never renumbered.
	f.upload("file", "c", nil)
	f.same("same archive", f.list("file"), "3* 4 2")
	f.upload("file", "e", nil)
	f.same("new archive", f.list("file"), "5* 3 4")

	// The options don't create revisions.
	f.must(f.Apply("alice", change(&controlpb.ProfileChange{Pids: proto.Uint32(99)}, "file")))
	f.same("options", f.list("file"), "5* 3 4")

	f = open(t, f.dir, f.ws)
	f.same("restart", f.list("file"), "5* 3 4")
	f.expect(f.Rollback("alice", "missing", 0, nil), codes.NotFound, "")
}

func TestRevisionsLimit(t *testing.T) {
	f := newFixture(t)
	set := func(l *controlpb.RevisionsLimit) error {
		return f.Apply("alice", Operation{Name: "file", Revisions: l})
	}
	for _, c := range []string{"a", "b", "c"} {
		f.upload("file", c, nil)
	}
	f.must(set(limit(4)))
	f.upload("file", "d", nil)
	f.upload("file", "e", nil)
	f.same("more", f.list("file"), "5* 4 3 2 1")
	f = open(t, f.dir, f.ws)
	p, err := f.Info("file", true)
	f.must(err)
	if p.RevisionsMax != 4 || !p.RevisionsCustom || p.RevisionsDefault != 2 {
		t.Errorf("unexpected profile %v", p)
	}
	f.must(set(&controlpb.RevisionsLimit{}))
	f.same("default", f.list("file"), "5* 4 3")
	// With the upload.
	last := f.upload("file", "f", limit(0))
	f.same("none", f.list("file"), "6*")
	f.collect(t.Context())
	if l, _ := filepath.Glob(filepath.Join(f.rootfs, "file/*")); len(l) != 2 || l[0] != last {
		t.Errorf("unexpected files %q", l)
	}
	f.expect(set(limit(1001)), codes.InvalidArgument, "max number")
	f.cfg.IsolationManagement = false
	f.expect(f.Rollback("alice", "file", 0, nil), codes.FailedPrecondition, "disabled")
}

func TestRevisionsProfiles(t *testing.T) {
	f := newFixture(t)
	// The rootfs in use before this function is the first revision.
	a := f.upload("base", "a", nil)
	f.must(os.Remove(f.revFile))
	f = open(t, f.dir, f.ws)
	f.same("upgrade", f.list("base"), "1*")

	// A rootfs of the administrator isn't a revision, but the others remain.
	hand := filepath.Join(f.dir, "hand")
	f.must(os.Mkdir(hand, 0755))
	f.write("base", "rootfs: "+hand)
	_, err := f.Reload("root")
	f.must(err)
	f.same("directory", f.list("base"), "1")
	f.collect(t.Context())
	f.must(f.Rollback("alice", "base", 0, nil))
	if f.entries["base"].profile.Rootfs != a {
		t.Error("unexpected rootfs")
	}

	// Without its file the profile returns to the configuration.
	f.must(os.Remove(f.path("base")))
	_, err = f.Reload("root")
	f.must(err)
	f.same("configuration", f.list("base"), "1")
	f.must(f.Rollback("alice", "base", 1, nil))

	// Another architecture.
	f.upload("base", "b", nil)
	f.must(os.WriteFile(a+".json", []byte(`{"sha256": "x", "arch": "arm64"}`), 0600))
	f.must(f.Apply("alice", change(&controlpb.ProfileChange{Arch: proto.String("amd64")}, "base")))
	f.expect(f.Rollback("alice", "base", 0, nil), codes.FailedPrecondition, "is for arm64")

	// Files deleted by hand.
	f.must(os.RemoveAll(a))
	f.expect(f.Rollback("alice", "base", 0, nil), codes.FailedPrecondition, "")
	f = open(t, f.dir, f.ws)
	f.same("deleted by hand", f.list("base"), "2*")

	// A copy has the rootfs of the other profile, also after its removal.
	b := f.entries["base"].profile.Rootfs
	f.must(os.Remove(f.path("base")))
	f.write("one", "rootfs: "+b)
	_, err = f.Reload("root")
	f.must(err)
	f.must(f.Apply("alice", Operation{Create: true, Name: "two", From: "one"}))
	f.upload("two", "c", nil)
	f.same("copy", f.list("two"), "2* 1")
	_, err = f.Remove("alice", "one", nil)
	f.must(err)
	f.must(f.Apply("alice", Operation{Name: "base", Revisions: limit(0)}))
	f.collect(t.Context())
	if !exists(b) {
		t.Error("the rootfs of a revision was deleted")
	}
	f.must(f.Rollback("alice", "two", 0, nil))
	f.ws.all["w"] = &workspace.Isolated{ID: "w", Spec: &isolation.Spec{Profile: "two", Rootfs: b}}
	f.same("workspaces", f.list("two"), "1*(1) 2")
	delete(f.ws.all, "w")
	_, err = f.Remove("alice", "two", nil)
	f.must(err)
	f.collect(t.Context())
	if exists(b) || f.revisions["two"].Last != 0 {
		t.Error("the revisions weren't removed")
	}
}
