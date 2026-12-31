//go:build linux && (amd64 || arm64)

/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/archive"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/archive/tarformers"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

// managed permits to modify the profiles: admin all of them, rita only their
// rootfs, will the options, dora the drain. The other clients can't.
func managed(t *testing.T, more ...func(*config.Config)) (*Runtime, func(*config.Config)) {
	t.Helper()
	// The rootfs received are in the state directory.
	state, err := os.MkdirTemp("/dev/shm", "pawaanpu-state")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(state) })
	Must(t, os.Chmod(state, 0755))
	modify := rootfsProfile(config.IsolationProfile{}, append([]func(*config.Config){func(c *config.Config) {
		c.Agent.StateDir, c.IsolationManagement = state, true
		a := &c.Transports.TCP.Access
		a.Admins = []string{"admin"}
		a.IsolationAllowed = []string{"team", "test"}
		c.Policies = map[string]*config.PolicyConfig{}
		for n, p := range map[string]string{"rita": "isolation.rootfs", "will": "isolation.write", "dora": "isolation.drain", "star": "*"} {
			c.Policies[n] = &config.PolicyConfig{Allow: []string{"*", p}}
			a.Identities = append(a.Identities, config.IdentityPolicy{Name: n, Policy: n})
		}
	}}, more...)...)
	r := Start(t, modify)
	return r, modify
}

// rootfsTar returns the archive of a rootfs with a file /version. It's a gzip that
// isn't compressed: with the race detector the compression of the programs can take
// 15 seconds, of the minute of Context.
func rootfsTar(t *testing.T, version string) []byte {
	t.Helper()
	return rootfsArchive(t, version, func(w io.Writer) (io.WriteCloser, error) { return gzip.NewWriterLevel(w, gzip.NoCompression) })
}

func rootfsArchive(t *testing.T, version string, writer func(io.Writer) (io.WriteCloser, error)) []byte {
	t.Helper()
	dir := systemRootfs(t)
	Must(t, os.WriteFile(filepath.Join(dir, "version"), []byte(version+"\n"), 0644))
	Must(t, os.Lchown(filepath.Join(dir, "version"), 7, 8))
	Must(t, os.Chmod(filepath.Join(dir, "bin/id"), 0755|os.ModeSetuid))
	var b bytes.Buffer
	z, err := writer(&b)
	Must(t, err)
	Must(t, tarformers.Create(Context(t), z, dir))
	Must(t, z.Close())
	return b.Bytes()
}

func rootfsDirs(t *testing.T, state string) []string {
	t.Helper()
	all, err := filepath.Glob(filepath.Join(state, "rootfs/[^.]*/*"))
	Must(t, err)
	ans := []string{}
	for _, d := range all {
		if i, err := os.Stat(d); err == nil && i.IsDir() {
			ans = append(ans, d)
		}
	}
	return ans
}

func expectCode(t *testing.T, what string, err error, code codes.Code, text string) {
	t.Helper()
	if status.Code(err) != code || err != nil && !strings.Contains(err.Error(), text) {
		t.Errorf("%s: unexpected error %v", what, err)
	}
}

func TestProfileRootfs(t *testing.T) {
	v1 := rootfsArchive(t, "v1", func(w io.Writer) (io.WriteCloser, error) { return archive.NewWriter(w, archive.Zstd) })
	v2 := rootfsTar(t, "v2")
	r, modify := managed(t, func(c *config.Config) { c.IsolationRevisions = 0 })
	state := r.Agent.Core().Config.Agent.StateDir
	admin, alice := r.Client("admin"), r.Client("alice")
	ctx := Context(t)

	p, err := admin.Isolation.Update(ctx, "test", &controlpb.ProfileChange{Root: proto.Bool(true)}, bytes.NewReader(v1), nil)
	Must(t, err)
	if !p.HasRootfs || p.RootfsInfo.GetArch() == "" || p.RootfsInfo.Author != "cert:admin" || p.RootfsInfo.Files == 0 {
		t.Errorf("unexpected profile %v", p)
	}
	old := Workspace(t, alice)
	const show = "cat /version; stat -c '%u:%g' /version; stat -c %a /bin/id; ls /"
	out, code := rootfsSh(t, alice, old, show)
	if code != 0 || !strings.HasPrefix(out, "v1\n7:8\n755\n") {
		t.Fatalf("unexpected output %d %q", code, out)
	}

	// The replacement doesn't touch a command in progress and its workspace.
	running := Shell(t, alice, old, "echo changed > /mine; sleep 2; cat /version /mine")
	_, err = r.Client("rita").Isolation.Update(ctx, "test", nil, bytes.NewReader(v2), nil)
	Must(t, err)
	if out, code := rootfsSh(t, alice, Workspace(t, alice), "cat /version; ls /mine"); code == 0 || !strings.HasPrefix(out, "v2\n") {
		t.Errorf("unexpected output %d %q", code, out)
	}
	if out, code := Output(t, alice, running.ID); code != 0 || raceWarning.ReplaceAllString(out, "") != "v1\nchanged\n" {
		t.Errorf("unexpected output %d %q", code, out)
	}
	if p, _ = admin.Isolation.Get(ctx, "test"); p.Workspaces != 2 || p.PreviousWorkspaces != 1 || p.Owners["cert:alice"] != 2 {
		t.Errorf("unexpected profile %v", p)
	}
	if d := rootfsDirs(t, state); len(d) != 2 {
		t.Errorf("unexpected directories %q", d)
	}

	// After a restart everything is as before.
	r.Stop()
	r.StartAgent(modify)
	admin, alice = r.Client("admin"), r.Client("alice")
	if out, code := rootfsSh(t, alice, old, "cat /version /mine"); code != 0 || out != "v1\nchanged\n" {
		t.Errorf("unexpected output %d %q", code, out)
	}
	if out, code := rootfsSh(t, alice, Workspace(t, alice), "cat /version"); code != 0 || out != "v2\n" {
		t.Errorf("unexpected output %d %q", code, out)
	}
	// The previous rootfs is deleted with its last workspace.
	Must(t, alice.Workspaces.Destroy(ctx, old, true))
	Eventually(t, "removal of the previous rootfs", func() bool { return len(rootfsDirs(t, state)) == 1 })

	// The same archive again.
	if _, err := admin.Isolation.Update(ctx, "test", nil, bytes.NewReader(v2), nil); err != nil {
		t.Error(err)
	}
	// A new profile is available immediately if its name is permitted.
	_, err = admin.Isolation.Create(ctx, "team", "test", &controlpb.ProfileChange{Network: proto.String("none")}, bytes.NewReader(v1))
	Must(t, err)
	w, err := alice.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{Isolation: "team"})
	Must(t, err)
	if out, code := rootfsSh(t, alice, w.ID, "cat /version"); code != 0 || out != "v1\n" {
		t.Errorf("unexpected output %d %q", code, out)
	}
	if removed, err := admin.Isolation.Remove(ctx, "team", &pawaanpu.Clean{Idle: -1}); err != nil {
		t.Error(removed, err)
	}
	Eventually(t, "removal of the profile", func() bool {
		_, err := admin.Isolation.Get(ctx, "team")
		return pawaanpu.IsNotFound(err) && len(rootfsDirs(t, state)) == 1
	})
	if _, err := alice.Workspaces.Get(ctx, w.ID); !pawaanpu.IsNotFound(err) {
		t.Errorf("unexpected error %v", err)
	}
}

func TestProfileRollback(t *testing.T) {
	r, modify := managed(t)
	state := r.Agent.Core().Config.Agent.StateDir
	admin, rita, alice := r.Client("admin"), r.Client("rita"), r.Client("alice")
	ctx := Context(t)
	for _, v := range []string{"v1", "v2", "v3"} {
		_, err := rita.Isolation.Update(ctx, "test", nil, bytes.NewReader(rootfsTar(t, v)), nil)
		Must(t, err)
	}
	version := func(c *pawaanpu.Client, w, want string) {
		t.Helper()
		if out, code := rootfsSh(t, c, w, "cat /version"); code != 0 || out != want+"\n" {
			t.Errorf("unexpected output %d %q instead of %s", code, out, want)
		}
	}
	last := Workspace(t, alice)
	version(alice, last, "v3")
	_, err := alice.Isolation.Rollback(ctx, "test", 0, nil)
	expectCode(t, "alice", err, codes.PermissionDenied, "isolation.rootfs")
	_, err = rita.Isolation.Rollback(ctx, "test", 0, &pawaanpu.Clean{})
	expectCode(t, "rita clean", err, codes.PermissionDenied, "isolation.drain")
	_, err = rita.Isolation.SetRevisions(ctx, "test", proto.Uint32(9))
	expectCode(t, "rita revisions", err, codes.PermissionDenied, "isolation.write")
	_, err = rita.Isolation.Apply(ctx, &controlpb.UpdateProfileRequest{Name: "test", Revisions: &controlpb.RevisionsLimit{}},
		bytes.NewReader(rootfsTar(t, "v4")))
	expectCode(t, "rita revisions with rootfs", err, codes.PermissionDenied, "isolation.write")

	p, err := rita.Isolation.Rollback(ctx, "test", 0, nil)
	Must(t, err)
	if len(p.Revisions) != 3 || p.Revisions[0].Number != 2 || !p.Revisions[0].Current || p.PreviousWorkspaces != 1 {
		t.Errorf("unexpected profile %v", p)
	}
	second := Workspace(t, alice)
	version(alice, second, "v2")
	version(alice, last, "v3")

	r.Stop()
	r.StartAgent(modify)
	admin, alice = r.Client("admin"), r.Client("alice")
	version(alice, last, "v3")
	version(alice, Workspace(t, alice), "v2")
	_, err = admin.Isolation.Rollback(ctx, "test", 1, &pawaanpu.Clean{Idle: -1})
	Must(t, err)
	version(alice, Workspace(t, alice), "v1")
	Eventually(t, "cleaning", func() bool {
		_, err := alice.Workspaces.Get(ctx, last)
		return pawaanpu.IsNotFound(err)
	})
	if d := rootfsDirs(t, state); len(d) != 3 {
		t.Errorf("unexpected directories %q", d)
	}
	_, err = admin.Isolation.SetRevisions(ctx, "test", proto.Uint32(0))
	Must(t, err)
	Eventually(t, "removal of the revisions", func() bool { return len(rootfsDirs(t, state)) == 1 })
}

func TestProfileRootfsRefused(t *testing.T) {
	good := rootfsTar(t, "v1")
	r, _ := managed(t, func(c *config.Config) { c.Transfers.MaxEntries = 200 })
	state := r.Agent.Core().Config.Agent.StateDir
	admin := r.Client("admin")
	ctx := Context(t)
	sh, err := os.ReadFile("/bin/sh")
	Must(t, err)
	mk := func(entries ...tar.Header) []byte {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, h := range entries {
			body := []byte{}
			if h.Typeflag == tar.TypeReg {
				body, h.Mode = sh, 0755
			}
			h.Size = int64(len(body))
			Must(t, w.WriteHeader(&h))
			_, err := w.Write(body)
			Must(t, err)
		}
		Must(t, w.Close())
		return b.Bytes()
	}
	shell := tar.Header{Name: "bin/sh", Typeflag: tar.TypeReg}
	many := []tar.Header{shell}
	for i := range 300 {
		many = append(many, tar.Header{Name: fmt.Sprintf("d%d", i), Typeflag: tar.TypeDir, Mode: 0755})
	}
	before, err := admin.Isolation.Get(ctx, "test")
	Must(t, err)
	for name, x := range map[string]struct {
		data []byte
		code codes.Code
		text string
	}{
		"parent":    {mk(shell, tar.Header{Name: "../../etc/x", Typeflag: tar.TypeReg}), codes.InvalidArgument, "unsafe"},
		"link":      {mk(shell, tar.Header{Name: "l", Linkname: "/etc", Typeflag: tar.TypeSymlink}, tar.Header{Name: "l/x", Typeflag: tar.TypeReg}), codes.InvalidArgument, "unsafe"},
		"owner":     {mk(tar.Header{Name: "bin/sh", Typeflag: tar.TypeReg, Uid: 70000}), codes.InvalidArgument, "unsafe"},
		"entries":   {mk(many...), codes.ResourceExhausted, "limits"},
		"no shell":  {mk(tar.Header{Name: "etc/x", Typeflag: tar.TypeReg}), codes.InvalidArgument, "architecture"},
		"image":     {mk(tar.Header{Name: "oci-layout", Typeflag: tar.TypeReg}), codes.InvalidArgument, "docker export"},
		"truncated": {good[:len(good)/2], codes.InvalidArgument, ""},
		"garbage":   {bytes.Repeat([]byte("x"), 4096), codes.InvalidArgument, ""},
	} {
		_, err := admin.Isolation.Update(ctx, "test", nil, bytes.NewReader(x.data), nil)
		expectCode(t, name, err, x.code, x.text)
	}
	if _, err := admin.Isolation.Update(ctx, "test", &controlpb.ProfileChange{Arch: proto.String("ppc64le")}, bytes.NewReader(good), nil); err == nil {
		t.Error("wrong architecture accepted")
	}
	// Interrupted by the client.
	cctx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(good[:len(good)/2])
		cancel()
		pw.CloseWithError(context.Canceled) // A read in progress isn't interrupted by the context.
	}()
	if _, err := admin.Isolation.Update(cctx, "test", nil, pr, nil); err == nil {
		t.Error("interrupted import accepted")
	}
	pr.Close()

	after, err := admin.Isolation.Get(ctx, "test")
	Must(t, err)
	if !proto.Equal(before, after) || len(rootfsDirs(t, state)) > 0 {
		t.Errorf("profile modified: %v", after)
	}
	Eventually(t, "cleaning of the staging", func() bool {
		l, err := os.ReadDir(filepath.Join(state, "rootfs/.staging"))
		return err == nil && len(l) == 0
	})
	// The rootfs received isn't accessible by the users of the machine.
	Must(t, func() error {
		_, err := admin.Isolation.Update(ctx, "test", nil, bytes.NewReader(good), nil)
		return err
	}())
	var st syscall.Stat_t
	Must(t, syscall.Stat(filepath.Join(state, "rootfs"), &st))
	if st.Mode&0077 != 0 || st.Uid != 0 {
		t.Errorf("unexpected mode %o", st.Mode)
	}
}

func TestProfilePermissions(t *testing.T) {
	good := rootfsTar(t, "v1")
	r, _ := managed(t, func(c *config.Config) {
		p := *c.IsolationProfiles["test"]
		c.IsolationProfiles["private"] = &p
	})
	ctx := Context(t)
	pids := &controlpb.ProfileChange{Root: proto.Bool(false)}
	const denied = codes.PermissionDenied
	for _, x := range []struct {
		user                         string
		list                         int
		rootfs, write, create, drain codes.Code
	}{
		{"alice", 1, denied, denied, denied, denied},
		{"star", 1, denied, denied, denied, denied},
		{"rita", 2, 0, denied, denied, denied},
		{"will", 2, 0, 0, 0, denied},
		{"dora", 2, denied, denied, denied, 0},
		{"admin", 3, 0, 0, codes.AlreadyExists, 0},
	} {
		c := r.Client(x.user)
		l, err := c.Isolation.List(ctx)
		if err != nil || len(l) != x.list && x.user != "admin" && x.user != "dora" {
			t.Errorf("%s: unexpected list %v %v", x.user, l, err)
		}
		if x.list == 1 && (l[0].Rootfs != "" || l[0].Owners != nil) {
			t.Errorf("%s: unexpected details %v", x.user, l[0])
		}
		if _, err := c.Isolation.Get(ctx, "private"); (x.list == 1) != pawaanpu.IsNotFound(err) {
			t.Errorf("%s: unexpected error %v", x.user, err)
		}
		_, err = c.Isolation.Update(ctx, "test", nil, bytes.NewReader(good), nil)
		expectCode(t, x.user+" rootfs", err, x.rootfs, "")
		_, err = c.Isolation.Update(ctx, "test", pids, nil, nil)
		expectCode(t, x.user+" write", err, x.write, "")
		if x.write != 0 {
			_, err = c.Isolation.Update(ctx, "test", pids, bytes.NewReader(good), nil)
			expectCode(t, x.user+" write with rootfs", err, x.write, "")
			_, err = c.Isolation.Reload(ctx)
			expectCode(t, x.user+" reload", err, x.write, "")
			_, err = c.Isolation.Remove(ctx, "team", nil)
			expectCode(t, x.user+" remove", err, x.write, "")
		}
		_, err = c.Isolation.Create(ctx, "team", "", nil, nil)
		expectCode(t, x.user+" create", err, x.create, "")
		_, err = c.Isolation.Drain(ctx, "private", nil)
		expectCode(t, x.user+" drain", err, x.drain, "")
		_, err = c.Isolation.Undrain(ctx, "private")
		expectCode(t, x.user+" undrain", err, x.drain, "")
		if x.write == 0 {
			_, err = c.Isolation.Update(ctx, "private", pids, nil, &pawaanpu.Clean{})
			expectCode(t, x.user+" clean", err, x.drain, "")
		}
	}
	if status.Code(func() error { _, err := r.Client("will").Isolation.Remove(ctx, "private", nil); return err }()) != codes.FailedPrecondition {
		t.Error("a profile of the configuration was removed")
	}
}

func TestProfileDrain(t *testing.T) {
	r, _ := managed(t)
	admin, alice := r.Client("admin"), r.Client("alice")
	ctx := Context(t)
	idle, busy := Workspace(t, alice), Workspace(t, alice)
	command := Shell(t, alice, busy, "sleep 60")
	p, err := admin.Isolation.Drain(ctx, "test", &pawaanpu.Clean{Idle: -1, MaxWait: 4 * time.Second})
	Must(t, err)
	if p.State != controlpb.ProfileState_PROFILE_STATE_DRAIN {
		t.Errorf("unexpected profile %v", p)
	}
	_, err = alice.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{})
	expectCode(t, "creation", err, codes.FailedPrecondition, "test is in drain")
	Eventually(t, "removal of the idle workspace", func() bool {
		_, err := alice.Workspaces.Get(ctx, idle)
		return pawaanpu.IsNotFound(err)
	})
	if _, err := alice.Workspaces.Get(ctx, busy); err != nil {
		t.Errorf("workspace in use removed: %s", err)
	}
	Eventually(t, "end of the max wait", func() bool {
		_, err := alice.Workspaces.Get(ctx, busy)
		return pawaanpu.IsNotFound(err)
	})
	if e, err := alice.Execution.Status(ctx, command.ID); err != nil || e.State != controlpb.ExecutionState_EXECUTION_STATE_CANCELLED {
		t.Errorf("unexpected execution %v %v", e, err)
	}
	Eventually(t, "end of the cleaning", func() bool {
		p, err := admin.Isolation.Get(ctx, "test")
		return err == nil && p.Cleaning == nil && p.State == controlpb.ProfileState_PROFILE_STATE_DRAIN
	})
	_, err = admin.Isolation.Undrain(ctx, "test")
	Must(t, err)
	Workspace(t, alice)
}

// The creations and the drains at the same time: after a drain there aren't new
// workspaces.
func TestProfileDrainRace(t *testing.T) {
	r, _ := managed(t)
	admin, alice := r.Client("admin"), r.Client("alice")
	ctx := Context(t)
	for range 3 {
		done := make(chan struct{})
		for range 4 {
			go func() {
				defer func() { done <- struct{}{} }()
				for {
					if _, err := alice.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{}); err != nil {
						return
					}
				}
			}()
		}
		time.Sleep(50 * time.Millisecond)
		_, err := admin.Isolation.Drain(ctx, "test", &pawaanpu.Clean{Idle: -1, MaxWait: -1})
		Must(t, err)
		for range 4 {
			<-done
		}
		Eventually(t, "end of the cleaning", func() bool {
			p, err := admin.Isolation.Get(ctx, "test")
			return err == nil && p.Cleaning == nil
		})
		if l, err := alice.Workspaces.List(ctx); err != nil || len(l) > 0 {
			t.Fatalf("%d workspaces after the drain: %v", len(l), err)
		}
		_, err = admin.Isolation.Undrain(ctx, "test")
		Must(t, err)
	}
}
