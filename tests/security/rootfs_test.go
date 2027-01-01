//go:build linux && (amd64 || arm64)

/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/isolation"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

const rootfsMax = 4

// With the race detector the last step has also its warnings.
var raceWarning = regexp.MustCompile(`(?m)^==\d+==WARNING.*\n`)

func rootfsSh(t *testing.T, c *pawaanpu.Client, ws, script string) (string, int32) {
	t.Helper()
	out, code := sh(t, c, ws, script)
	return raceWarning.ReplaceAllString(out, ""), code
}

// newRootfs returns a directory on a tmpfs, that supports the idmapped mounts
// also in a container.
func newRootfs(t *testing.T) string {
	t.Helper()
	requireIsolation(t)
	if err := isolation.Probe(t.TempDir(), uidStart, uidCount+rootfsMax*isolation.RootfsIDs); err != nil {
		t.Skipf("users for the rootfs not available: %s", err)
	}
	dir, err := os.MkdirTemp("/dev/shm", "pawaanpu-rootfs")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	Must(t, os.Chmod(dir, 0755))
	for _, d := range []string{"bin", "etc", "usr/bin", "root", "opt"} {
		Must(t, os.MkdirAll(filepath.Join(dir, d), 0755))
	}
	Must(t, os.WriteFile(filepath.Join(dir, "etc/passwd"), []byte("root:x:0:0::/root:/bin/sh\ndaemon:x:2:2::/:/bin/false\n"), 0644))
	Must(t, os.WriteFile(filepath.Join(dir, "etc/shadow"), []byte("secret of the rootfs\n"), 0600))
	return dir
}

var libRegex = regexp.MustCompile(`(/\S+) \(0x`)

// systemRootfs contains some programs of the machine with their libraries.
func systemRootfs(t *testing.T) string {
	t.Helper()
	dir := newRootfs(t)
	install := func(source, target string) {
		data, err := os.ReadFile(source)
		Must(t, err)
		target = filepath.Join(dir, target)
		Must(t, os.MkdirAll(filepath.Dir(target), 0755))
		Must(t, os.WriteFile(target, data, 0755))
	}
	type program struct {
		name string
		info os.FileInfo
	}
	var installed []program
	for _, p := range []string{"sh", "id", "cat", "chown", "chmod", "ls", "mkdir", "rm", "stat", "touch", "ln", "mknod", "readlink", "sleep", "mount", "unshare", "chroot"} {
		// Not that of the PATH, that could be a script.
		source := ""
		for _, d := range []string{"/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"} {
			if _, err := os.Stat(d + p); err == nil {
				source = d + p
				break
			}
		}
		out, _ := exec.Command("ldd", source).Output()
		for _, m := range libRegex.FindAllStringSubmatch(string(out), -1) {
			if _, err := os.Stat(filepath.Join(dir, m[1])); err != nil {
				install(m[1], m[1])
			}
		}
		// The programs of coreutils could be a single big file with many hard links.
		// id has its own copy: its mode is changed by the tests.
		info, err := os.Stat(source)
		Must(t, err)
		if i := slices.IndexFunc(installed, func(x program) bool { return os.SameFile(x.info, info) }); i >= 0 {
			Must(t, os.Link(filepath.Join(dir, "bin", installed[i].name), filepath.Join(dir, "bin", p)))
			continue
		}
		install(source, "bin/"+p)
		if p != "id" {
			installed = append(installed, program{p, info})
		}
	}
	return dir
}

func rootfsProfile(p config.IsolationProfile, more ...func(*config.Config)) func(*config.Config) {
	return profile(p, append([]func(*config.Config){func(c *config.Config) { c.Execution.IsolationRootfsMax = rootfsMax }}, more...)...)
}

func TestRootfsInstall(t *testing.T) {
	rootfs := systemRootfs(t)
	r := Start(t, rootfsProfile(config.IsolationProfile{Rootfs: rootfs, Root: true}))
	c := r.Client("alice")
	ctx := Context(t)
	a, b := Workspace(t, c), Workspace(t, c)
	Must(t, c.Files.Write(ctx, a, "in.txt", strings.NewReader("hello")))
	// What a package manager does.
	out, code := rootfsSh(t, c, a, `set -e; id -u; echo $HOME; cat in.txt; cat /etc/shadow
mkdir /usr/pkg; echo tool > /usr/bin/tool; chown 2:33 /usr/bin/tool; chmod 4755 /usr/bin/tool
stat -c '%u:%g %a' /usr/bin/tool /etc/passwd; rm /etc/shadow; echo "pkg:x:33:33::/:/bin/sh" >> /etc/passwd
echo made > out.txt; touch /tmp/t /run/r; echo done`)
	if want := "0\n/root\nhellosecret of the rootfs\n2:33 4755\n0:0 644\ndone\n"; code != 0 || out != want {
		t.Fatalf("unexpected output %d %q", code, out)
	}
	// The changes remain for the next commands, also at the same time, and
	// only in this workspace.
	if out, code := rootfsSh(t, c, a, "cat /usr/bin/tool; ls /etc"); code != 0 || out != "tool\ngroup\npasswd\nresolv.conf\n" && out != "tool\npasswd\nresolv.conf\n" && out != "tool\npasswd\n" {
		t.Errorf("unexpected rootfs %d %q", code, out)
	}
	if out, code := rootfsSh(t, c, b, "cat /etc/shadow && ls /usr/bin"); code != 0 || out != "secret of the rootfs\n" {
		t.Errorf("unexpected rootfs %d %q", code, out)
	}
	if _, err := os.Stat(filepath.Join(rootfs, "usr/bin/tool")); err == nil {
		t.Error("the shared rootfs was modified")
	}
	if _, err := os.Stat(filepath.Join(rootfs, "etc/shadow")); err != nil {
		t.Error(err)
	}
	var d bytes.Buffer
	if err := c.Files.Read(ctx, a, "out.txt", &d); err != nil || d.String() != "made\n" {
		t.Errorf("unexpected file %q %v", d.String(), err)
	}
	w, err := c.Workspaces.Get(ctx, a)
	Must(t, err)
	if i := w.Isolation; i.GetArch() != runtime.GOARCH || !i.GetRoot() {
		t.Errorf("unexpected isolation %v", i)
	}
	if _, code := rootfsSh(t, c, a, "exit 9"); code != 9 {
		t.Errorf("unexpected exit code %d", code)
	}
}

// A directory of the rootfs created again doesn't show its previous content. In
// a container it needs other attributes, that the commands must not control.
func TestRootfsReplaceDirectory(t *testing.T) {
	rootfs := systemRootfs(t)
	Must(t, os.MkdirAll(filepath.Join(rootfs, "opt/pkg/sub"), 0755))
	Must(t, os.WriteFile(filepath.Join(rootfs, "opt/pkg/sub/old"), nil, 0644))
	var state string
	modify := rootfsProfile(config.IsolationProfile{Rootfs: rootfs, Root: true}, func(c *config.Config) { state = c.Agent.StateDir })
	r := Start(t, modify)
	c := r.Client("alice")
	ws, other := Workspace(t, c), Workspace(t, c)
	if out, code := rootfsSh(t, c, ws, "rm -r /opt/pkg && mkdir /opt/pkg && touch /opt/pkg/new && ls /opt/pkg"); code != 0 || out != "new\n" {
		t.Fatalf("unexpected output %d %q", code, out)
	}
	if out, code := rootfsSh(t, c, other, "ls /opt/pkg"); code != 0 || out != "sub\n" {
		t.Errorf("unexpected rootfs %d %q", code, out)
	}
	r.Stop()
	r.StartAgent(modify)
	c = r.Client("alice")
	if out, code := rootfsSh(t, c, ws, "ls /opt/pkg"); code != 0 || out != "new\n" {
		t.Errorf("unexpected rootfs after a restart %d %q", code, out)
	}
	// Attributes written by the commands remain normal attributes.
	setfattr, err := os.ReadFile("/usr/bin/setfattr")
	if err != nil {
		if setfattr, err = os.ReadFile("/bin/setfattr"); err != nil {
			t.Skip("setfattr not available")
		}
	}
	Must(t, os.WriteFile(filepath.Join(rootfs, "bin/setfattr"), setfattr, 0755))
	out, _ := exec.Command("ldd", "/bin/setfattr").Output()
	for _, m := range libRegex.FindAllStringSubmatch(string(out), -1) {
		target := filepath.Join(rootfs, m[1])
		if _, err := os.Stat(target); err != nil {
			data, err := os.ReadFile(m[1])
			Must(t, err)
			Must(t, os.MkdirAll(filepath.Dir(target), 0755))
			Must(t, os.WriteFile(target, data, 0755))
		}
	}
	if out, code := rootfsSh(t, c, other, "setfattr -n user.overlay.opaque -v y /opt/pkg; setfattr -n user.overlay.redirect -v /etc /opt/pkg; touch /opt/pkg/x; ls /opt/pkg"); code != 0 || !strings.HasSuffix(out, "sub\nx\n") {
		t.Errorf("unexpected output %d %q", code, out)
	}
	r.Stop()
	r.StartAgent(modify)
	c = r.Client("alice")
	if out, code := rootfsSh(t, c, other, "ls /opt/pkg"); code != 0 || out != "sub\nx\n" {
		t.Errorf("attributes of the overlay modified: %d %q", code, out)
	}
	attrs, _ := exec.Command("getfattr", "-R", "-h", "-d", "-m", "-", filepath.Join(state, "workspaces", other, "rootfs/upper")).CombinedOutput()
	t.Logf("%s", attrs)
}

func TestRootfsEscape(t *testing.T) {
	rootfs := systemRootfs(t)
	Must(t, os.WriteFile(filepath.Join(rootfs, "opt/probe"), nil, 0755))
	host := filepath.Join(t.TempDir(), "host")
	Must(t, os.WriteFile(host, []byte("of the host"), 0644))
	r := Start(t, rootfsProfile(config.IsolationProfile{Rootfs: rootfs, Root: true}))
	c := r.Client("alice")
	a, b := Workspace(t, c), Workspace(t, c)
	for name, script := range map[string]string{
		"host file":       "cat " + host,
		"mount":           "mount -t tmpfs t /opt",
		"user namespace":  "unshare -U sh -c 'id'",
		"mount namespace": "unshare -m sh -c 'id'",
		"device":          "mknod /opt/d b 8 0",
		"sysctl":          "echo x > /proc/sys/kernel/hostname",
		"init root":       "ls /proc/1/root/",
		"other user":      "chown 70000 /opt/probe",
	} {
		if out, code := rootfsSh(t, c, a, script); code == 0 {
			t.Errorf("%s: permitted: %q", name, out)
		}
	}
	if out, code := rootfsSh(t, c, a, "kill -9 1; sleep 0.3; echo alive"); code != 0 || !strings.HasSuffix(out, "alive\n") {
		t.Errorf("init killed: %d %q", code, out)
	}
	// The user of the machine isn't root and isn't shared.
	maps := map[string]bool{}
	for _, ws := range []string{a, b} {
		out, _ := rootfsSh(t, c, ws, "cat /proc/self/uid_map")
		var in, base, n int
		fmt.Sscan(out, &in, &base, &n)
		if in != 0 || base < uidStart+uidCount || n != isolation.RootfsIDs || maps[out] {
			t.Errorf("unexpected users %q", out)
		}
		maps[out] = true
	}
	// Links in place of what the daemon prepares at the next command.
	if out, code := rootfsSh(t, c, a, fmt.Sprintf(`rm -f /etc/resolv.conf /etc/group; ln -s %s /etc/resolv.conf; ln -s %[1]s /etc/group
rm -rf /opt; ln -s / /opt; ln -s ../../../../../../..%[1]s /root/l`, host)); code != 0 {
		t.Fatalf("%d %s", code, out)
	}
	if out, code := rootfsSh(t, c, a, "id -u"); code != 0 || out != "0\n" {
		t.Errorf("unexpected output %d %q", code, out)
	}
	if d, err := os.ReadFile(host); err != nil || string(d) != "of the host" {
		t.Errorf("file of the host modified: %q %v", d, err)
	}
}

func TestRootfsUser(t *testing.T) {
	rootfs := systemRootfs(t)
	ro, err := os.MkdirTemp("/var/lib", "pwn") // Not under /tmp, as before.
	Must(t, err)
	defer os.RemoveAll(ro)
	Must(t, os.Chmod(ro, 0755))
	r := Start(t, rootfsProfile(config.IsolationProfile{Rootfs: rootfs, ReadOnly: []string{ro}}))
	c := r.Client("alice")
	ctx := Context(t)
	ws := Workspace(t, c)
	out, code := rootfsSh(t, c, ws, `id -u; id -un; echo $HOME; touch ~/x /tmp/y z && echo ok; touch /usr/bin/x 2>/dev/null || echo denied; cat /etc/shadow 2>/dev/null || echo denied; ls -d `+ro)
	if code != 0 || strings.Count(out, "denied\n") != 2 || !strings.HasPrefix(out, "1000\npawaanpu\n/home/pawaanpu\nok\n") || !strings.HasSuffix(out, ro+"\n") {
		t.Errorf("unexpected output %d %q", code, out)
	}
	// Secrets and terminal.
	s, err := c.Secrets.Inject(ctx, "token", []byte("s3cret"), 0)
	Must(t, err)
	e, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, TTY: true,
		Command: []string{"sh", "-c", "cat $PAWAANPU_SECRETS_DIR/t && test -t 0 && echo ' tty'"}, SecretFiles: map[string]string{"t": s.ID}})
	Must(t, err)
	if out, code := Output(t, c, e.ID); code != 0 || !strings.Contains(out, "s3cret tty") {
		t.Errorf("unexpected output %d %q", code, out)
	}
}

// foreignRootfs contains, as /bin/sh, a program of another architecture that
// executes itself.
func foreignRootfs(t *testing.T, arch string) string {
	t.Helper()
	dir := newRootfs(t)
	src := filepath.Join(t.TempDir(), "main.go")
	Must(t, os.WriteFile(src, []byte(`package main
import ("fmt"; "os"; "os/exec"; "runtime"; "syscall")
func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		fmt.Println("child", runtime.GOARCH, os.Getuid(), syscall.Unshare(syscall.CLONE_NEWUSER) != nil)
		return
	}
	fmt.Println("parent", runtime.GOARCH, os.WriteFile("/usr/bin/new", nil, 0755))
	c := exec.Command("/bin/sh", "child")
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err := c.Run(); err != nil { fmt.Println(err); os.Exit(3) }
}
`), 0644))
	cmd := exec.Command("go", "build", "-o", filepath.Join(dir, "bin/sh"), src)
	cmd.Env = append(os.Environ(), "GOARCH="+arch, "CGO_ENABLED=0", "GO111MODULE=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("%s: %s", err, out)
	}
	return dir
}

func TestRootfsArch(t *testing.T) {
	foreign := map[string]string{"amd64": "arm64", "arm64": "riscv64"}[runtime.GOARCH]
	archs := []string{foreign}
	if runtime.GOARCH == "amd64" {
		archs = append(archs, "386")
	}
	for _, arch := range archs {
		t.Run(arch, func(t *testing.T) {
			rootfs := foreignRootfs(t, arch)
			r := Start(t, rootfsProfile(config.IsolationProfile{Rootfs: rootfs, Root: true}))
			c := r.Client("alice")
			ctx := Context(t)
			w, err := c.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{})
			if err != nil && strings.Contains(err.Error(), "need a static") {
				t.Skip(err)
			}
			Must(t, err)
			if a := w.Isolation.GetArch(); a != arch {
				t.Errorf("unexpected architecture %q", a)
			}
			out, code := rootfsSh(t, c, w.ID, "")
			if want := fmt.Sprintf("parent %s <nil>\nchild %[1]s 0 true\n", arch); code != 0 || out != want {
				t.Errorf("unexpected output %d %q", code, out)
			}
		})
	}
	t.Run("mismatch", func(t *testing.T) {
		rootfs := foreignRootfs(t, foreign)
		r := Start(t, rootfsProfile(config.IsolationProfile{Rootfs: rootfs, Arch: runtime.GOARCH}))
		_, err := r.Client("alice").Workspaces.Create(Context(t), pawaanpu.WorkspaceOptions{})
		if err == nil || !strings.Contains(err.Error(), "the architecture of the rootfs is "+foreign) {
			t.Errorf("unexpected error %v", err)
		}
	})
}

// The changes survive the restart of the daemon, the users are reused only after
// the removal and the limit of the workspaces is applied.
func TestRootfsLifecycle(t *testing.T) {
	rootfs := systemRootfs(t)
	var state string
	modify := rootfsProfile(config.IsolationProfile{Rootfs: rootfs, Root: true}, func(c *config.Config) { state = c.Agent.StateDir })
	r := Start(t, modify)
	c := r.Client("alice")
	ctx := Context(t)
	ws := Workspace(t, c)
	if out, code := rootfsSh(t, c, ws, "echo v1 > /usr/bin/tool; chown 5 /usr/bin/tool"); code != 0 {
		t.Fatal(out)
	}
	all := []string{ws}
	for range rootfsMax - 1 {
		all = append(all, Workspace(t, c))
	}
	if _, err := c.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{}); err == nil {
		t.Error("too many workspaces")
	}
	Must(t, c.Workspaces.Destroy(ctx, all[1], true))
	Workspace(t, c)

	r.Stop()
	r.StartAgent(modify)
	c = r.Client("alice")
	if out, code := rootfsSh(t, c, ws, "cat /usr/bin/tool; stat -c %u /usr/bin/tool"); code != 0 || out != "v1\n5\n" {
		t.Errorf("unexpected rootfs %d %q", code, out)
	}
	Must(t, c.Workspaces.Destroy(ctx, ws, true))
	if m, err := filepath.Glob(filepath.Join(state, "*", ws)); err != nil || len(m) > 0 {
		t.Errorf("workspace not removed: %v %v", m, err)
	}
	var st syscall.Stat_t
	Must(t, syscall.Stat(filepath.Join(rootfs, "bin/sh"), &st))
	if st.Uid != 0 {
		t.Errorf("owner of the rootfs modified: %d", st.Uid)
	}
}

func TestIsolationSelection(t *testing.T) {
	requireIsolation(t)
	r := Start(t, profile(config.IsolationProfile{}, func(c *config.Config) {
		for _, n := range []string{"build", "private"} {
			p := *c.IsolationProfiles["test"]
			c.IsolationProfiles[n] = &p
		}
		c.Transports.TCP.Access.IsolationAllowed = []string{"build"}
		c.Transports.TCP.Access.Identities = append(c.Transports.TCP.Access.Identities,
			config.IdentityPolicy{Name: "bob", IsolationAllowed: &[]string{"private"}}, config.IdentityPolicy{Name: "carol", IsolationAllowed: &[]string{}})
	}))
	ctx := Context(t)
	for _, x := range []struct {
		user, profile, want string
	}{{"alice", "", "test"}, {"alice", "test", "test"}, {"alice", "build", "build"}, {"alice", "private", ""}, {"alice", "none", ""},
		{"bob", "private", "private"}, {"bob", "build", ""},
		{"carol", "", "test"}, {"carol", "build", ""}, {"carol", "private", ""}} {
		c := r.Client(x.user)
		w, err := c.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{Isolation: x.profile})
		if x.want == "" {
			if status.Code(err) != codes.PermissionDenied {
				t.Errorf("%s %s: unexpected error %v", x.user, x.profile, err)
			}
			continue
		}
		Must(t, err)
		if p := w.Isolation.GetProfile(); p != x.want {
			t.Errorf("%s: unexpected profile %q", x.user, p)
		}
		if out, code := sh(t, c, w.ID, "echo ok"); code != 0 || out != "ok\n" {
			t.Errorf("unexpected output %d %q", code, out)
		}
	}
}
