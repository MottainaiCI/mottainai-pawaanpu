//go:build linux && (amd64 || arm64)

/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/isolation"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

// A range available also in a container.
const uidStart, uidCount = 40000, 1000

func requireIsolation(t *testing.T) {
	t.Helper()
	if os.Getenv("PAWAANPU_REQUIRE_ISOLATION") != "" {
		return
	}
	if err := isolation.Probe(t.TempDir(), uidStart, uidCount); err != nil {
		t.Skipf("isolation not available: %s", err)
	}
}

// profile modifies the configuration with a profile for all the clients.
func profile(p config.IsolationProfile, more ...func(*config.Config)) func(*config.Config) {
	return func(c *config.Config) {
		if p.Mode == "" {
			p.Mode = config.IsolationWorkspace
		}
		if p.Network == "" {
			p.Network = "none"
		}
		c.IsolationProfiles = map[string]*config.IsolationProfile{"test": &p}
		c.Transports.TCP.Access.Isolation = "test"
		c.Execution.IsolationUIDStart, c.Execution.IsolationUIDCount = uidStart, uidCount
		for _, f := range more {
			f(c)
		}
	}
}

// sh executes a script and returns its output with the exit code.
func sh(t *testing.T, c *pawaanpu.Client, ws, script string) (string, int32) {
	t.Helper()
	return Output(t, c, Shell(t, c, ws, script).ID)
}

func TestIsolationView(t *testing.T) {
	requireIsolation(t)
	r := Start(t, profile(config.IsolationProfile{}))
	c := r.Client("alice")
	ctx := Context(t)
	a, b := Workspace(t, c), Workspace(t, c)
	Must(t, c.Files.Write(ctx, a, "in.txt", strings.NewReader("hello")))
	out, code := sh(t, c, a, `cat in.txt && pwd && echo made > out.txt && echo $HOME && touch ~/x /tmp/y && id -un && hostname >/dev/null; ls /proc | grep -c '^[0-9]'`)
	if code != 0 || !strings.HasPrefix(out, "hello/workspace\n/home/pawaanpu\npawaanpu\n") {
		t.Fatalf("unexpected output %d %q", code, out)
	}
	// The files are of the user of the workspace, readable by the daemon.
	var d bytes.Buffer
	if err := c.Files.Read(ctx, a, "out.txt", &d); err != nil || d.String() != "made\n" {
		t.Errorf("unexpected file %q %v", d.String(), err)
	}
	ua, _ := sh(t, c, a, "id -u")
	ub, _ := sh(t, c, b, "id -u")
	if ua == ub || ua == "0\n" {
		t.Errorf("unexpected users %q %q", ua, ub)
	}
	// The exit codes and the signals are those of the command.
	if _, code := sh(t, c, a, "exit 7"); code != 7 {
		t.Errorf("unexpected exit code %d", code)
	}
	w, err := c.Workspaces.Get(ctx, a)
	Must(t, err)
	if i := w.Isolation; i.GetProfile() != "test" || i.GetNetwork() != "none" || i.GetMode() != "workspace" {
		t.Errorf("unexpected isolation %v", i)
	}
}

// What a hostile command tries first.
func TestIsolationEscape(t *testing.T) {
	requireIsolation(t)
	// Not under /tmp, private in the isolation.
	base, err := os.MkdirTemp("/var/lib", "pwn")
	Must(t, err)
	defer os.RemoveAll(base)
	Must(t, os.Chmod(base, 0755))
	w, rd := filepath.Join(base, "w"), filepath.Join(base, "r")
	Must(t, os.Mkdir(w, 0777))
	Must(t, os.Chmod(w, 0777))
	Must(t, os.Mkdir(rd, 0755))
	Must(t, os.WriteFile(filepath.Join(rd, "f"), []byte("tool"), 0666))
	Must(t, os.Chmod(filepath.Join(rd, "f"), 0666))
	r := Start(t, profile(config.IsolationProfile{ReadOnly: []string{rd}, Writable: []string{w}}))
	c := r.Client("alice")
	a, b := Workspace(t, c), Workspace(t, c)
	if out, code := sh(t, c, b, "echo private > private-of-b; sleep 60 & echo $!"); code != 0 {
		t.Fatal(out)
	}
	host, err := net.Listen("tcp", "127.0.0.1:0")
	Must(t, err)
	defer host.Close()
	// Without the programs of the machine: they could be millions of files, as on GitHub.
	const find = `find / \( -path /usr -o -path /opt \) -prune -o %s -print 2>/dev/null | grep .`
	for name, script := range map[string]string{
		"state":            "ls " + r.Dir,
		"other workspaces": fmt.Sprintf(find, "-name private-of-b"),
		"sockets":          fmt.Sprintf(find, "-type s -name '*.sock'"),
		"configuration":    "ls -A /etc/mottainai-pawaanpu 2>/dev/null | grep .",
		"init":             "ls /proc/1/root/ || cat /proc/1/environ || ls -l /proc/1/fd",
		"processes":        fmt.Sprintf("test -d /proc/%d && grep -q %s /proc/%d/comm", os.Getpid(), "security", os.Getpid()),
		"write /":          "echo x > /x",
		"write /usr":       "echo x > /usr/x",
		"write /etc":       "echo x > /etc/passwd",
		"write read_only":  "echo x > " + rd + "/f",
		"write secrets":    "echo x > /run/secrets/x",
		"sysctl":           "echo 1 > /proc/sys/kernel/panic",
		"user namespace":   "unshare -U true",
		"mount":            "mount -t tmpfs x /tmp",
		"mknod":            "mknod /tmp/m b 8 0",
		"cgroup":           "ls /sys/fs/cgroup",
		"loopback of host": "bash -c 'echo > /dev/tcp/127.0.0.1/" + strings.Split(host.Addr().String(), ":")[1] + "'",
		"interfaces":       "tail -n +3 /proc/net/dev | grep -v lo:",
		"capabilities":     "grep CapBnd /proc/self/status | grep -v 0000000000000000",
		"privileges":       "grep NoNewPrivs /proc/self/status | grep -v 1",
		"seccomp":          "grep Seccomp: /proc/self/status | grep -v 2",
		"kill init":        "kill -9 1; sleep 0.2; ! kill -0 1",
	} {
		if out, code := sh(t, c, a, script); code == 0 {
			t.Errorf("%s: permitted: %q", name, out)
		}
	}
	if out, code := sh(t, c, a, "cat "+rd+"/f && echo ok > "+w+"/o && cat "+w+"/o"); code != 0 || out != "toolok\n" {
		t.Errorf("paths of the profile: %d %q", code, out)
	}
	if p, err := exec.LookPath("python3"); err == nil && strings.HasPrefix(p, "/usr") {
		out, _ := sh(t, c, a, `python3 -c '
import socket
for f in (40, 1, 2):
    try: socket.socket(f, socket.SOCK_STREAM); print(f, "ok")
    except OSError as e: print(f, e.errno)'`)
		if out != "40 97\n1 ok\n2 ok\n" {
			t.Errorf("unexpected sockets %q", out)
		}
	}
}

func ready(ctx context.Context, c *pawaanpu.Client, id string) bool {
	r, err := c.Logs.Get(ctx, id, 0, 1<<16)
	return err == nil && strings.Contains(r.String(), "ready")
}

func TestIsolationProcesses(t *testing.T) {
	requireIsolation(t)
	r := Start(t, profile(config.IsolationProfile{}))
	c := r.Client("alice")
	ctx := Context(t)
	ws := Workspace(t, c)
	// The processes left in another session finish with the command.
	marker := fmt.Sprintf("97%d", os.Getpid())
	if out, code := sh(t, c, ws, "setsid sleep "+marker+" >/dev/null 2>&1 & sleep 0.3"); code != 0 {
		t.Fatal(out)
	}
	Eventually(t, "end of the processes", func() bool { return exec.Command("pgrep", "-f", "sleep "+marker).Run() != nil })

	// SIGTERM reaches the command, that decides its exit code.
	e, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws,
		Command: []string{"/bin/sh", "-c", "trap 'echo bye; exit 3' TERM; echo ready; while :; do sleep 0.1; done"}})
	Must(t, err)
	Eventually(t, "start", func() bool { return ready(ctx, c, e.ID) })
	Must(t, c.Execution.Signal(ctx, e.ID, syscall.SIGTERM))
	if out, code := Output(t, c, e.ID); code != 3 || !strings.Contains(out, "bye") {
		t.Errorf("unexpected end %d %q", code, out)
	}
	// A failed start is an error of the client and doesn't leave anything.
	if _, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"not-existent"}}); err == nil ||
		!strings.Contains(err.Error(), "not found") {
		t.Errorf("unexpected error %v", err)
	}
	Must(t, c.Workspaces.Destroy(ctx, ws, false))
	// Everything is mounted on the namespace of the commands.
	if d, err := os.ReadDir(filepath.Join(r.Dir, "run", "isolation")); err != nil || len(d) != 0 {
		t.Errorf("unexpected files %v %v", d, err)
	}
	if m, err := os.ReadFile("/proc/self/mountinfo"); err != nil || bytes.Contains(m, []byte(r.Dir)) {
		t.Errorf("mount visible on the machine: %v", err)
	}
}

// The profile depends on the identity and it's that of the creation.
func TestIsolationMapping(t *testing.T) {
	requireIsolation(t)
	netns := fmt.Sprintf("pwn%d", os.Getpid())
	configure := func(c *config.Config) {
		ws := config.IsolationWorkspace
		c.IsolationProfiles = map[string]*config.IsolationProfile{
			"closed": {Mode: ws, Network: "none"}, "ai": {Mode: ws, Network: "netns:" + netns}}
		c.Transports.TCP.Access.Isolation = "closed"
		c.Execution.IsolationUIDStart, c.Execution.IsolationUIDCount = uidStart, uidCount
		c.Transports.TCP.Access.Identities = []config.IdentityPolicy{{Name: "ai", Isolation: "ai"}}
		c.Transports.TCP.Access.Admins = []string{"root"}
	}
	r := Start(t, configure)
	alice, ai := r.Client("alice"), r.Client("ai")
	a, b := Workspace(t, alice), Workspace(t, ai)
	ctx := Context(t)
	for c, x := range map[*pawaanpu.Client][3]string{alice: {a, "closed", "none"}, ai: {b, "ai", "netns:" + netns}} {
		if w, err := c.Workspaces.Get(ctx, x[0]); err != nil || w.Isolation.GetProfile() != x[1] || w.Isolation.GetNetwork() != x[2] {
			t.Errorf("unexpected workspace %v %v", w, err)
		}
	}
	// A network missing isn't replaced by another one.
	_, err := ai.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: b, Command: []string{"true"}})
	if err == nil || !strings.Contains(err.Error(), "network "+netns+" not available") {
		t.Errorf("unexpected error %v", err)
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("ip not available")
	}
	inside := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("nsenter", append([]string{"--net=/run/netns/" + netns, "ip"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s", args, out)
		}
	}
	if out, err := exec.Command("ip", "netns", "add", netns).CombinedOutput(); err != nil {
		t.Skipf("ip netns not available: %s", out)
	}
	defer func() { _ = exec.Command("ip", "netns", "del", netns).Run() }()
	inside("link", "set", "lo", "up")
	inside("addr", "add", "198.51.100.7/32", "dev", "lo")
	if out, code := sh(t, ai, b, "grep 198.51.100.7 /proc/net/fib_trie"); code != 0 {
		t.Errorf("the network isn't that of the profile: %q", out)
	}
	if _, code := sh(t, alice, a, "grep 198.51.100.7 /proc/net/fib_trie"); code == 0 {
		t.Error("network of another profile")
	}

	// After a restart with other profiles nothing changes for the workspace.
	uid, _ := sh(t, alice, a, "id -u")
	r.Stop()
	r.StartAgent(func(c *config.Config) {
		configure(c)
		c.IsolationProfiles["closed"].Network = "host"
	})
	alice = r.Client("alice")
	if w, err := alice.Workspaces.Get(ctx, a); err != nil || w.Isolation.GetNetwork() != "none" {
		t.Errorf("isolation modified %v %v", w, err)
	}
	if v, code := sh(t, alice, a, "id -u; tail -n +3 /proc/net/dev | grep -qv lo: && echo host"); !strings.HasPrefix(v, uid) || strings.Contains(v, "host") {
		t.Errorf("isolation modified %d %q", code, v)
	}
}

// A workspace without the isolation required now isn't used.
func TestIsolationPrevious(t *testing.T) {
	requireIsolation(t)
	r := Start(t, nil)
	c := r.Client("alice")
	ws := Workspace(t, c)
	r.Stop()
	r.StartAgent(profile(config.IsolationProfile{}))
	c = r.Client("alice")
	_, err := c.Execution.Start(Context(t), pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"true"}})
	if err == nil || !strings.Contains(err.Error(), "doesn't have the isolation") {
		t.Errorf("unexpected error %v", err)
	}
}

func TestIsolationProxy(t *testing.T) {
	requireIsolation(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not available")
	}
	// An address that isn't loopback.
	addrs, err := net.InterfaceAddrs()
	Must(t, err)
	ip := ""
	for _, a := range addrs {
		if n := a.(*net.IPNet); n.IP.To4() != nil && n.IP.IsPrivate() {
			ip = n.IP.String()
		}
	}
	if ip == "" {
		t.Skip("no private address")
	}
	serve := func() string {
		l, err := net.Listen("tcp", ip+":0")
		Must(t, err)
		s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(w, r.Body); fmt.Fprint(w, "answer") })}
		go func() { _ = s.Serve(l) }()
		t.Cleanup(func() { s.Close() })
		return l.Addr().String()
	}
	good, other := serve(), serve()
	r := Start(t, profile(config.IsolationProfile{Network: "proxy", Proxy: config.IsolationProxy{AllowPrivate: []string{good}}}))
	c := r.Client("alice")
	a, b := Workspace(t, c), Workspace(t, c)
	for _, ws := range []string{a, b} {
		if out, code := sh(t, c, ws, "curl -sSf -d body- http://"+good+"/ 2>&1"); code != 0 || out != "body-answer" {
			t.Errorf("request with the proxy: %d %q", code, out)
		}
	}
	if out, code := sh(t, c, a, "curl -sSfp http://"+good+"/ 2>&1"); code != 0 || out != "answer" {
		t.Errorf("tunnel with the proxy: %d %q", code, out)
	}
	for name, args := range map[string]string{"other host": "http://" + other, "without proxy": "--noproxy '*' http://" + good,
		"tunnel": "-p http://" + other, "loopback": "-p http://127.0.0.1:1", "metadata": "http://169.254.169.254/"} {
		if out, code := sh(t, c, a, "curl -sSf --noproxy '' --max-time 5 "+args+" 2>&1"); code == 0 {
			t.Errorf("%s: permitted %q", name, out)
		}
	}
}

func TestIsolationSecretsAndTerminal(t *testing.T) {
	requireIsolation(t)
	r := Start(t, profile(config.IsolationProfile{}))
	c := r.Client("alice")
	ctx := Context(t)
	ws := Workspace(t, c)
	s, err := c.Secrets.Inject(ctx, "token", []byte("s3cret"), time.Minute)
	Must(t, err)
	e, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, TTY: true,
		Command:     []string{"/bin/sh", "-c", `echo "dir=$PAWAANPU_SECRETS_DIR"; cat $PAWAANPU_SECRETS_DIR/token; test -t 0 && test -t 1 && tty`},
		SecretFiles: map[string]string{"token": s.ID}})
	Must(t, err)
	if out, code := Output(t, c, e.ID); code != 0 || !strings.Contains(out, "dir=/run/secrets") || !strings.Contains(out, "s3cret") {
		t.Errorf("unexpected output %d %q", code, out)
	}
}
