/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package e2e tests the commands of the project.
package e2e

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"github.com/creack/pty"
)

type env struct {
	t        *testing.T
	dir      string
	vars     []string
	endpoint []string
}

func (e *env) cmd(args ...string) *exec.Cmd {
	c := exec.Command(filepath.Join(e.dir, "pawaanpuctl"), append(append([]string{}, e.endpoint...), args...)...)
	c.Env, c.Dir = append(os.Environ(), e.vars...), e.dir
	return c
}

// ctl executes pawaanpuctl and returns stdout, stderr and the exit code.
func (e *env) ctl(stdin string, args ...string) (string, string, int) {
	e.t.Helper()
	c := e.cmd(args...)
	var out, err bytes.Buffer
	c.Stdin, c.Stdout, c.Stderr = strings.NewReader(stdin), &out, &err
	rerr := c.Run()
	var ee *exec.ExitError
	if rerr != nil && !errors.As(rerr, &ee) {
		e.t.Fatal(rerr)
	}
	return out.String(), err.String(), c.ProcessState.ExitCode()
}

func (e *env) ok(args ...string) string {
	e.t.Helper()
	out, serr, code := e.ctl("", args...)
	if code != 0 {
		e.t.Fatalf("%v: exit code %d: %s", args, code, serr)
	}
	return strings.TrimSpace(out)
}

func freePorts(t *testing.T) (ans []int) {
	for i := 0; i < 3; i++ {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		Must(t, err)
		defer l.Close()
		ans = append(ans, l.Addr().(*net.TCPAddr).Port)
	}
	return
}

func TestCommands(t *testing.T) {
	dir, err := os.MkdirTemp("", "pwe")
	Must(t, err)
	defer os.RemoveAll(dir)
	Must(t, os.Chmod(dir, 0755))
	build := exec.Command("go", "build", "-o", dir, "../../cmd/...")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%s: %s", err, out)
	}
	e := &env{t: t, dir: dir}
	e.ok("pki", "-d", "pki", "ca")
	e.ok("pki", "-d", "pki", "server", "server", "127.0.0.1")
	e.ok("pki", "-d", "pki", "client", "alice")
	if _, _, code := e.ctl("", "pki", "-d", "pki", "ca"); code == 0 {
		t.Error("CA overwritten")
	}

	// The daemon and the client use the renewed certificates, with the keys of before.
	if out := e.ok("pki", "-d", "pki", "renew", "server", "--before", "30d"); !strings.Contains(out, "not renewed") {
		t.Errorf("renewed too early: %s", out)
	}
	e.ok("pki", "-d", "pki", "renew", "server", "alice")

	p := freePorts(t)
	conf := filepath.Join(dir, "config.yml")
	Must(t, os.WriteFile(conf, []byte(fmt.Sprintf(`
agent: {state_dir: %[1]s/state, runtime_dir: %[1]s/run}
transports:
  unix: {mode: "0666"}
  vsock: {enabled: false}
  tcp:
    enabled: true
    bind_address: 127.0.0.1
    ports: {control: %[2]d, data: %[3]d, events: %[4]d}
tls_profiles:
  default-mtls: {cert: %[1]s/pki/server.crt, key: %[1]s/pki/server.key, client_ca: %[1]s/pki/ca.crt}
execution: {user: "65534:65534"}
`, dir, p[0], p[1], p[2])), 0644))
	var log bytes.Buffer
	daemon := exec.Command(filepath.Join(dir, "mottainai-pawaanpu"), "daemon", "-c", conf)
	daemon.Stdout, daemon.Stderr = &log, &log
	Must(t, daemon.Start())
	stopped := false
	defer func() {
		if !stopped {
			daemon.Process.Kill()
			daemon.Wait()
		}
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	e.endpoint = []string{"-e", "unix:" + dir + "/run"}
	Eventually(t, "daemon ready", func() bool { _, _, code := e.ctl("", "health", "--timeout", "1s"); return code == 0 })

	// The credentials of the unix socket are verified over its permissions.
	if os.Geteuid() == 0 {
		c := e.cmd("health")
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65533, Gid: 65533}}
		if out, err := c.CombinedOutput(); err == nil || !strings.Contains(string(out), "not") {
			t.Errorf("user not allowed accepted: %v %s", err, out)
		} else {
			t.Logf("%s", out)
		}
	}

	// The same daemon over TCP, configured with the environment.
	e.endpoint = nil
	e.vars = []string{"PAWAANPU_ENDPOINT=tcp:127.0.0.1", fmt.Sprintf("PAWAANPU_PORTS=%d,%d,%d", p[0], p[1], p[2]),
		"PAWAANPU_CERT=pki/alice.crt", "PAWAANPU_KEY=pki/alice.key", "PAWAANPU_CA=pki/ca.crt"}
	e.ok("info")

	// The same connection with a profile, in place of the environment.
	e.ok("--profiles-file", "profiles.yml", "profile", "create", "tcp", "tcp:127.0.0.1", "--ports", strings.TrimPrefix(e.vars[1], "PAWAANPU_PORTS="),
		"--cert", "pki/alice.crt", "--key", "pki/alice.key", "--ca", "pki/ca.crt")
	conn := e.vars
	e.vars = []string{"PAWAANPU_PROFILES_FILE=profiles.yml", "PAWAANPU_ENDPOINT=tcp:192.0.2.1"}
	e.ok("-p", "tcp", "info")
	e.vars = conn

	ws := e.ok("ws", "create", "test")
	Must(t, os.MkdirAll(dir+"/src/sub", 0755))
	Must(t, os.WriteFile(dir+"/src/sub/f", []byte("data"), 0644))
	Must(t, os.WriteFile(dir+"/tok", []byte("s3cr3t"), 0600))
	e.ok("upload", ws, "src", "in")
	out, serr, code := e.ctl("", "run", "--env", "A=1", "--secret-env", "TOK=tok", ws, "--", "sh", "-c",
		`cat in/sub/f; echo " $A $TOK"; echo problem >&2; echo made > out.txt; exit 4`)
	if out != "data 1 s3cr3t\n" || serr != "problem\n" || code != 4 {
		t.Errorf("run: %q %q %d", out, serr, code)
	}
	e.ok("fetch", ws, "out.txt", "got.txt")
	if d, _ := os.ReadFile(dir + "/got.txt"); string(d) != "made\n" {
		t.Errorf("fetch: %q", d)
	}
	if out, _, _ := e.ctl("from stdin", "run", "-i", ws, "--", "cat"); out != "from stdin" {
		t.Errorf("stdin: %q", out)
	}
	if out, _, code := e.ctl("", "run", "--workspace-from", "src", "--", "cat", "sub/f"); out != "data" || code != 0 {
		t.Errorf("temporary workspace: %q %d", out, code)
	}
	if l := e.ok("ws", "ls", "--json"); strings.Count(l, "\n") != 0 {
		t.Errorf("temporary workspace not removed: %s", l)
	}

	// The detached execution survives the end of the client.
	id := e.ok("run", "-d", ws, "--", "sh", "-c", "sleep 1; echo later")
	if out := e.ok("logs", id); out != "later" {
		t.Errorf("logs: %q", out)
	}
	if out := e.ok("events", "--replay", "--execution", id); !strings.Contains(out, "execution.exited") {
		t.Errorf("events: %s", out)
	}
	id = e.ok("run", "-d", ws, "--", "sleep", "100")
	if !strings.Contains(e.ok("ps"), id) {
		t.Error("execution not listed")
	}
	e.ok("cancel", id)
	if out := e.ok("ps", "-a"); !strings.Contains(out, "cancelled") {
		t.Errorf("ps: %s", out)
	}

	// Ctrl-C cancels the command.
	c := e.cmd("run", ws, "--", "sh", "-c", "echo started; exec sleep 100")
	pr, err := c.StdoutPipe()
	Must(t, err)
	Must(t, c.Start())
	pr.Read(make([]byte, 100))
	Must(t, c.Process.Signal(syscall.SIGINT))
	_ = c.Wait()
	if c.ProcessState.ExitCode() != 130 || strings.Contains(e.ok("ps"), "running") {
		t.Errorf("interrupted: exit code %d, %s", c.ProcessState.ExitCode(), e.ok("ps"))
	}

	// Interactive terminal, with a detach and a new attach.
	term := func(args ...string) (*os.File, func(string), *exec.Cmd) {
		c := e.cmd(args...)
		f, err := pty.StartWithSize(c, &pty.Winsize{Rows: 33, Cols: 111})
		Must(t, err)
		got := "" // What follows the text found is for the next call.
		return f, func(want string) {
			t.Helper()
			buf := make([]byte, 4096)
			for !strings.Contains(got, want) {
				n, err := f.Read(buf)
				got += string(buf[:n])
				if err != nil {
					t.Fatalf("waiting %q: %v, received %q", want, err, got)
				}
			}
			_, got, _ = strings.Cut(got, want)
		}, c
	}
	f, expect, c := term("run", "-t", "--env", "PS1=ready> ", ws, "--", "sh")
	expect("ready> ")
	f.WriteString("stty size; V=kept\n")
	expect("33 111")
	expect("ready> ")
	f.Write([]byte{0x1d})
	expect("detached")
	Must(t, c.Wait())
	f.Close()
	id = strings.Fields(strings.Split(e.ok("ps"), "\n")[1])[0]
	f, expect, c = term("attach", id)
	f.WriteString("echo $V-value; exit 0\n")
	expect("kept-value")
	Must(t, c.Wait())
	f.Close()
	// A client killed without a detach.
	f, expect, c = term("run", "-t", "--env", "PS1=ready> ", ws, "--", "sh")
	expect("ready> ")
	c.Process.Kill()
	_ = c.Wait()
	f.Close()
	Eventually(t, "end of the terminal", func() bool { return !strings.Contains(e.ok("ps"), "running") })
	id = e.ok("run", "-d", "-t", ws, "--", "sh")
	f, expect, c = term("attach", id)
	f.WriteString("echo $((6*7))x; exit 6\n")
	expect("42x")
	_ = c.Wait()
	f.Close()
	if c.ProcessState.ExitCode() != 6 {
		t.Errorf("attach: exit code %d", c.ProcessState.ExitCode())
	}
	// The shell on a temporary workspace, removed at the end.
	before := e.ok("ws", "ls")
	f, expect, c = term("shell", "--shell", "sh", "--env", "PS1=shell> ")
	expect("shell> ")
	f.WriteString("stty size; pwd; exit 3\n")
	expect("33 111")
	expect("workspaces/")
	_ = c.Wait()
	f.Close()
	if c.ProcessState.ExitCode() != 3 || e.ok("ws", "ls") != before {
		t.Errorf("shell: exit code %d, workspaces %q", c.ProcessState.ExitCode(), e.ok("ws", "ls"))
	}
	// The default shell, left running and resumed.
	f, expect, c = term("shell", ws)
	f.WriteString("V=kept; echo $((40+2))x\n")
	expect("42x")
	f.Write([]byte{0x1d})
	expect("pawaanpuctl attach ")
	Must(t, c.Wait())
	f.Close()
	id = strings.Fields(strings.Split(e.ok("ps"), "\n")[1])[0]
	f, expect, c = term("attach", id)
	f.WriteString("echo $V-value; exit\n")
	expect("kept-value")
	Must(t, c.Wait())
	f.Close()
	if _, serr, code := e.ctl("ls\n", "shell", ws); code == 0 || !strings.Contains(serr, "requires a terminal") {
		t.Errorf("shell without a terminal: %d %s", code, serr)
	}
	e.ok("ws", "rm", ws)

	stopped = true
	Must(t, daemon.Process.Signal(syscall.SIGTERM))
	if err := daemon.Wait(); err != nil {
		t.Errorf("daemon: %v", err)
	}
	if strings.Contains(log.String(), "s3cr3t") {
		t.Error("secret on the log of the daemon")
	}
}
