/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package integration

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/agent"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// hooked returns a daemon with hooks, not started, and a function that reads a
// file written by them.
func hooked(t *testing.T, modify func(c *config.Config, script func(string) string)) (*config.Config, *syncBuffer, func(string) string) {
	dir, n := t.TempDir(), 0
	cfg := config.New(nil)
	Must(t, cfg.Load(""))
	cfg.File = "/etc/test.yml"
	cfg.Agent.StateDir, cfg.Agent.RuntimeDir = dir+"/state", dir+"/run"
	cfg.Transports.Unix.Directory = dir + "/run"
	cfg.IsolationProfilesDir = dir + "/profiles"
	cfg.Transports.Vsock.Enabled = false
	cfg.Execution.User = "65534:65534"
	cfg.IsolationProfiles = map[string]*config.IsolationProfile{"a": {Mode: "workspace", Network: "netns:pwn-test"}}
	modify(cfg, func(s string) string {
		n++
		f := filepath.Join(dir, "hook"+string(rune('0'+n)))
		Must(t, os.WriteFile(f, []byte("#!/bin/sh\ncd "+dir+"\n"+s), 0755))
		return f
	})
	Must(t, cfg.Validate())
	return cfg, &syncBuffer{}, func(f string) string {
		data, _ := os.ReadFile(filepath.Join(dir, f))
		return string(data)
	}
}

func TestHooksOrder(t *testing.T) {
	t.Setenv("MOTTAINAI_PAWAANPU_TEST", "secret")
	cfg, log, read := hooked(t, func(c *config.Config, script func(string) string) {
		// The sockets don't exist in both cases.
		s := script(`test ! -e run/control.sock || echo socket >> calls
echo "$1 $PAWAANPU_ACTION $PAWAANPU_CONFIG $PAWAANPU_NETWORKS $# ${MOTTAINAI_PAWAANPU_TEST:-clean}" >> calls
test "$PAWAANPU_STATE_DIR" = "$PWD/state" && test "$PAWAANPU_RUNTIME_DIR" = "$PWD/run" || echo dirs >> calls
sleep 20 & echo $! > pid # The end of the script must be enough.
`)
		c.Hooks.Start = []config.HookConfig{{Path: script("echo broken; exit 3"), OnError: "continue"}, {Path: s}}
		c.Hooks.Stop = []config.HookConfig{{Path: script("echo failed stop >> calls; exit 4")}, {Path: s}}
	})
	begin := time.Now()
	a, err := agent.New(t.Context(), cfg, log)
	Must(t, err)
	Must(t, a.Start())
	// Another daemon on the same directory doesn't execute them.
	if _, err := agent.New(t.Context(), cfg, &syncBuffer{}); err == nil || !strings.Contains(err.Error(), "another daemon") {
		t.Errorf("unexpected error %v", err)
	}
	c, err := pawaanpu.Dial(Context(t), pawaanpu.Endpoint{Transport: "unix", Directory: cfg.Agent.RuntimeDir}, pawaanpu.Options{})
	Must(t, err)
	c.Close()
	Must(t, a.Stop())
	want := "start start /etc/test.yml pwn-test 1 clean\nfailed stop\nstop stop /etc/test.yml pwn-test 1 clean\n"
	if s := read("calls"); s != want {
		t.Errorf("unexpected calls:\n%s", s)
	}
	if time.Since(begin) > 10*time.Second {
		t.Error("waited for the processes in background")
	}
	for _, s := range []string{`"output":"broken"`, "exit status 3", "exit status 4", "hook executed", `"duration"`} {
		if !strings.Contains(log.String(), s) {
			t.Errorf("%s isn't on the log: %s", s, log)
		}
	}
}

func TestHooksFailure(t *testing.T) {
	for name, x := range map[string]struct{ script, text string }{
		"exit":    {"exit 5", "exit status 5"},
		"timeout": {"sleep 30 & echo $! > pid; wait", "timeout after 1s"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, log, read := hooked(t, func(c *config.Config, script func(string) string) {
				c.Hooks.Start = []config.HookConfig{{Path: script(x.script), Timeout: time.Second}, {Path: script("echo other > calls")}}
				c.Hooks.Stop = []config.HookConfig{{Path: script("echo stop > calls")}}
			})
			if _, err := agent.New(t.Context(), cfg, log); err == nil || !strings.Contains(err.Error(), x.text) {
				t.Fatalf("unexpected error %v", err)
			}
			if s := read("calls"); s != "" {
				t.Errorf("unexpected calls %s", s)
			}
			terminated(t, read("pid"))
			// The directory isn't locked.
			cfg.Hooks.Start = nil
			a, err := agent.New(t.Context(), cfg, log)
			Must(t, err)
			Must(t, a.Start())
			Must(t, a.Stop())
		})
	}
}

// The end of the daemon interrupts the script, also with continue.
func TestHooksInterrupted(t *testing.T) {
	cfg, log, read := hooked(t, func(c *config.Config, script func(string) string) {
		c.Hooks.Start = []config.HookConfig{{Path: script("sleep 30 & echo $! > pid; wait"), OnError: "continue"}}
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := agent.New(ctx, cfg, log); done <- err }()
	Eventually(t, "start of the hook", func() bool { return strings.HasSuffix(read("pid"), "\n") })
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("the daemon is started")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hook not interrupted")
	}
	terminated(t, read("pid"))
}

func terminated(t *testing.T, pid string) {
	if pid = strings.TrimSpace(pid); pid == "" {
		return
	}
	Eventually(t, "end of the process "+pid, func() bool {
		stat, err := os.ReadFile("/proc/" + pid + "/stat")
		return err != nil || strings.Contains(string(stat), ") Z ")
	})
}
