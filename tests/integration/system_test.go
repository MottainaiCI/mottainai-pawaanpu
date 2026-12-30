/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package integration

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/isolation"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/vsock"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

// With the cgroups also the processes that leave the process group are
// terminated.
func TestCgroup(t *testing.T) {
	t.Run("default", func(t *testing.T) { testCgroup(t, false) })
	t.Run("isolation", func(t *testing.T) { testCgroup(t, true) })
}

func testCgroup(t *testing.T, isolated bool) {
	parent := "/sys/fs/cgroup/pawaanpu-test-" + strconv.Itoa(os.Getpid())
	if err := os.Mkdir(parent, 0755); err != nil {
		t.Skip("cgroups v2 not available: ", err)
	}
	defer os.Remove(parent)
	if _, err := os.Stat(parent + "/cgroup.kill"); err != nil {
		t.Skip("cgroups v2 not available: ", err)
	}
	const uid, users = 41000, 100
	if isolated {
		if err := isolation.Probe(t.TempDir(), uid, users); err != nil {
			t.Skip("isolation not available: ", err)
		}
	}
	r := Start(t, func(c *config.Config) {
		c.Execution.CgroupParent = parent
		if isolated {
			c.Execution.IsolationUIDStart, c.Execution.IsolationUIDCount = uid, users
			c.IsolationProfiles = map[string]*config.IsolationProfile{"test": {Mode: config.IsolationWorkspace, Network: "none"}}
			c.Transports.TCP.Access.Isolation = "test"
		}
	})
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	out, _ := Output(t, c, Shell(t, c, ws, `setsid sh -c 'echo $$ > pid; exec sleep 100' & while [ ! -s pid ]; do sleep 0.02; done; cat pid`).ID)
	pid, err := strconv.Atoi(strings.TrimSpace(out))
	Must(t, err)
	if !isolated { // Otherwise the pid is that of the namespace.
		Eventually(t, "end of the daemonized process", func() bool { return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) })
	}
	// That of the workspace remains, without those of the executions.
	Eventually(t, "cgroup of the execution removed", func() bool {
		d, err := os.ReadDir(filepath.Join(parent, ws))
		Must(t, err)
		for _, e := range d {
			if e.IsDir() {
				return false
			}
		}
		return true
	})

	defer func() {
		Must(t, c.Workspaces.Destroy(ctx, ws, true))
		if _, err := os.Stat(filepath.Join(parent, ws)); !os.IsNotExist(err) {
			t.Errorf("cgroup of the workspace not removed: %v", err)
		}
	}()
	limits := pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"sh", "-c", "i=0; while [ $i -lt 40 ]; do sleep 1 & i=$((i+1)); done; wait"}, PidsLimit: 4}
	e, err := c.Execution.Start(ctx, limits)
	data, _ := os.ReadFile(parent + "/cgroup.controllers")
	if !strings.Contains(string(data), "pids") {
		if err == nil {
			t.Error("limit accepted without the controller")
		}
		t.Log("the limits are not verified: controllers not available on this host")
		return
	}
	Must(t, err)
	st, err := c.Execution.Wait(ctx, e.ID)
	Must(t, err)
	if st.Success() {
		t.Error("limit of the pids not applied")
	}
}

// A limit must never be silently ignored.
func TestLimitsWithoutCgroup(t *testing.T) {
	r := Start(t, nil)
	c := r.Client("alice")
	if _, err := c.Execution.Start(Context(t), pawaanpu.ExecutionOptions{WorkspaceID: Workspace(t, c),
		Command: []string{"true"}, MemoryLimit: 1 << 30}); err == nil {
		t.Error("limit accepted without the cgroups")
	}
}

// The connections use the vsock loopback, if available. With a virtual machine
// use tests/e2e/smoke.sh.
func TestVsock(t *testing.T) {
	const base = 45170
	l, err := vsock.Listen(base)
	if err != nil {
		t.Skip("vsock not available: ", err)
	}
	accepted := make(chan error, 1)
	go func() { _, err := l.Accept(); accepted <- err }()
	time.Sleep(50 * time.Millisecond)
	Must(t, l.Close())
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("accept blocked after the close")
	}
	r := Start(t, func(c *config.Config) {
		c.Transports.Vsock.Enabled = true
		c.Transports.Vsock.Ports = config.PlanePorts{Control: base, Data: base + 1, Events: base + 2}
	})
	h, err := r.Client("alice").Runtime.Health(Context(t))
	Must(t, err)
	n := 0
	for _, i := range h.Listeners {
		if i.Transport == "vsock" && i.Serving {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d vsock listeners: %v", n, h)
	}
	conn, err := vsock.Dial(Context(t), 1, base)
	if err != nil {
		t.Log("connection not verified, vsock loopback not available: ", err)
		return
	}
	conn.Close()
	c := r.Dial(pawaanpu.Endpoint{Transport: "vsock", CID: 1,
		Ports: pawaanpu.PlanePorts{Control: base, Data: base + 1, Events: base + 2}}, r.Options("alice"))
	defer t.Log("connection verified with the vsock loopback")
	if out, _ := Output(t, c, Shell(t, c, Workspace(t, c), "echo vsock").ID); out != "vsock\n" {
		t.Errorf("unexpected output %q", out)
	}
}

// The runtime closes the connections without a TLS handshake and remains
// available.
func TestIdleConnections(t *testing.T) {
	r := Start(t, func(c *config.Config) { c.Transports.TCP.Access.MaxConnections = 6 })
	c := r.Client("alice")
	for i := 0; i < 20; i++ {
		n, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(r.Ports.Control))))
		Must(t, err)
		defer n.Close()
	}
	Workspace(t, c) // The established connections still work.
	if _, err := c.Runtime.Health(Context(t)); err != nil {
		t.Error(err)
	}
}
