/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

func limited(t *testing.T, key string, err error) {
	t.Helper()
	if !pawaanpu.IsExhausted(err) || !strings.Contains(err.Error(), key) {
		t.Errorf("expected the limit %s, got %v", key, err)
	}
}

// A client can't use the resources of the others.
func TestIdentityLimits(t *testing.T) {
	r := Start(t, func(c *config.Config) {
		c.Limits.PerIdentity = config.IdentityLimits{MaxSessions: 3, MaxExecutions: 2, MaxTransfers: 1, MaxWorkspaces: 2, MaxSecrets: 2}
		three := 3
		c.Policies = map[string]*config.PolicyConfig{"ci": {Allow: []string{"*"}, Limits: &config.PolicyLimits{MaxWorkspaces: &three}}}
		a := &c.Transports.TCP.Access
		a.Admins, a.Identities = []string{"admin"}, []config.IdentityPolicy{{Name: "ci", Policy: "ci"}}
	})
	alice, bob, ctx := r.Client("alice"), r.Client("bob"), Context(t)
	create := func(c *pawaanpu.Client) error {
		_, err := c.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{})
		return err
	}
	ws, second := Workspace(t, alice), Workspace(t, alice)
	limited(t, "max_workspaces", create(alice))
	Must(t, create(bob))
	Must(t, alice.Workspaces.Destroy(ctx, second, false))
	Must(t, create(alice))

	ci, admin := r.Client("ci"), r.Client("admin")
	for i := 0; i < 3; i++ {
		Must(t, create(ci))
	}
	limited(t, "max_workspaces is 3", create(ci))
	for i := 0; i < 4; i++ {
		Must(t, create(admin))
	}

	// The executions finished aren't counted.
	a := Shell(t, alice, ws, "sleep 60")
	Shell(t, alice, ws, "sleep 60")
	start := func() error {
		_, err := alice.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"true"}})
		return err
	}
	limited(t, "max_executions", start())
	Must(t, alice.Execution.Cancel(ctx, a.ID))
	Eventually(t, "execution finished", func() bool { return start() == nil })

	in, out := io.Pipe()
	sent := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		sent <- alice.Files.Write(ctx, ws, "slow", in, pawaanpu.WithStarted(func(string) { close(started) }))
	}()
	<-started
	limited(t, "max_transfers", alice.Files.Write(ctx, ws, "x", strings.NewReader("x")))
	out.Close()
	Must(t, <-sent)
	Must(t, alice.Files.Write(ctx, ws, "x", strings.NewReader("x")))

	s, err := alice.Secrets.Inject(ctx, "a", []byte("x"), 0)
	Must(t, err)
	_, err = alice.Secrets.Inject(ctx, "b", []byte("x"), 0)
	Must(t, err)
	_, err = alice.Secrets.Inject(ctx, "c", []byte("x"), 0)
	limited(t, "max_secrets", err)
	Must(t, alice.Secrets.Revoke(ctx, s.ID))
	_, err = alice.Secrets.Inject(ctx, "c", []byte("x"), 0)
	Must(t, err)

	r.Client("alice")
	last := r.Client("alice")
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err = pawaanpu.Dial(dctx, r.TCP(), r.Options("alice"))
	limited(t, "max_sessions", err)
	Must(t, last.Close())
	r.Client("alice")
	r.Client("bob")
}

func TestWorkspaceLimits(t *testing.T) {
	r := Start(t, func(c *config.Config) {
		c.Limits.PerIdentity.MaxWorkspaces, c.Workspaces.MaxWorkspaces = 5, 7
	})
	ctx := Context(t)
	create := func(c *pawaanpu.Client) int {
		var ok atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Go(func() {
				if _, err := c.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{}); err == nil {
					ok.Add(1)
				} else if !pawaanpu.IsExhausted(err) {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		return int(ok.Load())
	}
	alice := r.Client("alice")
	if n := create(alice); n != 5 {
		t.Errorf("%d workspaces created at the same time instead of 5", n)
	}
	if n := create(r.Client("bob")); n != 2 {
		t.Errorf("%d workspaces created at the same time instead of the 2 of the daemon", n)
	}
	// They survive a restart and are counted.
	alice.Close()
	r.Stop()
	r.StartAgent(func(c *config.Config) { c.Limits.PerIdentity.MaxWorkspaces = 5 })
	alice = r.Client("alice")
	if n := create(alice); n != 0 {
		t.Errorf("%d workspaces created over the limit after a restart", n)
	}
}

func TestIdleConnections(t *testing.T) {
	r := Start(t, func(c *config.Config) { c.Limits.PerConnection.IdleTimeout = time.Second })
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	for i := 0; i < 2; i++ {
		time.Sleep(2500 * time.Millisecond)
		Must(t, c.Files.Write(ctx, ws, "x", strings.NewReader("x")))
	}
	// A connection with a request isn't idle.
	e := Shell(t, c, ws, "sleep 3; echo end")
	if out, code := Output(t, c, e.ID); out != "end\n" || code != 0 {
		t.Errorf("unexpected result %q %d", out, code)
	}
}

// Who doesn't complete the handshake doesn't keep the connection.
func TestHandshakeTimeout(t *testing.T) {
	r := Start(t, func(c *config.Config) { c.Limits.PerConnection.HandshakeTimeout = time.Second })
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", r.Ports.Control))
	Must(t, err)
	defer c.Close()
	Must(t, c.SetReadDeadline(time.Now().Add(10*time.Second)))
	start := time.Now()
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("connection still open: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("closed after %s", d)
	}
}
