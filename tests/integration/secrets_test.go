/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package integration

import (
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func code(t *testing.T, what string, err error, want codes.Code) {
	t.Helper()
	if status.Code(err) != want {
		t.Errorf("%s: %v instead of %s", what, err, want)
	}
}

func TestSecretOfWorkspace(t *testing.T) {
	r := Start(t, func(c *config.Config) { c.Secrets.MaxTTL = time.Hour })
	c, bob, ctx := r.Client("alice"), r.Client("bob"), Context(t)
	ws, other := Workspace(t, c), Workspace(t, c)
	in := pawaanpu.ForWorkspace(ws)

	_, err := c.Secrets.Inject(ctx, "token", []byte("x"), 2*time.Hour)
	code(t, "duration over the limit", err, codes.InvalidArgument)
	_, err = c.Secrets.Inject(ctx, "token", []byte("x"), 0, pawaanpu.Replacing())
	code(t, "replace without a workspace", err, codes.InvalidArgument)
	_, err = bob.Secrets.Inject(ctx, "token", []byte("x"), 0, in)
	code(t, "workspace of another client", err, codes.NotFound)

	s, err := c.Secrets.Inject(ctx, "token", []byte("first"), time.Minute, in)
	Must(t, err)
	if s.WorkspaceId != ws || s.Replaced {
		t.Errorf("unexpected secret %v", s)
	}
	_, err = c.Secrets.Inject(ctx, "token", []byte("x"), 0, in)
	code(t, "same name", err, codes.AlreadyExists)
	_, err = c.Secrets.Inject(ctx, "token", []byte("x"), 0, pawaanpu.ForWorkspace(other))
	Must(t, err)
	for i := 0; i < 2; i++ { // Without a workspace the names aren't unique.
		_, err = c.Secrets.Inject(ctx, "token", []byte("x"), 0)
		Must(t, err)
	}
	_, err = c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: other, Command: []string{"true"}, SecretEnv: map[string]string{"X": s.ID}})
	code(t, "execution of another workspace", err, codes.FailedPrecondition)
	o := Shell(t, c, other, "sleep 60")
	_, err = c.Secrets.Attach(ctx, s.ID, o.ID, "x")
	code(t, "attach to another workspace", err, codes.FailedPrecondition)
	Must(t, c.Execution.Cancel(ctx, o.ID))

	e, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws,
		Command:   []string{"sh", "-c", `f=$PAWAANPU_SECRETS_DIR/f; cat $f; while [ "$(cat $f)" = first ]; do sleep 0.02; done; echo " $(cat $f) $TOKEN $(stat -c %a $f)"`},
		SecretEnv: map[string]string{"TOKEN": s.ID}, SecretFiles: map[string]string{"f": s.ID}})
	Must(t, err)
	Eventually(t, "first value", func() bool {
		l, err := c.Logs.Get(ctx, e.ID, 0, 0)
		return err == nil && len(l.Messages) > 0
	})
	n, err := c.Secrets.Inject(ctx, "token", []byte("second"), time.Hour, in, pawaanpu.Replacing())
	Must(t, err)
	if n.ID != s.ID || !n.Replaced || !n.ExpiresAt.AsTime().After(s.ExpiresAt.AsTime()) || strings.Join(n.OutdatedExecutionIds, " ") != e.ID {
		t.Errorf("unexpected secret %v", n)
	}
	if out, _ := Output(t, c, e.ID); out != "first second first 400\n" {
		t.Errorf("unexpected output %q", out)
	}
	Eventually(t, "execution forgotten", func() bool {
		st, err := c.Secrets.Status(ctx, s.ID)
		return err == nil && len(st.OutdatedExecutionIds) == 0
	})
	e, err = c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"sh", "-c", "echo $TOKEN"}, SecretEnv: map[string]string{"TOKEN": s.ID}})
	Must(t, err)
	if out, _ := Output(t, c, e.ID); out != "second\n" {
		t.Errorf("unexpected value %q", out)
	}

	// A revoked secret isn't replaced.
	Must(t, c.Secrets.Revoke(ctx, s.ID))
	n, err = c.Secrets.Inject(ctx, "token", []byte("third"), 0, in, pawaanpu.Replacing())
	Must(t, err)
	if n.ID == s.ID || n.Replaced {
		t.Errorf("unexpected secret %v", n)
	}
	Must(t, c.Workspaces.Destroy(ctx, ws, true))
	if st, err := c.Secrets.Status(ctx, n.ID); err != nil || st.State != controlpb.SecretState_SECRET_STATE_REVOKED {
		t.Errorf("secret still available without its workspace: %v %v", st, err)
	}
}

// The reader never finds a part of a value or a missing file.
func TestSecretReplacedDuringRead(t *testing.T) {
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	in := pawaanpu.ForWorkspace(ws)
	value := func(s string) []byte { return []byte(strings.Repeat(s, 64<<10)) }
	s, err := c.Secrets.Inject(ctx, "big", value("a"), 0, in)
	Must(t, err)
	p := Shell(t, c, ws, "sleep 60")
	path, err := c.Secrets.Attach(ctx, s.ID, p.ID, "big")
	Must(t, err)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			data, err := os.ReadFile(path)
			if err != nil || len(data) != 64<<10 || strings.Count(string(data), string(data[:1])) != len(data) {
				t.Errorf("unexpected content of %d bytes: %v", len(data), err)
				return
			}
		}
	})
	for i := 0; i < 100; i++ {
		_, err := c.Secrets.Inject(ctx, "big", value(string(rune('a'+i%20))), 0, in, pawaanpu.Replacing())
		Must(t, err)
	}
	close(stop)
	wg.Wait()
}
