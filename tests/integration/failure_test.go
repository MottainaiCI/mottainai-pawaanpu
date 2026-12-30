/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package integration

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

type proxies struct{ control, data, events *Proxy }

func proxied(t *testing.T, r *Runtime) (*pawaanpu.Client, proxies) {
	p := proxies{NewProxy(t, r.Ports.Control), NewProxy(t, r.Ports.Data), NewProxy(t, r.Ports.Events)}
	e := r.TCP()
	e.Ports = pawaanpu.PlanePorts{Control: p.control.Port, Data: p.data.Port, Events: p.events.Port}
	return r.Dial(e, r.Options("alice")), p
}

// endless produces data until the test ends.
type endless struct{ stop chan struct{} }

func (e *endless) Read(p []byte) (int, error) {
	select {
	case <-e.stop:
		return 0, io.EOF
	default:
		return len(p), nil
	}
}

func staging(t *testing.T, r *Runtime, ws string) int {
	d, err := os.ReadDir(filepath.Join(r.Dir, "state/workspaces", ws, "staging"))
	Must(t, err)
	return len(d)
}

func TestDataPlaneFailure(t *testing.T) {
	r := Start(t, nil)
	c, p := proxied(t, r)
	ctx, ws := Context(t), Workspace(t, c)
	e := Shell(t, c, ws, "sleep 1.5; echo alive")
	started, failed := make(chan string, 1), make(chan error, 1)
	src := &endless{stop: make(chan struct{})}
	defer close(src.stop)
	go func() {
		failed <- c.Files.Write(ctx, ws, "partial", src,
			// The zeros compressed would not fill a chunk.
			pawaanpu.WithCompression(commonpb.Compression_COMPRESSION_NONE), pawaanpu.WithStarted(func(id string) { started <- id }))
	}()
	id := <-started
	Eventually(t, "data received", func() bool {
		tr, err := c.Transfers.Status(ctx, id)
		return err == nil && tr.ContentBytes > 1<<20
	})
	p.data.Cut(100 * time.Millisecond)
	if err := <-failed; err == nil {
		t.Fatal("interrupted upload without error")
	}
	Eventually(t, "transfer failed", func() bool {
		tr, err := c.Transfers.Status(ctx, id)
		return err == nil && tr.State >= controlpb.TransferState_TRANSFER_STATE_FAILED
	})
	if _, err := c.Filesystem.Stat(ctx, ws, "partial"); !pawaanpu.IsNotFound(err) {
		t.Errorf("partial file published: %v", err)
	}
	if n := staging(t, r, ws); n != 0 {
		t.Errorf("%d entries on staging", n)
	}
	if out, code := Output(t, c, e.ID); out != "alive\n" || code != 0 {
		t.Errorf("execution modified by the data plane: %q %d", out, code)
	}
	Eventually(t, "new transfer", func() bool { return c.Files.Write(ctx, ws, "ok", strings.NewReader("ok")) == nil })
}

func TestEventsPlaneFailure(t *testing.T) {
	r := Start(t, nil)
	c, p := proxied(t, r)
	ctx, ws := Context(t), Workspace(t, c)
	sub, err := c.Events.Subscribe(ctx, nil, nil)
	Must(t, err)
	e := Shell(t, c, ws, `i=0; while [ $i -lt 300 ]; do echo line-$i; i=$((i+1)); sleep 0.004; done`)
	go func() {
		for i := 0; i < 3; i++ {
			time.Sleep(200 * time.Millisecond)
			p.events.Cut(100 * time.Millisecond)
			// The control plane works also without the events plane.
			if _, err := c.Execution.Status(ctx, e.ID); err != nil {
				t.Errorf("control plane: %s", err)
			}
		}
	}()
	out, _ := Output(t, c, e.ID)
	var want strings.Builder
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&want, "line-%d\n", i)
	}
	if out != want.String() {
		t.Errorf("log lost or duplicated: %d bytes instead of %d", len(out), want.Len())
	}
	last := uint64(0)
	for {
		m, err := sub.Recv()
		Must(t, err)
		if m.GetGap() != nil || m.Cursor.Sequence <= last {
			t.Errorf("gap or duplicate: %v", m)
		}
		last = m.Cursor.Sequence
		if m.GetEvent().Type == "execution.exited" {
			break
		}
	}
}

func TestControlPlaneFailure(t *testing.T) {
	r := Start(t, nil)
	c, p := proxied(t, r)
	ctx, ws := Context(t), Workspace(t, c)
	session := c.Session().Session.Id
	e := Shell(t, c, ws, "sleep 0.8; echo done")
	p.control.Cut(300 * time.Millisecond)
	if out, _ := Output(t, c, e.ID); out != "done\n" {
		t.Errorf("unexpected output %q", out)
	}
	st, err := c.Execution.Wait(ctx, e.ID)
	Must(t, err)
	if !st.Success() || c.Session().Session.Id != session {
		t.Errorf("state %v, session %s instead of %s", st, c.Session().Session.Id, session)
	}
}

// The control operations and the logs continue while the data plane is full.
func TestSaturation(t *testing.T) {
	r := Start(t, func(c *config.Config) {
		c.Planes.Data.MaxConcurrentTransfers = 3
		c.Planes.Data.BandwidthLimit = 8 << 20
	})
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	src := &endless{stop: make(chan struct{})}
	ids, results := make(chan string, 3), make(chan error, 3)
	for i := 0; i < 3; i++ {
		go func() {
			results <- c.Files.Write(ctx, ws, fmt.Sprintf("f%d", i), src,
				pawaanpu.WithCompression(commonpb.Compression_COMPRESSION_NONE), pawaanpu.WithStarted(func(id string) { ids <- id }))
		}()
	}
	transfers := []string{<-ids, <-ids, <-ids}
	Eventually(t, "transfers active", func() bool {
		m, err := c.Runtime.Metrics(ctx)
		return err == nil && m.ActiveTransfers == 3
	})
	if err := c.Files.Write(ctx, ws, "more", strings.NewReader("x")); !pawaanpu.IsExhausted(err) {
		t.Errorf("limit of the transfers not applied: %v", err)
	}
	e, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, TTY: true, Command: []string{"sh"}})
	Must(t, err)
	term, err := c.Terminal.Attach(ctx, e.ID, pawaanpu.AttachOptions{TTY: true})
	Must(t, err)
	term.Write([]byte("echo $((40+2))x\n"))
	recvUntil(t, term, "42x")
	noisy := Shell(t, c, ws, "while :; do echo noise; done")
	Eventually(t, "logs", func() bool {
		l, err := c.Logs.Get(ctx, noisy.ID, 0, 0)
		return err == nil && len(l.Messages) > 0
	})
	begin := time.Now()
	for _, id := range []string{e.ID, noisy.ID} {
		Must(t, c.Execution.CancelWithGrace(ctx, id, 0))
		_, err := c.Execution.Wait(ctx, id)
		Must(t, err)
	}
	if d := time.Since(begin); d > 3*time.Second {
		t.Errorf("cancellation in %s", d)
	}
	// One transfer cancelled from the control plane, the others complete.
	Must(t, c.Transfers.Cancel(ctx, transfers[0]))
	if err := <-results; err == nil {
		t.Error("cancelled transfer without error")
	}
	tr, err := c.Transfers.Status(ctx, transfers[0])
	Must(t, err)
	if tr.State != controlpb.TransferState_TRANSFER_STATE_CANCELLED {
		t.Errorf("state %s", tr.State)
	}
	close(src.stop)
	for i := 0; i < 2; i++ {
		Must(t, <-results)
	}
}

// A client that doesn't read its logs doesn't block the process.
func TestSlowLogClient(t *testing.T) {
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	e := Shell(t, c, ws, "head -c 30000000 /dev/zero; echo end")
	s, err := c.Logs.Stream(ctx, e.ID)
	Must(t, err)
	_, err = s.Recv()
	Must(t, err)
	st, err := c.Execution.Wait(ctx, e.ID)
	Must(t, err)
	if !st.Success() {
		t.Errorf("state %v", st)
	}
	total := 0
	for {
		m, err := s.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		Must(t, err)
		total += len(m.GetChunk().GetData())
	}
	if total < 29900000 {
		t.Errorf("%d bytes received", total)
	}
}

func TestConcurrentWorkspaces(t *testing.T) {
	r := Start(t, nil)
	c := r.Client("alice")
	done := make(chan error, 12)
	for i := 0; i < cap(done); i++ {
		go func() {
			done <- func() error {
				ctx, body := Context(t), []byte(fmt.Sprint("content ", i))
				w, err := c.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{})
				if err != nil {
					return err
				}
				for { // Over the limit of the transfers the client must retry.
					if err = c.Files.Write(ctx, w.ID, "f", bytes.NewReader(body)); !pawaanpu.IsExhausted(err) {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				if err != nil {
					return err
				}
				e, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: w.ID, Command: []string{"cat", "f"}})
				if err != nil {
					return err
				}
				var out bytes.Buffer
				if _, err := c.Logs.Copy(ctx, e.ID, &out, &out, nil); err != nil {
					return err
				}
				if !bytes.Equal(out.Bytes(), body) {
					return fmt.Errorf("unexpected output %q", out.String())
				}
				return c.Workspaces.Destroy(ctx, w.ID, true)
			}()
		}()
	}
	for i := 0; i < cap(done); i++ {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}
