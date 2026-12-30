/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"google.golang.org/grpc/connectivity"
)

// The complete workflow on both transports, with the runtime that exposes
// them at the same time.
func TestWorkflow(t *testing.T) {
	r := Start(t, nil)
	for name, e := range map[string]pawaanpu.Endpoint{"tcp": r.TCP(), "unix": r.Unix()} {
		t.Run(name, func(t *testing.T) {
			o := r.Options("alice")
			if name == "unix" {
				o.TLS = nil
			}
			c, ctx := r.Dial(e, o), Context(t)
			h, err := c.Runtime.Health(ctx)
			Must(t, err)
			if h.Status != controlpb.HealthResponse_STATUS_SERVING || len(h.Listeners) != 6 || len(c.Session().Endpoints) != 3 {
				t.Errorf("unexpected health %v, endpoints %v", h, c.Session().Endpoints)
			}
			ws := Workspace(t, c)
			src := t.TempDir()
			Must(t, os.MkdirAll(filepath.Join(src, "dir/sub"), 0755))
			Must(t, os.WriteFile(filepath.Join(src, "dir/sub/f"), []byte("content\n"), 0644))
			Must(t, os.Symlink("sub/f", filepath.Join(src, "dir/link")))
			Must(t, c.Archives.Upload(ctx, ws, src, "sources/"))

			ex := Shell(t, c, ws, "cat sources/dir/link; id -u; echo err >&2; mkdir out; echo result > out/r; exit 3")
			var stdout, stderr bytes.Buffer
			end, err := c.Logs.Copy(ctx, ex.ID, &stdout, &stderr, nil)
			Must(t, err)
			uid := "65534"
			if os.Geteuid() != 0 {
				uid = strings.TrimSpace(strings.Split(stdout.String(), "\n")[1])
			}
			if end.ExitCode != 3 || stdout.String() != "content\n"+uid+"\n" || stderr.String() != "err\n" {
				t.Errorf("unexpected result: %d %q %q", end.ExitCode, stdout.String(), stderr.String())
			}
			st, err := c.Execution.Wait(ctx, ex.ID)
			Must(t, err)
			if st.State != controlpb.ExecutionState_EXECUTION_STATE_EXITED || st.ExitCode != 3 || st.Success() {
				t.Errorf("unexpected state %v", st)
			}
			dst := filepath.Join(t.TempDir(), "new")
			Must(t, c.Archives.Fetch(ctx, ws, "out", dst))
			if d, err := os.ReadFile(filepath.Join(dst, "r")); err != nil || string(d) != "result\n" {
				t.Errorf("wrong artifact %q %v", d, err)
			}
			u, err := c.Workspaces.Usage(ctx, ws)
			Must(t, err)
			if u.Files != 7 {
				t.Errorf("unexpected usage %v", u)
			}
			Must(t, c.Workspaces.Destroy(ctx, ws, false))
			if _, err := c.Workspaces.Get(ctx, ws); !pawaanpu.IsNotFound(err) {
				t.Errorf("workspace not removed: %v", err)
			}
		})
	}
}

func TestFilesAndCompression(t *testing.T) {
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	data := make([]byte, 3<<20+17)
	rand.Read(data)
	for _, comp := range []commonpb.Compression{commonpb.Compression_COMPRESSION_NONE,
		commonpb.Compression_COMPRESSION_GZIP, commonpb.Compression_COMPRESSION_ZSTD} {
		var got bytes.Buffer
		var progress uint64
		Must(t, c.Files.Write(ctx, ws, "a/b", bytes.NewReader(data), pawaanpu.WithCompression(comp),
			pawaanpu.WithProgress(func(n uint64) { progress = n })))
		Must(t, c.Files.Read(ctx, ws, "a/b", &got, pawaanpu.WithCompression(comp)))
		if !bytes.Equal(got.Bytes(), data) || progress < uint64(len(data)) {
			t.Errorf("%s: wrong content, progress %d", comp, progress)
		}
	}
	trs, err := c.Transfers.List(ctx, ws, false)
	Must(t, err)
	for _, tr := range trs {
		if tr.State != controlpb.TransferState_TRANSFER_STATE_COMPLETED || tr.ContentBytes != uint64(len(data)) || tr.Sha256 == "" {
			t.Errorf("unexpected transfer %v", tr)
		}
	}
	// Empty file and small pages.
	Must(t, c.Files.Write(ctx, ws, "empty", bytes.NewReader(nil)))
	if i, err := c.Filesystem.Stat(ctx, ws, "empty"); err != nil || i.Size != 0 {
		t.Errorf("empty file: %v %v", i, err)
	}
}

func TestDestinationPolicies(t *testing.T) {
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	tree := func(files ...string) string {
		d := t.TempDir()
		for _, f := range files {
			Must(t, os.MkdirAll(filepath.Dir(filepath.Join(d, f)), 0755))
			Must(t, os.WriteFile(filepath.Join(d, f), []byte(f), 0644))
		}
		return d
	}
	list := func() string {
		es, err := c.Filesystem.Search(ctx, ws, "d", "*")
		Must(t, err)
		n := []string{}
		for _, e := range es {
			n = append(n, e.Path)
		}
		return strings.Join(n, " ")
	}
	atomic := func() bool {
		trs, err := c.Transfers.List(ctx, ws, false)
		Must(t, err)
		last := trs[0]
		for _, tr := range trs {
			if tr.CreatedAt.AsTime().After(last.CreatedAt.AsTime()) {
				last = tr
			}
		}
		return last.Atomic
	}
	Must(t, c.Archives.Upload(ctx, ws, tree("x/1"), "d", pawaanpu.WithPolicy(controlpb.DestinationPolicy_DESTINATION_POLICY_FAIL_IF_EXISTS)))
	if !atomic() {
		t.Error("new destination not atomic")
	}
	err := c.Archives.Upload(ctx, ws, tree("x/2"), "d", pawaanpu.WithPolicy(controlpb.DestinationPolicy_DESTINATION_POLICY_FAIL_IF_EXISTS))
	if !pawaanpu.IsAlreadyExists(err) {
		t.Errorf("expected AlreadyExists, got %v", err)
	}
	Must(t, c.Archives.Upload(ctx, ws, tree("x/2", "y"), "d"))
	if l := list(); l != "d/x d/x/1 d/x/2 d/y" || atomic() {
		t.Errorf("wrong merge: %s (atomic %v)", l, atomic())
	}
	Must(t, c.Archives.Upload(ctx, ws, tree("z"), "d", pawaanpu.WithPolicy(controlpb.DestinationPolicy_DESTINATION_POLICY_REPLACE)))
	if l := list(); l != "d/z" {
		t.Errorf("wrong replace: %s", l)
	}
	Must(t, c.Archives.Upload(ctx, ws, tree("root"), "."))
	if _, err := c.Filesystem.Stat(ctx, ws, "root"); err != nil {
		t.Error(err)
	}
}

func TestCancelTimeoutSignal(t *testing.T) {
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	start := func(o pawaanpu.ExecutionOptions, script string) string {
		o.WorkspaceID, o.Command = ws, []string{"sh", "-c", script}
		e, err := c.Execution.Start(ctx, o)
		Must(t, err)
		return e.ID
	}
	ready := func(id string) {
		Eventually(t, "output", func() bool {
			l, err := c.Logs.Get(ctx, id, 0, 0)
			Must(t, err)
			return len(l.Messages) > 0
		})
	}
	// The process ignores SIGTERM and has a child in background.
	id := start(pawaanpu.ExecutionOptions{}, `trap "" TERM; sleep 100 & echo ok; while :; do sleep 1; done`)
	ready(id)
	Must(t, c.Execution.Cancel(ctx, id))
	e, err := c.Execution.Wait(ctx, id)
	Must(t, err)
	if e.State != controlpb.ExecutionState_EXECUTION_STATE_CANCELLED || e.ExitCode != 137 {
		t.Errorf("unexpected state %v", e)
	}
	id = start(pawaanpu.ExecutionOptions{Timeout: 200 * time.Millisecond}, "sleep 100")
	if e, err = c.Execution.Wait(ctx, id); err != nil || e.State != controlpb.ExecutionState_EXECUTION_STATE_TIMED_OUT {
		t.Errorf("unexpected state %v %v", e, err)
	}
	id = start(pawaanpu.ExecutionOptions{}, `trap "echo usr1; exit 7" USR1; echo ok; while :; do sleep 0.05; done`)
	ready(id)
	Must(t, c.Execution.Signal(ctx, id, syscall.SIGUSR1))
	if out, code := Output(t, c, id); code != 7 || !strings.Contains(out, "usr1") {
		t.Errorf("signal: %d %q", code, out)
	}
	// A daemonized process must not block the end of the execution.
	id = start(pawaanpu.ExecutionOptions{}, `setsid sleep 6 & echo done`)
	begin := time.Now()
	if out, _ := Output(t, c, id); out != "done\n" || time.Since(begin) > 5*time.Second {
		t.Errorf("daemonized process: %q in %s", out, time.Since(begin))
	}
	if _, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"not-existing"}}); err == nil {
		t.Error("missing command accepted")
	}
}

func TestSecrets(t *testing.T) {
	// As with sudo -E: the user of the executions can't enter there.
	if dir, err := os.MkdirTemp("/dev/shm", "pawaanpu-xdg"); err == nil && os.Geteuid() == 0 {
		t.Cleanup(func() { os.RemoveAll(dir) })
		t.Setenv("XDG_RUNTIME_DIR", dir)
	}
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	s, err := c.Secrets.Inject(ctx, "token", []byte("s3cr3t"), 0)
	Must(t, err)
	e, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws,
		Command:   []string{"sh", "-c", `echo "$TOKEN $(cat $PAWAANPU_SECRETS_DIR/f)"; while [ ! -e "$PAWAANPU_SECRETS_DIR/late" ]; do sleep 0.05; done; cat $PAWAANPU_SECRETS_DIR/late; echo; while [ -e "$PAWAANPU_SECRETS_DIR/late" ]; do sleep 0.05; done; echo gone`},
		SecretEnv: map[string]string{"TOKEN": s.ID}, SecretFiles: map[string]string{"f": s.ID}})
	Must(t, err)
	late, err := c.Secrets.Inject(ctx, "late", []byte("late-value"), time.Minute)
	Must(t, err)
	p, err := c.Secrets.Attach(ctx, late.ID, e.ID, "late")
	Must(t, err)
	Eventually(t, "secret read", func() bool {
		l, err := c.Logs.Get(ctx, e.ID, 0, 0)
		Must(t, err)
		for _, m := range l.Messages {
			if strings.Contains(string(m.GetChunk().GetData()), "late-value") {
				return true
			}
		}
		return false
	})
	Must(t, c.Secrets.Revoke(ctx, late.ID))
	if out, _ := Output(t, c, e.ID); out != "s3cr3t s3cr3t\nlate-value\ngone\n" {
		t.Errorf("unexpected output %q", out)
	}
	if _, err := os.Stat(filepath.Dir(p)); !os.IsNotExist(err) {
		t.Errorf("secrets directory not removed: %v", err)
	}
	if st, err := c.Secrets.Status(ctx, late.ID); err != nil || st.State != controlpb.SecretState_SECRET_STATE_REVOKED {
		t.Errorf("unexpected status %v %v", st, err)
	}
	if _, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"true"},
		SecretEnv: map[string]string{"X": late.ID}}); err == nil {
		t.Error("revoked secret accepted")
	}
	m, err := c.Execution.Metadata(ctx, e.ID)
	Must(t, err)
	if strings.Contains(m.String(), "s3cr3t") {
		t.Error("secret on the metadata")
	}
}

func recvUntil(t *testing.T, term *pawaanpu.Terminal, text string) {
	t.Helper()
	got := ""
	for !strings.Contains(got, text) {
		m, err := term.Recv()
		if err != nil {
			t.Fatalf("waiting %q: %v, received %q", text, err, got)
		}
		got += string(m.GetChunk().GetData())
	}
}

func TestTerminal(t *testing.T) {
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	e, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"sh"},
		TTY: true, Rows: 30, Cols: 100, Env: map[string]string{"PS1": "> "}})
	Must(t, err)
	term, err := c.Terminal.Attach(ctx, e.ID, pawaanpu.AttachOptions{TTY: true})
	Must(t, err)
	term.Write([]byte("stty size\n"))
	recvUntil(t, term, "30 100")
	Must(t, term.Resize(40, 120))
	term.Write([]byte("stty size; X=saved\n"))
	recvUntil(t, term, "40 120")
	Must(t, term.Detach())
	if st, _ := c.Execution.Status(ctx, e.ID); st.Finished() {
		t.Fatal("execution ended after the detach")
	}
	// Disconnection without a detach, then a new client.
	term, err = c.Terminal.Attach(ctx, e.ID, pawaanpu.AttachOptions{TTY: true, Tail: true})
	Must(t, err)
	term.Close()
	term, err = c.Terminal.Attach(ctx, e.ID, pawaanpu.AttachOptions{TTY: true, Tail: true})
	Must(t, err)
	term.Write([]byte("echo value-$X; exit 5\n"))
	recvUntil(t, term, "value-saved")
	for {
		m, err := term.Recv()
		Must(t, err)
		if end := m.GetEnd(); end != nil {
			if end.ExitCode != 5 {
				t.Errorf("exit code %d", end.ExitCode)
			}
			break
		}
	}
}

func TestAttachProcess(t *testing.T) {
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	e, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"sha256sum"}, Stdin: true})
	Must(t, err)
	p, err := c.Terminal.Attach(ctx, e.ID, pawaanpu.AttachOptions{})
	Must(t, err)
	if _, err := p.Write(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	Must(t, p.CloseStdin())
	recvUntil(t, p, "30e14955ebf1352266dc2ff8067e68104607e750abb9d3b36582b8af909fcb58")

	// A client that disappears cancels the execution only if requested.
	e, err = c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"cat"}, Stdin: true})
	Must(t, err)
	p, err = c.Terminal.Attach(ctx, e.ID, pawaanpu.AttachOptions{CancelOnDisconnect: true})
	Must(t, err)
	p.Write([]byte("x"))
	recvUntil(t, p, "x")
	p.Close()
	st, err := c.Execution.Wait(ctx, e.ID)
	Must(t, err)
	if st.State != controlpb.ExecutionState_EXECUTION_STATE_CANCELLED {
		t.Errorf("unexpected state %v", st)
	}
}

func TestEvents(t *testing.T) {
	r := Start(t, func(c *config.Config) { c.Planes.Events.HeartbeatInterval = 50 * time.Millisecond })
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	sub, err := c.Events.Subscribe(ctx, &eventspb.EventFilter{WorkspaceId: ws, Types: []string{"execution.*"}}, nil)
	Must(t, err)
	defer sub.Close()
	e := Shell(t, c, ws, "exit 1")
	types := []string{}
	for len(types) < 2 {
		m, err := sub.Recv()
		Must(t, err)
		ev := m.GetEvent()
		if ev.ExecutionId != e.ID || ev.Id == "" || ev.Sequence == 0 || ev.Timestamp == nil || ev.ResourceType != "execution" {
			t.Errorf("incomplete event %v", ev)
		}
		types = append(types, ev.Type)
	}
	if strings.Join(types, " ") != "execution.started execution.exited" {
		t.Errorf("unexpected events %v", types)
	}
	// Replay of the same events.
	rep, err := c.Events.Replay(ctx, &eventspb.EventFilter{ExecutionId: e.ID}, nil)
	Must(t, err)
	n := 0
	for {
		_, err := rep.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		Must(t, err)
		n++
	}
	if n != 2 {
		t.Errorf("%d events replayed", n)
	}
}

func TestSlowSubscriberReceivesGap(t *testing.T) {
	r := Start(t, func(c *config.Config) { c.Planes.Events.QueueSize = 16 })
	c, ctx := r.Client("alice"), Context(t)
	cursor := &eventspb.Cursor{InstanceId: c.Session().RuntimeInstanceId, Sequence: 1}
	for i := 0; i < 30; i++ {
		Workspace(t, c)
	}
	sub, err := c.Events.Subscribe(ctx, nil, cursor)
	Must(t, err)
	defer sub.Close()
	m, err := sub.Recv()
	Must(t, err)
	if g := m.GetGap(); g == nil || g.FromSequence != 2 || g.ToSequence < 10 {
		t.Fatalf("expected a gap, got %v", m)
	}
	last := m.Cursor.Sequence
	for i := 0; i < 16; i++ {
		m, err := sub.Recv()
		Must(t, err)
		if m.Cursor.Sequence != last+1 {
			t.Fatalf("sequence %d after %d", m.Cursor.Sequence, last)
		}
		last++
	}
}

func TestLogLimitPolicies(t *testing.T) {
	r := Start(t, func(c *config.Config) { c.Logging.Execution.MaxSizePerExecution = 128 << 10 })
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	run := func(p controlpb.LogLimitPolicy, script string) (*pawaanpu.Execution, uint64, *eventspb.LogEnd) {
		e, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, LogLimitPolicy: p,
			Command: []string{"sh", "-c", script}})
		Must(t, err)
		st, err := c.Execution.Wait(ctx, e.ID)
		Must(t, err)
		gap := uint64(0)
		end, err := c.Logs.Copy(ctx, e.ID, io.Discard, io.Discard, func(g *eventspb.LogGap) { gap += g.ToOffset - g.FromOffset })
		Must(t, err)
		return st, gap, end
	}
	const big = "head -c 1000000 /dev/zero"
	if st, gap, _ := run(controlpb.LogLimitPolicy_LOG_LIMIT_POLICY_DROP_OLDEST, big); !st.Success() || gap == 0 {
		t.Errorf("drop oldest: %v gap %d", st, gap)
	}
	if st, _, end := run(controlpb.LogLimitPolicy_LOG_LIMIT_POLICY_DROP_NEWEST, big); !st.Success() || end.DroppedBytes < 800000 {
		t.Errorf("drop newest: %v %v", st, end)
	}
	if st, _, _ := run(controlpb.LogLimitPolicy_LOG_LIMIT_POLICY_TERMINATE, big+"; sleep 100"); st.State != controlpb.ExecutionState_EXECUTION_STATE_FAILED {
		t.Errorf("terminate: %v", st)
	}
}

func TestFilesystem(t *testing.T) {
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	Must(t, c.Filesystem.Mkdir(ctx, ws, "a/b/c", 0700))
	Output(t, c, Shell(t, c, ws, `cd a/b/c; for i in $(seq 1 450); do : > f$i; done; ln -s /etc/passwd abs; mkfifo p; printf hello > h`).ID)
	l, err := c.Filesystem.List(ctx, ws, "a/b/c")
	Must(t, err)
	if len(l) != 453 {
		t.Errorf("%d entries", len(l))
	}
	found, err := c.Filesystem.Search(ctx, ws, ".", "f4*")
	Must(t, err)
	if len(found) != 1+10+51 {
		t.Errorf("%d results", len(found))
	}
	sum, err := c.Filesystem.Checksum(ctx, ws, "a/b/c/h")
	Must(t, err)
	if sum.Size != 5 || !strings.HasPrefix(sum.Sha256, "2cf24dba") {
		t.Errorf("checksum %v", sum)
	}
	if _, err := c.Filesystem.Checksum(ctx, ws, "a/b/c/p"); err == nil {
		t.Error("checksum of a FIFO")
	}
	if tg, err := c.Filesystem.ReadLink(ctx, ws, "a/b/c/abs"); err != nil || tg != "/etc/passwd" {
		t.Errorf("readlink %q %v", tg, err)
	}
	Must(t, c.Filesystem.Chmod(ctx, ws, "a/b/c/h", 0600))
	Must(t, c.Filesystem.Rename(ctx, ws, "a/b/c/h", "moved"))
	if i, err := c.Filesystem.Stat(ctx, ws, "moved"); err != nil || i.Mode != 0600 {
		t.Errorf("stat %v %v", i, err)
	}
	if err := c.Filesystem.Remove(ctx, ws, "a", false); err == nil {
		t.Error("directory not empty removed")
	}
	Must(t, c.Filesystem.Remove(ctx, ws, "a", true))
}

func TestQuota(t *testing.T) {
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	w, err := c.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{QuotaBytes: 1 << 20})
	Must(t, err)
	Must(t, c.Files.Write(ctx, w.ID, "ok", bytes.NewReader(make([]byte, 1000))))
	// The size isn't declared: the limit is applied to the stream.
	if err := c.Files.Write(ctx, w.ID, "big", bytes.NewReader(make([]byte, 2<<20))); !pawaanpu.IsExhausted(err) {
		t.Errorf("expected ResourceExhausted, got %v", err)
	}
	if _, err := c.Filesystem.Stat(ctx, w.ID, "big"); !pawaanpu.IsNotFound(err) {
		t.Errorf("partial file published: %v", err)
	}
}

// The workspaces survive a restart; the client restores the connections and
// the session by itself.
func TestRestart(t *testing.T) {
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	sub, err := c.Events.Subscribe(ctx, nil, nil)
	Must(t, err)
	defer sub.Close()
	old := c.Session().RuntimeInstanceId
	r.Stop()
	r.StartAgent(nil)
	Eventually(t, "new session", func() bool {
		w, err := c.Workspaces.Get(ctx, ws)
		return err == nil && w.ID == ws
	})
	if c.Session().RuntimeInstanceId == old {
		t.Error("session of the old instance")
	}
	for {
		m, err := sub.Recv()
		Must(t, err)
		if g := m.GetGap(); g != nil {
			if g.Reason != eventspb.Gap_REASON_INSTANCE_CHANGED {
				t.Errorf("unexpected gap %v", g)
			}
			break
		}
	}
	Must(t, c.Files.Write(ctx, ws, "x", strings.NewReader("x")))
	if _, _, ev := c.State(); ev != connectivity.Ready {
		t.Errorf("events plane %s", ev)
	}
}

func TestShutdownStopsExecutions(t *testing.T) {
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	sub, err := c.Events.Subscribe(ctx, nil, nil)
	Must(t, err)
	e := Shell(t, c, ws, "echo $$; exec sleep 100")
	pid := int(e.Pid)
	r.Stop()
	if err := syscall.Kill(pid, 0); err == nil {
		t.Error("process still running")
	}
	seen := map[string]bool{}
	for !seen["execution.cancelled"] {
		m, err := sub.Recv()
		Must(t, err)
		seen[m.GetEvent().GetType()] = true
	}
	if !seen["runtime.shutdown"] {
		t.Errorf("events %v", seen)
	}
	for _, s := range []string{"control", "data", "events"} {
		if _, err := os.Stat(filepath.Join(r.Dir, "run", s+".sock")); !os.IsNotExist(err) {
			t.Errorf("socket %s not removed", s)
		}
	}
	if _, err := pawaanpu.Dial(context.Background(), r.TCP(), pawaanpu.Options{TLS: r.Options("alice").TLS, Timeout: time.Second}); err == nil {
		t.Error("connection accepted after the stop")
	}
}
