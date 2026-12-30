/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/client/connection"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	datapb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/data"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// raw is a client without the SDK, to send invalid requests.
type raw struct {
	t       *testing.T
	conn    *connection.Set
	session *controlpb.OpenSessionResponse
}

func newRaw(t *testing.T, r *Runtime, name string) *raw {
	conn, err := connection.Open(r.TCP(), connection.Options{TLS: r.Options(name).TLS})
	Must(t, err)
	t.Cleanup(conn.Close)
	s, err := controlpb.NewSessionServiceClient(conn.Control).OpenSession(Context(t), &controlpb.OpenSessionRequest{})
	Must(t, err)
	return &raw{t, conn, s}
}

func (c *raw) token(p commonpb.Plane) string {
	for _, t := range c.session.Tokens {
		if t.Plane == p {
			return t.Token
		}
	}
	return ""
}

func ctxWith(t *testing.T, kv ...string) context.Context {
	return metadata.AppendToOutgoingContext(Context(t), kv...)
}

func (c *raw) ctx(p commonpb.Plane, kv ...string) context.Context {
	return ctxWith(c.t, append([]string{protocol.MetadataSession, c.session.Session.Id, protocol.MetadataToken, c.token(p)}, kv...)...)
}

const (
	control = commonpb.Plane_PLANE_CONTROL
	data    = commonpb.Plane_PLANE_DATA
	events  = commonpb.Plane_PLANE_EVENTS
)

func expect(t *testing.T, err error, code codes.Code, reason commonpb.ErrorReason) {
	t.Helper()
	if status.Code(err) != code || (reason != 0 && pawaanpu.Reason(err) != reason) {
		t.Errorf("expected %s %s, got %v (%s)", code, reason, err, pawaanpu.Reason(err))
	}
}

func TestPlaneAuthentication(t *testing.T) {
	r := Start(t, nil)
	a, b := newRaw(t, r, "alice"), newRaw(t, r, "bob")
	ws := controlpb.NewWorkspaceServiceClient(a.conn.Control)
	list := func(c controlpb.WorkspaceServiceClient, ctx context.Context) error {
		_, err := c.ListWorkspaces(ctx, &controlpb.ListWorkspacesRequest{})
		return err
	}
	Must(t, list(ws, a.ctx(control)))
	sid := a.session.Session.Id
	invalid, wrong := commonpb.ErrorReason_ERROR_REASON_TOKEN_INVALID, commonpb.ErrorReason_ERROR_REASON_TOKEN_WRONG_PLANE
	noSession := commonpb.ErrorReason_ERROR_REASON_SESSION_INVALID
	expect(t, list(ws, Context(t)), codes.Unauthenticated, noSession)
	expect(t, list(ws, ctxWith(t, protocol.MetadataSession, sid)), codes.Unauthenticated, invalid)
	expect(t, list(ws, ctxWith(t, protocol.MetadataSession, sid, protocol.MetadataToken, a.token(data))), codes.Unauthenticated, wrong)
	// The session and the token of alice with the certificate of bob.
	expect(t, list(controlpb.NewWorkspaceServiceClient(b.conn.Control), a.ctx(control)), codes.Unauthenticated, noSession)
	_, err := controlpb.NewSessionServiceClient(b.conn.Control).RenewSession(Context(t),
		&controlpb.RenewSessionRequest{SessionId: sid, RenewToken: a.session.RenewToken})
	expect(t, err, codes.Unauthenticated, noSession)

	recv := func(s grpc.ServerStreamingClient[eventspb.EventMessage], err error) error {
		if err == nil {
			_, err = s.Recv()
		}
		return err
	}
	es := eventspb.NewEventServiceClient(a.conn.Events)
	Must(t, recv(es.SubscribeEvents(a.ctx(events), &eventspb.SubscribeEventsRequest{})))
	expect(t, recv(es.SubscribeEvents(a.ctx(control), &eventspb.SubscribeEventsRequest{})), codes.Unauthenticated, wrong)
	// The services of a plane don't exist on the others.
	expect(t, list(controlpb.NewWorkspaceServiceClient(a.conn.Data()), a.ctx(control)), codes.Unimplemented, 0)
	expect(t, list(controlpb.NewWorkspaceServiceClient(a.conn.Events), a.ctx(control)), codes.Unimplemented, 0)
	expect(t, recv(eventspb.NewEventServiceClient(a.conn.Control).SubscribeEvents(a.ctx(events), &eventspb.SubscribeEventsRequest{})), codes.Unimplemented, 0)
}

func TestTLSClients(t *testing.T) {
	r := Start(t, func(c *config.Config) { c.Transports.TCP.Access.Allowed = []string{"alice"} })
	r.Client("alice")
	dial := func(o pawaanpu.Options) error {
		o.Timeout = 3 * time.Second
		c, err := pawaanpu.Dial(Context(t), r.TCP(), o)
		if err == nil {
			c.Close()
		}
		return err
	}
	expect(t, dial(r.Options("bob")), codes.PermissionDenied, 0)
	none := r.Options("alice")
	none.TLS.GetClientCertificate = nil
	if dial(none) == nil {
		t.Error("client without certificate accepted")
	}
	// Certificate with the right name signed by another CA.
	ca, err := pki.NewCA("other", time.Hour)
	Must(t, err)
	cert, key, err := ca.Issue("alice", nil, false, time.Hour)
	Must(t, err)
	dir := t.TempDir()
	Must(t, pki.WriteFiles(dir+"/c", dir+"/k", cert, key))
	fake := r.Options("alice")
	fake.TLS, err = pawaanpu.ClientTLS(dir+"/c", dir+"/k", filepath.Join(r.Dir, "ca.crt"), "")
	Must(t, err)
	if dial(fake) == nil {
		t.Error("certificate of another CA accepted")
	}
	// The certificate of the server isn't valid for a client.
	srv := r.Options("alice")
	srv.TLS, err = pawaanpu.ClientTLS(filepath.Join(r.Dir, "server.crt"), filepath.Join(r.Dir, "server.key"), filepath.Join(r.Dir, "ca.crt"), "")
	Must(t, err)
	if dial(srv) == nil {
		t.Error("server certificate accepted for a client")
	}
}

func (c *raw) prepare(ws, dest string) *controlpb.PrepareTransferResponse {
	c.t.Helper()
	p, err := controlpb.NewTransferControlServiceClient(c.conn.Control).PrepareUpload(c.ctx(control),
		&controlpb.PrepareUploadRequest{WorkspaceId: ws, Destination: dest, Kind: controlpb.TransferKind_TRANSFER_KIND_FILE,
			Compression: commonpb.Compression_COMPRESSION_NONE})
	Must(c.t, err)
	return p
}

func (c *raw) workspace() string {
	c.t.Helper()
	w, err := controlpb.NewWorkspaceServiceClient(c.conn.Control).CreateWorkspace(c.ctx(control), &controlpb.CreateWorkspaceRequest{})
	Must(c.t, err)
	return w.Workspace.Id
}

func (c *raw) transferCtx(p *controlpb.PrepareTransferResponse) context.Context {
	return c.ctx(data, protocol.MetadataTransfer, p.Transfer.Id, protocol.MetadataTransferToken, p.TransferToken)
}

// send uploads the content with a trailer.
func (c *raw) send(ctx context.Context, content, sha string) error {
	s, err := datapb.NewFileTransferServiceClient(c.conn.Data()).UploadFile(ctx)
	if err != nil {
		return err
	}
	_ = s.Send(&datapb.UploadChunk{Payload: &datapb.UploadChunk_Data{Data: []byte(content)}})
	if sha != "" {
		_ = s.Send(&datapb.UploadChunk{Payload: &datapb.UploadChunk_Trailer{Trailer: &datapb.Trailer{Sha256: sha, Size: uint64(len(content))}}})
	}
	_, err = s.CloseAndRecv()
	return err
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func TestTransferAuthorization(t *testing.T) {
	r := Start(t, func(c *config.Config) { c.Sessions.AuthorizationTTL = 1500 * time.Millisecond })
	a, a2, b := newRaw(t, r, "alice"), newRaw(t, r, "alice"), newRaw(t, r, "bob")
	ws := a.workspace()
	denied, unauthorized := codes.PermissionDenied, commonpb.ErrorReason_ERROR_REASON_TRANSFER_UNAUTHORIZED
	p := a.prepare(ws, "f")
	expect(t, b.send(b.transferCtx(p), "x", sum("x")), denied, unauthorized)   // Another identity.
	expect(t, a2.send(a2.transferCtx(p), "x", sum("x")), denied, unauthorized) // Another session.
	expect(t, a.send(a.ctx(data, protocol.MetadataTransfer, p.Transfer.Id), "x", sum("x")), denied, unauthorized)
	// Another operation.
	f, err := datapb.NewFileTransferServiceClient(a.conn.Data()).FetchFile(a.transferCtx(p), &datapb.FetchRequest{})
	if err == nil {
		_, err = f.Recv()
	}
	expect(t, err, denied, unauthorized)
	// The attempts above don't consume the authorization.
	Must(t, a.send(a.transferCtx(p), "x", sum("x")))
	expect(t, a.send(a.transferCtx(p), "x", sum("x")), denied, unauthorized) // Used.

	integrity := commonpb.ErrorReason_ERROR_REASON_INTEGRITY
	expect(t, a.send(a.transferCtx(a.prepare(ws, "bad")), "x", sum("y")), codes.DataLoss, integrity)
	expect(t, a.send(a.transferCtx(a.prepare(ws, "bad")), "x", ""), codes.DataLoss, integrity)
	_, err = controlpb.NewFilesystemControlServiceClient(a.conn.Control).Stat(a.ctx(control), &controlpb.StatRequest{WorkspaceId: ws, Path: "bad"})
	expect(t, err, codes.NotFound, 0)

	p = a.prepare(ws, "late")
	time.Sleep(1600 * time.Millisecond)
	renewed, err := controlpb.NewSessionServiceClient(a.conn.Control).RenewSession(Context(t),
		&controlpb.RenewSessionRequest{SessionId: a.session.Session.Id, RenewToken: a.session.RenewToken})
	Must(t, err)
	// The old token of the plane is expired too.
	expect(t, a.send(a.transferCtx(p), "x", sum("x")), codes.Unauthenticated, commonpb.ErrorReason_ERROR_REASON_TOKEN_INVALID)
	a.session.Tokens = renewed.Tokens
	expect(t, a.send(a.transferCtx(p), "x", sum("x")), denied, commonpb.ErrorReason_ERROR_REASON_TRANSFER_EXPIRED)
}

// The revocation ends the streams of all the planes, also if blocked.
func TestRevocation(t *testing.T) {
	r := Start(t, func(c *config.Config) { c.Transports.TCP.Access.Admins = []string{"root"} })
	a, admin := newRaw(t, r, "alice"), r.Client("root")
	ws := a.workspace()
	ex, err := controlpb.NewExecutionServiceClient(a.conn.Control).Start(a.ctx(control),
		&controlpb.StartRequest{WorkspaceId: ws, Command: []string{"sh", "-c", "head -c 20000000 /dev/zero; sleep 100"}})
	Must(t, err)
	up, err := datapb.NewFileTransferServiceClient(a.conn.Data()).UploadFile(a.transferCtx(a.prepare(ws, "f")))
	Must(t, err)
	Must(t, up.Send(&datapb.UploadChunk{Payload: &datapb.UploadChunk_Data{Data: []byte("x")}}))
	ev, err := eventspb.NewEventServiceClient(a.conn.Events).SubscribeEvents(a.ctx(events), &eventspb.SubscribeEventsRequest{})
	Must(t, err)
	// This client doesn't read: the runtime is blocked on the send.
	lg, err := eventspb.NewLogServiceClient(a.conn.Events).StreamExecutionLogs(a.ctx(events),
		&eventspb.StreamExecutionLogsRequest{ExecutionId: ex.Execution.Id, Follow: true})
	Must(t, err)
	waiting := make(chan error, 1)
	go func() {
		_, err := controlpb.NewExecutionServiceClient(a.conn.Control).Wait(a.ctx(control), &controlpb.WaitRequest{ExecutionId: ex.Execution.Id})
		waiting <- err
	}()
	Eventually(t, "streams active", func() bool {
		m, err := admin.Runtime.Metrics(Context(t))
		return err == nil && m.ActiveTransfers == 1 && m.Subscribers == 2
	})
	expect(t, r.Client("bob").Sessions.Revoke(Context(t), a.session.Session.Id), codes.NotFound, 0)
	Must(t, admin.Sessions.Revoke(Context(t), a.session.Session.Id))

	ended := commonpb.ErrorReason_ERROR_REASON_SESSION_INVALID
	expect(t, <-waiting, codes.Unauthenticated, ended)
	_, err = up.CloseAndRecv()
	if c := status.Code(err); c != codes.Unauthenticated && c != codes.Canceled {
		t.Errorf("upload: %v", err)
	}
	for err = nil; err == nil; {
		_, err = ev.Recv()
	}
	expect(t, err, codes.Unauthenticated, ended)
	for err = nil; err == nil; {
		_, err = lg.Recv()
	}
	expect(t, err, codes.Unauthenticated, ended)
	_, err = controlpb.NewWorkspaceServiceClient(a.conn.Control).ListWorkspaces(a.ctx(control), &controlpb.ListWorkspacesRequest{})
	expect(t, err, codes.Unauthenticated, ended)
	Eventually(t, "resources released", func() bool {
		m, err := admin.Runtime.Metrics(Context(t))
		return err == nil && m.ActiveTransfers == 0 && m.Subscribers == 0 && m.RunningExecutions == 0
	})
	// The policy of the workspace terminates the execution.
	e, err := admin.Execution.Status(Context(t), ex.Execution.Id)
	Must(t, err)
	if e.State != controlpb.ExecutionState_EXECUTION_STATE_CANCELLED {
		t.Errorf("state %s", e.State)
	}
}

func TestSessionPolicyKeepAndExpiration(t *testing.T) {
	r := Start(t, func(c *config.Config) {
		c.Sessions.DefaultTTL = 700 * time.Millisecond
		c.Execution.OnSessionEnd = "keep"
	})
	a := newRaw(t, r, "alice")
	ws := a.workspace()
	ex, err := controlpb.NewExecutionServiceClient(a.conn.Control).Start(a.ctx(control),
		&controlpb.StartRequest{WorkspaceId: ws, Command: []string{"sleep", "100"}})
	Must(t, err)
	time.Sleep(900 * time.Millisecond)
	_, err = controlpb.NewWorkspaceServiceClient(a.conn.Control).ListWorkspaces(a.ctx(control), &controlpb.ListWorkspacesRequest{})
	expect(t, err, codes.Unauthenticated, commonpb.ErrorReason_ERROR_REASON_SESSION_INVALID)
	// The SDK keeps the session valid over its duration.
	c := r.Client("alice")
	id := c.Session().Session.Id
	time.Sleep(1200 * time.Millisecond)
	e, err := c.Execution.Status(Context(t), ex.Execution.Id)
	Must(t, err)
	if e.Finished() || c.Session().Session.Id != id {
		t.Errorf("state %s, session %s", e.State, c.Session().Session.Id)
	}
}

func TestOwnership(t *testing.T) {
	r := Start(t, nil)
	a, b, ctx := r.Client("alice"), r.Client("bob"), Context(t)
	ws := Workspace(t, a)
	e := Shell(t, a, ws, "sleep 100")
	s, err := a.Secrets.Inject(ctx, "x", []byte("x"), 0)
	Must(t, err)
	_, e1 := b.Workspaces.Get(ctx, ws)
	_, e2 := b.Execution.Status(ctx, e.ID)
	_, e3 := b.Secrets.Status(ctx, s.ID)
	_, e4 := b.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"true"}})
	_, e5 := b.Logs.Get(ctx, e.ID, 0, 0)
	_, e6 := b.Terminal.Attach(ctx, e.ID, pawaanpu.AttachOptions{})
	_, e7 := b.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: Workspace(t, b), Command: []string{"true"},
		SecretEnv: map[string]string{"X": s.ID}})
	if e6 == nil { // The error is received with the first message.
		tm, _ := b.Terminal.Attach(ctx, e.ID, pawaanpu.AttachOptions{})
		_, e6 = tm.Recv()
	}
	for i, err := range []error{e1, e2, e3, e4, e5, e6, e7, b.Execution.Cancel(ctx, e.ID), b.Secrets.Revoke(ctx, s.ID),
		b.Files.Write(ctx, ws, "f", strings.NewReader("x")), b.Workspaces.Destroy(ctx, ws, true)} {
		if !pawaanpu.IsNotFound(err) {
			t.Errorf("%d: expected NotFound, got %v", i+1, err)
		}
	}
	// bob doesn't receive the events of alice.
	rep, err := b.Events.Replay(ctx, nil, nil)
	Must(t, err)
	for {
		m, err := rep.Recv()
		if err != nil {
			break
		}
		if m.GetEvent().ExecutionId == e.ID || m.GetEvent().WorkspaceId == ws {
			t.Errorf("event of another client: %v", m)
		}
	}
	if err := b.Logs.Runtime(ctx, false, func(string) error { return nil }); status.Code(err) != codes.PermissionDenied {
		t.Errorf("log of the runtime: %v", err)
	}
}

// The files outside of the workspace are not reachable by the daemon, that
// could have more privileges than the processes.
func TestWorkspaceEscape(t *testing.T) {
	r := Start(t, nil)
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	secret := filepath.Join(r.Dir, "private")
	Must(t, os.WriteFile(secret, []byte("private"), 0600))
	Output(t, c, Shell(t, c, ws, "ln -s "+r.Dir+" out; ln -s "+secret+" f; mkdir d; ln "+secret+" d/hard; true").ID)
	var out bytes.Buffer
	for name, err := range map[string]error{
		"read symlink":     c.Files.Read(ctx, ws, "f", &out),
		"read via symlink": c.Files.Read(ctx, ws, "out/private", &out),
		"write":            c.Files.Write(ctx, ws, "out/new", strings.NewReader("x")),
		"mkdir":            c.Filesystem.Mkdir(ctx, ws, "out/dir", 0),
		"remove":           c.Filesystem.Remove(ctx, ws, "out/private", false),
		"dotdot":           c.Files.Read(ctx, ws, "../../lock", &out),
		"chmod":            c.Filesystem.Chmod(ctx, ws, "f", 0777),
		"chown":            c.Filesystem.Chown(ctx, ws, "d", 0, 0),
		"rename":           c.Filesystem.Rename(ctx, ws, "d", "out/d"),
		"fetch":            c.Archives.FetchTar(ctx, ws, "out", &out),
	} {
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := c.Filesystem.List(ctx, ws, "out"); err == nil {
		t.Error("list via symlink accepted")
	}
	if _, err := c.Filesystem.Stat(ctx, ws, "d/hard"); err == nil && os.Geteuid() == 0 {
		// The kernel accepted the hard link (fs.protected_hardlinks = 0).
		if err := c.Files.Read(ctx, ws, "d/hard", &out); err == nil {
			t.Error("hard link to a private file readable")
		}
		if err := c.Archives.FetchTar(ctx, ws, "d", &out); err == nil {
			t.Error("hard link to a private file on the archive")
		}
	}
	if strings.Contains(out.String(), "private") && !strings.Contains(out.String(), secret) {
		t.Error("private content received")
	}
	if i, err := os.Stat(secret); err != nil || i.Mode().Perm() != 0600 {
		t.Errorf("file modified: %v %v", i, err)
	}
	if _, err := os.Stat(filepath.Join(r.Dir, "new")); err == nil {
		t.Error("file created outside of the workspace")
	}
	// The links are archived without following them.
	out.Reset()
	Must(t, c.Filesystem.Remove(ctx, ws, "d", true))
	Must(t, c.Archives.FetchTar(ctx, ws, ".", &out))
	links := 0
	for tr := tar.NewReader(&out); ; {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if h.Typeflag == tar.TypeSymlink {
			links++
		}
	}
	if links != 2 {
		t.Errorf("%d symlinks", links)
	}
}

func TestMaliciousArchive(t *testing.T) {
	r := Start(t, func(c *config.Config) { c.Transfers.MaxExtractedSize = 10 << 20 })
	c, ctx := r.Client("alice"), Context(t)
	ws := Workspace(t, c)
	build := func(hs ...tar.Header) *bytes.Buffer {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, h := range hs {
			h.Mode = 0644
			Must(t, w.WriteHeader(&h))
			w.Write(make([]byte, h.Size))
		}
		w.Close()
		return &b
	}
	good := tar.Header{Name: "good", Typeflag: tar.TypeReg, Size: 10}
	err := c.Archives.UploadTar(ctx, ws, build(good, tar.Header{Name: "../../evil", Typeflag: tar.TypeReg}), "dest")
	expect(t, err, codes.InvalidArgument, commonpb.ErrorReason_ERROR_REASON_UNSAFE_ARCHIVE)
	err = c.Archives.UploadTar(ctx, ws, build(good, tar.Header{Name: "bomb", Typeflag: tar.TypeReg, Size: 11 << 20}), "dest")
	expect(t, err, codes.ResourceExhausted, commonpb.ErrorReason_ERROR_REASON_LIMIT)
	err = c.Archives.UploadTar(ctx, ws, strings.NewReader(strings.Repeat("not a tar", 1000)), "dest")
	expect(t, err, codes.InvalidArgument, 0)
	if _, err := c.Filesystem.Stat(ctx, ws, "dest"); !pawaanpu.IsNotFound(err) {
		t.Errorf("invalid archive published: %v", err)
	}
	if d, _ := os.ReadDir(filepath.Join(r.Dir, "state/workspaces", ws, "staging")); len(d) != 0 {
		t.Errorf("staging not empty: %v", d)
	}
}

// The core of the daemon must not depend on the client, and the client must
// not depend on the implementation of the daemon.
func TestDependencies(t *testing.T) {
	const m = "github.com/MottainaiCI/mottainai-pawaanpu/"
	for pkg, forbidden := range map[string][]string{
		"cmd/mottainai-pawaanpu": {m + "pkg/client"},
		"pkg/client":             {m + "internal/", "github.com/spf13/viper/remote"},
	} {
		out, err := exec.Command("go", "list", "-deps", m+pkg).Output()
		Must(t, err)
		for _, f := range forbidden {
			if strings.Contains(string(out), f) {
				t.Errorf("%s depends on %s", pkg, f)
			}
		}
	}
}
