/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package pawaanpu

import (
	"context"
	"syscall"
	"time"

	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/durationpb"
)

// call executes a control operation with the default deadline.
func call[Req, Resp any](c *Client, ctx context.Context,
	f func(context.Context, Req, ...grpc.CallOption) (Resp, error), req Req) (Resp, error) {
	ctx, cancel := c.timeout(ctx)
	defer cancel()
	resp, err := f(ctx, req)
	return resp, wrapError(err)
}

// pages reads all the pages of a list.
func pages[T any](f func(*commonpb.PageRequest) ([]T, *commonpb.PageResponse, error)) ([]T, error) {
	ans, req := []T{}, &commonpb.PageRequest{}
	for {
		items, page, err := f(req)
		if err != nil {
			return nil, err
		}
		ans = append(ans, items...)
		if page.GetNextPageToken() == "" {
			return ans, nil
		}
		req = &commonpb.PageRequest{PageToken: page.NextPageToken}
	}
}

func optionalDuration(d time.Duration) *durationpb.Duration {
	if d <= 0 {
		return nil
	}
	return durationpb.New(d)
}

// RuntimeClient returns the information of the runtime.
type RuntimeClient struct {
	c   *Client
	rpc controlpb.RuntimeServiceClient
}

func (r *RuntimeClient) Info(ctx context.Context) (*controlpb.GetInfoResponse, error) {
	return call(r.c, ctx, r.rpc.GetInfo, &controlpb.GetInfoRequest{})
}

func (r *RuntimeClient) Version(ctx context.Context) (*controlpb.GetVersionResponse, error) {
	return call(r.c, ctx, r.rpc.GetVersion, &controlpb.GetVersionRequest{})
}

func (r *RuntimeClient) Capabilities(ctx context.Context) (*commonpb.Capabilities, error) {
	resp, err := call(r.c, ctx, r.rpc.GetCapabilities, &controlpb.GetCapabilitiesRequest{})
	return resp.GetCapabilities(), err
}

func (r *RuntimeClient) SystemInfo(ctx context.Context) (*controlpb.GetSystemInfoResponse, error) {
	return call(r.c, ctx, r.rpc.GetSystemInfo, &controlpb.GetSystemInfoRequest{})
}

func (r *RuntimeClient) Metrics(ctx context.Context) (*controlpb.GetMetricsResponse, error) {
	return call(r.c, ctx, r.rpc.GetMetrics, &controlpb.GetMetricsRequest{})
}

// UpdateRevocationList replaces the certificates revoked by the CA of the client.
// crl is signed by the CA. The executions of the users are cancelled.
func (r *RuntimeClient) UpdateRevocationList(ctx context.Context, crl []byte, users ...string) (*controlpb.UpdateRevocationListResponse, error) {
	return call(r.c, ctx, r.rpc.UpdateRevocationList, &controlpb.UpdateRevocationListRequest{Crl: crl, Users: users})
}

// UpdateCertificate extends the validity of the certificate of the runtime. It's
// signed, for the same key, by the CA of the client.
func (r *RuntimeClient) UpdateCertificate(ctx context.Context, der []byte) (*controlpb.UpdateCertificateResponse, error) {
	return call(r.c, ctx, r.rpc.UpdateCertificate, &controlpb.UpdateCertificateRequest{Certificate: der})
}

func (r *RuntimeClient) Health(ctx context.Context) (*controlpb.HealthResponse, error) {
	return call(r.c, ctx, r.rpc.Health, &controlpb.HealthRequest{})
}

// SessionsClient manages the sessions. The session of the client is renewed
// automatically.
type SessionsClient struct {
	c   *Client
	rpc controlpb.SessionServiceClient
}

func (s *SessionsClient) Get(ctx context.Context) (*controlpb.Session, error) {
	resp, err := call(s.c, ctx, s.rpc.GetSession, &controlpb.GetSessionRequest{})
	return resp.GetSession(), err
}

func (s *SessionsClient) List(ctx context.Context) ([]*controlpb.Session, error) {
	return pages(func(p *commonpb.PageRequest) ([]*controlpb.Session, *commonpb.PageResponse, error) {
		resp, err := call(s.c, ctx, s.rpc.ListSessions, &controlpb.ListSessionsRequest{Page: p})
		return resp.GetSessions(), resp.GetPage(), err
	})
}

// Revoke closes another session.
func (s *SessionsClient) Revoke(ctx context.Context, id string) error {
	ctx, _ = s.c.keep.Context(ctx, commonpb.Plane_PLANE_CONTROL)
	_, err := call(s.c, ctx, s.rpc.CloseSession, &controlpb.CloseSessionRequest{SessionId: id})
	return err
}

// Workspace is a working directory of the runtime.
type Workspace struct {
	ID string
	*controlpb.Workspace
}

func newWorkspace(w *controlpb.Workspace) *Workspace { return &Workspace{ID: w.Id, Workspace: w} }

// WorkspaceOptions are the attributes of a new workspace.
type WorkspaceOptions struct {
	Name          string
	Labels        map[string]string
	QuotaBytes    uint64
	SessionPolicy controlpb.SessionPolicy
	// Isolation selects a profile, if the runtime permits it to the client.
	Isolation string
}

type WorkspacesClient struct {
	c   *Client
	rpc controlpb.WorkspaceServiceClient
}

func (w *WorkspacesClient) Create(ctx context.Context, o WorkspaceOptions) (*Workspace, error) {
	resp, err := call(w.c, ctx, w.rpc.CreateWorkspace, &controlpb.CreateWorkspaceRequest{Name: o.Name,
		Labels: o.Labels, QuotaBytes: o.QuotaBytes, SessionPolicy: o.SessionPolicy, Isolation: o.Isolation})
	if err != nil {
		return nil, err
	}
	return newWorkspace(resp.Workspace), nil
}

func (w *WorkspacesClient) Get(ctx context.Context, id string) (*Workspace, error) {
	resp, err := call(w.c, ctx, w.rpc.GetWorkspace, &controlpb.GetWorkspaceRequest{WorkspaceId: id})
	if err != nil {
		return nil, err
	}
	return newWorkspace(resp.Workspace), nil
}

func (w *WorkspacesClient) List(ctx context.Context) ([]*Workspace, error) {
	return pages(func(p *commonpb.PageRequest) ([]*Workspace, *commonpb.PageResponse, error) {
		resp, err := call(w.c, ctx, w.rpc.ListWorkspaces, &controlpb.ListWorkspacesRequest{Page: p})
		ans := []*Workspace{}
		for _, i := range resp.GetWorkspaces() {
			ans = append(ans, newWorkspace(i))
		}
		return ans, resp.GetPage(), err
	})
}

func (w *WorkspacesClient) Update(ctx context.Context, req *controlpb.UpdateWorkspaceRequest) (*Workspace, error) {
	resp, err := call(w.c, ctx, w.rpc.UpdateWorkspace, req)
	if err != nil {
		return nil, err
	}
	return newWorkspace(resp.Workspace), nil
}

// Destroy removes a workspace. With force it stops its executions and
// transfers, otherwise a workspace in use is not removed.
func (w *WorkspacesClient) Destroy(ctx context.Context, id string, force bool) error {
	_, err := call(w.c, ctx, w.rpc.DestroyWorkspace, &controlpb.DestroyWorkspaceRequest{WorkspaceId: id, Force: force})
	return err
}

func (w *WorkspacesClient) Usage(ctx context.Context, id string) (*controlpb.GetWorkspaceUsageResponse, error) {
	return call(w.c, ctx, w.rpc.GetWorkspaceUsage, &controlpb.GetWorkspaceUsageRequest{WorkspaceId: id})
}

// Execution is a process of the runtime.
type Execution struct {
	ID string
	*controlpb.Execution
}

func newExecution(e *controlpb.Execution) *Execution { return &Execution{ID: e.Id, Execution: e} }

// Finished returns true if the process is ended.
func (e *Execution) Finished() bool {
	return e.State != controlpb.ExecutionState_EXECUTION_STATE_RUNNING
}

// Success returns true if the process ended by itself with exit code 0.
func (e *Execution) Success() bool {
	return e.State == controlpb.ExecutionState_EXECUTION_STATE_EXITED && e.ExitCode == 0
}

// ExecutionOptions are the attributes of a new execution.
type ExecutionOptions struct {
	WorkspaceID string
	Name        string
	Command     []string
	Env         map[string]string
	WorkingDir  string // Relative to the workspace.
	Timeout     time.Duration
	// Stdin keeps the stdin open for Terminal.Attach.
	Stdin      bool
	TTY        bool
	Rows, Cols uint32
	// SecretEnv and SecretFiles map the variables and the names of the
	// files to the ids of the secrets.
	SecretEnv      map[string]string
	SecretFiles    map[string]string
	SessionPolicy  controlpb.SessionPolicy
	LogLimitPolicy controlpb.LogLimitPolicy
	// Limits, they require the cgroups on the runtime.
	MemoryLimit    uint64
	CPULimitMillis uint32
	PidsLimit      uint32
}

type ExecutionClient struct {
	c   *Client
	rpc controlpb.ExecutionServiceClient
}

func (e *ExecutionClient) Start(ctx context.Context, o ExecutionOptions) (*Execution, error) {
	req := &controlpb.StartRequest{WorkspaceId: o.WorkspaceID, Name: o.Name, Command: o.Command, Env: o.Env,
		WorkingDir: o.WorkingDir, Stdin: o.Stdin, Tty: o.TTY, Timeout: optionalDuration(o.Timeout),
		SessionPolicy: o.SessionPolicy, LogLimitPolicy: o.LogLimitPolicy, MemoryLimit: o.MemoryLimit,
		CpuLimitMillis: o.CPULimitMillis, PidsLimit: o.PidsLimit}
	if o.Rows > 0 && o.Cols > 0 {
		req.TerminalSize = &controlpb.TerminalSize{Rows: o.Rows, Cols: o.Cols}
	}
	for name, id := range o.SecretEnv {
		req.Secrets = append(req.Secrets, &controlpb.SecretRef{SecretId: id, Target: &controlpb.SecretRef_Env{Env: name}})
	}
	for name, id := range o.SecretFiles {
		req.Secrets = append(req.Secrets, &controlpb.SecretRef{SecretId: id, Target: &controlpb.SecretRef_File{File: name}})
	}
	resp, err := call(e.c, ctx, e.rpc.Start, req)
	if err != nil {
		return nil, err
	}
	return newExecution(resp.Execution), nil
}

func (e *ExecutionClient) Status(ctx context.Context, id string) (*Execution, error) {
	resp, err := call(e.c, ctx, e.rpc.Status, &controlpb.StatusRequest{ExecutionId: id})
	if err != nil {
		return nil, err
	}
	return newExecution(resp.Execution), nil
}

// List returns the executions of a workspace or, with an empty id, of all.
func (e *ExecutionClient) List(ctx context.Context, workspaceID string, runningOnly bool) ([]*Execution, error) {
	return pages(func(p *commonpb.PageRequest) ([]*Execution, *commonpb.PageResponse, error) {
		resp, err := call(e.c, ctx, e.rpc.List, &controlpb.ListExecutionsRequest{
			WorkspaceId: workspaceID, RunningOnly: runningOnly, Page: p})
		ans := []*Execution{}
		for _, i := range resp.GetExecutions() {
			ans = append(ans, newExecution(i))
		}
		return ans, resp.GetPage(), err
	})
}

// Wait waits for the end of an execution, also through a reconnection.
func (e *ExecutionClient) Wait(ctx context.Context, id string) (*Execution, error) {
	r := &retry{c: e.c}
	for {
		resp, err := e.rpc.Wait(ctx, &controlpb.WaitRequest{ExecutionId: id, Timeout: durationpb.New(time.Minute)})
		if err != nil {
			if r.again(ctx, err) {
				continue
			}
			return nil, wrapError(err)
		}
		r.ok()
		if resp.Done {
			return newExecution(resp.Execution), nil
		}
	}
}

// Cancel sends SIGTERM and, after the grace period of the runtime, SIGKILL.
// It doesn't wait for the end.
func (e *ExecutionClient) Cancel(ctx context.Context, id string) error {
	_, err := call(e.c, ctx, e.rpc.Cancel, &controlpb.CancelRequest{ExecutionId: id})
	return err
}

// CancelWithGrace is Cancel with a grace period, 0 to kill immediately.
func (e *ExecutionClient) CancelWithGrace(ctx context.Context, id string, grace time.Duration) error {
	_, err := call(e.c, ctx, e.rpc.Cancel, &controlpb.CancelRequest{ExecutionId: id, GracePeriod: durationpb.New(grace)})
	return err
}

// Signal sends a signal to the process group of the execution.
func (e *ExecutionClient) Signal(ctx context.Context, id string, sig syscall.Signal) error {
	_, err := call(e.c, ctx, e.rpc.Signal, &controlpb.SignalRequest{ExecutionId: id, Signal: int32(sig)})
	return err
}

func (e *ExecutionClient) Metadata(ctx context.Context, id string) (*controlpb.GetExecutionMetadataResponse, error) {
	return call(e.c, ctx, e.rpc.GetExecutionMetadata, &controlpb.GetExecutionMetadataRequest{ExecutionId: id})
}

// FilesystemClient works on the files of a workspace. The content of the files
// is available with FilesClient.
type FilesystemClient struct {
	c   *Client
	rpc controlpb.FilesystemControlServiceClient
}

func (f *FilesystemClient) Stat(ctx context.Context, ws, path string) (*controlpb.FileInfo, error) {
	resp, err := call(f.c, ctx, f.rpc.Stat, &controlpb.StatRequest{WorkspaceId: ws, Path: path})
	return resp.GetInfo(), err
}

func (f *FilesystemClient) List(ctx context.Context, ws, path string) ([]*controlpb.FileInfo, error) {
	return pages(func(p *commonpb.PageRequest) ([]*controlpb.FileInfo, *commonpb.PageResponse, error) {
		resp, err := call(f.c, ctx, f.rpc.ListDirectory, &controlpb.ListDirectoryRequest{WorkspaceId: ws, Path: path, Page: p})
		return resp.GetEntries(), resp.GetPage(), err
	})
}

// Mkdir creates a directory and the missing parents.
func (f *FilesystemClient) Mkdir(ctx context.Context, ws, path string, mode uint32) error {
	_, err := call(f.c, ctx, f.rpc.CreateDirectory, &controlpb.CreateDirectoryRequest{
		WorkspaceId: ws, Path: path, Mode: mode, Parents: true})
	return err
}

func (f *FilesystemClient) Remove(ctx context.Context, ws, path string, recursive bool) error {
	_, err := call(f.c, ctx, f.rpc.Remove, &controlpb.RemoveRequest{WorkspaceId: ws, Path: path, Recursive: recursive})
	return err
}

func (f *FilesystemClient) Rename(ctx context.Context, ws, source, destination string) error {
	_, err := call(f.c, ctx, f.rpc.Rename, &controlpb.RenameRequest{WorkspaceId: ws, Source: source, Destination: destination})
	return err
}

func (f *FilesystemClient) Chmod(ctx context.Context, ws, path string, mode uint32) error {
	_, err := call(f.c, ctx, f.rpc.Chmod, &controlpb.ChmodRequest{WorkspaceId: ws, Path: path, Mode: mode})
	return err
}

func (f *FilesystemClient) Chown(ctx context.Context, ws, path string, uid, gid uint32) error {
	_, err := call(f.c, ctx, f.rpc.Chown, &controlpb.ChownRequest{WorkspaceId: ws, Path: path, Uid: uid, Gid: gid})
	return err
}

func (f *FilesystemClient) Checksum(ctx context.Context, ws, path string) (*controlpb.ChecksumResponse, error) {
	return call(f.c, ctx, f.rpc.Checksum, &controlpb.ChecksumRequest{WorkspaceId: ws, Path: path})
}

func (f *FilesystemClient) ReadLink(ctx context.Context, ws, path string) (string, error) {
	resp, err := call(f.c, ctx, f.rpc.ReadLink, &controlpb.ReadLinkRequest{WorkspaceId: ws, Path: path})
	return resp.GetTarget(), err
}

// Search returns the entries with a base name that matches the glob.
func (f *FilesystemClient) Search(ctx context.Context, ws, path, pattern string) ([]*controlpb.FileInfo, error) {
	return pages(func(p *commonpb.PageRequest) ([]*controlpb.FileInfo, *commonpb.PageResponse, error) {
		resp, err := call(f.c, ctx, f.rpc.Search, &controlpb.SearchRequest{WorkspaceId: ws, Path: path, Pattern: pattern, Page: p})
		return resp.GetEntries(), resp.GetPage(), err
	})
}

// Secret is a reference to a secret: the value is never returned.
type Secret struct {
	ID string
	*controlpb.Secret
	// Replaced is true if Inject updated an existing secret.
	Replaced bool
}

type SecretsClient struct {
	c   *Client
	rpc controlpb.SecretServiceClient
}

// SecretOption is an option of Inject.
type SecretOption func(*controlpb.InjectSecretRequest)

// ForWorkspace binds a secret to a workspace: it can be used only there and it's
// removed with it. The name of an active secret is unique in the workspace.
func ForWorkspace(id string) SecretOption {
	return func(r *controlpb.InjectSecretRequest) { r.WorkspaceId = id }
}

// Replacing updates, with ForWorkspace, the active secret with the same name: it
// maintains the id. Without one it creates a new secret.
func Replacing() SecretOption { return func(r *controlpb.InjectSecretRequest) { r.Replace = true } }

// Inject stores a secret. With ttl 0 it uses the default of the runtime.
func (s *SecretsClient) Inject(ctx context.Context, name string, value []byte, ttl time.Duration, opts ...SecretOption) (*Secret, error) {
	req := &controlpb.InjectSecretRequest{Name: name, Value: value, Ttl: optionalDuration(ttl)}
	for _, o := range opts {
		o(req)
	}
	resp, err := call(s.c, ctx, s.rpc.InjectSecret, req)
	if err != nil {
		return nil, err
	}
	return &Secret{ID: resp.Secret.Id, Secret: resp.Secret, Replaced: resp.Replaced}, nil
}

// Attach writes a secret for a running execution and returns the path.
func (s *SecretsClient) Attach(ctx context.Context, id, executionID, file string) (string, error) {
	resp, err := call(s.c, ctx, s.rpc.AttachSecret, &controlpb.AttachSecretRequest{SecretId: id, ExecutionId: executionID, File: file})
	return resp.GetPath(), err
}

func (s *SecretsClient) Detach(ctx context.Context, id, executionID string) error {
	_, err := call(s.c, ctx, s.rpc.DetachSecret, &controlpb.DetachSecretRequest{SecretId: id, ExecutionId: executionID})
	return err
}

func (s *SecretsClient) Revoke(ctx context.Context, id string) error {
	_, err := call(s.c, ctx, s.rpc.RevokeSecret, &controlpb.RevokeSecretRequest{SecretId: id})
	return err
}

func (s *SecretsClient) Status(ctx context.Context, id string) (*Secret, error) {
	resp, err := call(s.c, ctx, s.rpc.GetSecretStatus, &controlpb.GetSecretStatusRequest{SecretId: id})
	if err != nil {
		return nil, err
	}
	return &Secret{ID: resp.Secret.Id, Secret: resp.Secret}, nil
}

func (s *SecretsClient) List(ctx context.Context) ([]*Secret, error) {
	return pages(func(p *commonpb.PageRequest) ([]*Secret, *commonpb.PageResponse, error) {
		resp, err := call(s.c, ctx, s.rpc.ListSecretReferences, &controlpb.ListSecretReferencesRequest{Page: p})
		ans := []*Secret{}
		for _, i := range resp.GetSecrets() {
			ans = append(ans, &Secret{ID: i.Id, Secret: i})
		}
		return ans, resp.GetPage(), err
	})
}

// TransfersClient returns the state of the transfers. They are created by
// ArchivesClient and FilesClient.
type TransfersClient struct {
	c   *Client
	rpc controlpb.TransferControlServiceClient
}

func (t *TransfersClient) Status(ctx context.Context, id string) (*controlpb.Transfer, error) {
	resp, err := call(t.c, ctx, t.rpc.GetTransferStatus, &controlpb.GetTransferStatusRequest{TransferId: id})
	return resp.GetTransfer(), err
}

func (t *TransfersClient) List(ctx context.Context, workspaceID string, activeOnly bool) ([]*controlpb.Transfer, error) {
	return pages(func(p *commonpb.PageRequest) ([]*controlpb.Transfer, *commonpb.PageResponse, error) {
		resp, err := call(t.c, ctx, t.rpc.ListTransfers, &controlpb.ListTransfersRequest{
			WorkspaceId: workspaceID, ActiveOnly: activeOnly, Page: p})
		return resp.GetTransfers(), resp.GetPage(), err
	})
}

func (t *TransfersClient) Cancel(ctx context.Context, id string) error {
	_, err := call(t.c, ctx, t.rpc.CancelTransfer, &controlpb.CancelTransferRequest{TransferId: id})
	return err
}
