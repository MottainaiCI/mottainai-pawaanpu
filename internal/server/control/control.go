/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package control implements the services of the control plane.
package control

import (
	"context"
	"errors"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/core"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/filesystem"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/secrets"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/server/auth"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/session"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/version"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/workspace"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/archive"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Register adds all the services of the control plane.
func Register(c *core.Runtime) func(grpc.ServiceRegistrar) {
	return func(r grpc.ServiceRegistrar) {
		controlpb.RegisterRuntimeServiceServer(r, &runtimeService{core: c})
		controlpb.RegisterSessionServiceServer(r, &sessionService{core: c})
		controlpb.RegisterExecutionServiceServer(r, &executionService{core: c})
		controlpb.RegisterWorkspaceServiceServer(r, &workspaceService{core: c})
		controlpb.RegisterFilesystemControlServiceServer(r, &filesystemService{core: c})
		controlpb.RegisterSecretServiceServer(r, &secretService{core: c})
		controlpb.RegisterTransferControlServiceServer(r, &transferService{core: c})
		controlpb.RegisterIsolationServiceServer(r, &isolationService{core: c})
	}
}

// paginate returns a page of items sorted by id. The token is the last id.
func paginate[T any](items []T, page *commonpb.PageRequest, id func(T) string) ([]T, *commonpb.PageResponse) {
	size, from := filesystem.PageSize(page.GetPageSize()), 0
	if t := page.GetPageToken(); t != "" {
		from = sort.Search(len(items), func(i int) bool { return id(items[i]) > t })
	}
	to := min(from+size, len(items))
	resp := &commonpb.PageResponse{}
	if to < len(items) {
		resp.NextPageToken = id(items[to-1])
	}
	return items[from:to], resp
}

func capabilities(c *core.Runtime) *commonpb.Capabilities {
	d, t := c.Config.Planes.Data, c.Config.Transfers
	def, _ := archive.ParseCompression(d.Compression) // Already validated.
	ans := &commonpb.Capabilities{
		ProtocolVersion: version.Protocol, Compressions: archive.Supported, DefaultCompression: def,
		ChunkSize: uint32(d.ChunkSize), MaxCompressedSize: uint64(t.MaxCompressedSize),
		MaxExtractedSize: uint64(t.MaxExtractedSize),
		Features:         []string{"pty", "secrets", "archives", "files"},
	}
	if c.Config.Planes.Events.ReplayEnabled {
		ans.Features = append(ans.Features, "event-replay")
	}
	if c.Config.Execution.CgroupParent != "" {
		ans.Features = append(ans.Features, "resource-limits")
	}
	if c.IsolationError == nil {
		ans.Features = append(ans.Features, "isolation")
	}
	if c.Config.IsolationManagement {
		ans.Features = append(ans.Features, "isolation-management")
	}
	seen := map[string]bool{}
	for _, e := range c.Endpoints() {
		if tr := e.Health().Transport; !seen[tr] {
			seen[tr] = true
			ans.Transports = append(ans.Transports, tr)
		}
	}
	return ans
}

type runtimeService struct {
	controlpb.UnimplementedRuntimeServiceServer
	core *core.Runtime
}

func (s *runtimeService) GetInfo(context.Context, *controlpb.GetInfoRequest) (*controlpb.GetInfoResponse, error) {
	return &controlpb.GetInfoResponse{Name: s.core.Config.Agent.Name, InstanceId: s.core.InstanceID,
		Version: version.Version, StartedAt: timestamppb.New(s.core.Started)}, nil
}

func (s *runtimeService) GetVersion(context.Context, *controlpb.GetVersionRequest) (*controlpb.GetVersionResponse, error) {
	return &controlpb.GetVersionResponse{Version: version.Version, BuildCommit: version.BuildCommit,
		BuildTime: version.BuildTime, GoVersion: runtime.Version(), ProtocolVersion: version.Protocol}, nil
}

func (s *runtimeService) GetCapabilities(context.Context, *controlpb.GetCapabilitiesRequest) (*controlpb.GetCapabilitiesResponse, error) {
	return &controlpb.GetCapabilitiesResponse{Capabilities: capabilities(s.core)}, nil
}

func (s *runtimeService) GetSystemInfo(ctx context.Context, _ *controlpb.GetSystemInfoRequest) (*controlpb.GetSystemInfoResponse, error) {
	host, _ := os.Hostname()
	ans := &controlpb.GetSystemInfoResponse{Hostname: host, Os: runtime.GOOS, Arch: runtime.GOARCH,
		Kernel: resources.Kernel(), Cpus: uint32(runtime.NumCPU()), Load: proto.Float64(resources.Load())}
	ans.MemoryTotal, ans.MemoryAvailable = resources.Memory()
	ans.DiskTotal, ans.DiskAvailable = resources.Disk(s.core.Config.Agent.StateDir)
	if auth.From(ctx).Identity.Namespace != "" {
		return ans, nil
	}
	for _, i := range resources.Interfaces() {
		ans.Interfaces = append(ans.Interfaces, &controlpb.NetworkInterface{Name: i.Name, Addresses: i.Addresses, Uplink: i.Uplink})
	}
	return ans, nil
}

func (s *runtimeService) GetMetrics(context.Context, *controlpb.GetMetricsRequest) (*controlpb.GetMetricsResponse, error) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	c := s.core
	ans := &controlpb.GetMetricsResponse{Sessions: uint32(c.Sessions.Count()), Workspaces: uint32(c.Workspaces.Count()),
		RunningExecutions: uint32(c.Executions.Running()), ActiveTransfers: uint32(c.Transfers.Active()),
		Subscribers: uint32(c.Subscribers.InUse()), Terminals: uint32(c.Terminals.InUse()),
		LogBytes: c.Logs.Size(), EventsPublished: c.Events.Last(),
		MemoryHeap: mem.HeapAlloc, Goroutines: uint32(runtime.NumGoroutine())}
	ans.StagingBytes, ans.DataReceivedBytes, ans.DataSentBytes = c.Transfers.Counters()
	return ans, nil
}

func (s *runtimeService) Health(ctx context.Context, _ *controlpb.HealthRequest) (*controlpb.HealthResponse, error) {
	ans := &controlpb.HealthResponse{Status: controlpb.HealthResponse_STATUS_SERVING}
	a := auth.From(ctx)
	for _, e := range s.core.Endpoints() {
		h := e.Health()
		if a.Identity.Namespace != "" && h.Name != a.Listener {
			continue // The other listeners aren't visible from a namespace.
		}
		if !h.Serving {
			ans.Status = controlpb.HealthResponse_STATUS_DEGRADED
		}
		ans.Listeners = append(ans.Listeners, h)
	}
	if s.core.Stopping.Load() {
		ans.Status = controlpb.HealthResponse_STATUS_STOPPING
	}
	return ans, nil
}

func (s *runtimeService) UpdateRevocationList(ctx context.Context, req *controlpb.UpdateRevocationListRequest) (*controlpb.UpdateRevocationListResponse, error) {
	r := s.core.Revocations
	switch err := r.Update(auth.From(ctx).Identity, req.Crl); {
	case errors.Is(err, security.ErrRevocationList):
		return nil, status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, security.ErrOldRevocationList):
		return nil, errs.Precondition("%s", err)
	case err != nil:
		return nil, err
	}
	// From now nobody can enter with them.
	ans := &controlpb.UpdateRevocationListResponse{Sessions: uint32(s.core.Sessions.EndAll(r.RevokedIdentity))}
	ans.Executions = s.core.Executions.CancelOwners(func(owner string) bool {
		if i := strings.LastIndex(owner, "/cert:"); i >= 0 { // Of a namespace.
			owner = owner[i+1:]
		}
		name, ok := strings.CutPrefix(owner, "cert:")
		return ok && slices.Contains(req.Users, name)
	}, "access of the user revoked")
	return ans, nil
}

func (s *runtimeService) UpdateCertificate(ctx context.Context, req *controlpb.UpdateCertificateRequest) (*controlpb.UpdateCertificateResponse, error) {
	files := []string{}
	for _, p := range s.core.Config.TLSProfiles {
		if !slices.Contains(files, p.Cert) {
			files = append(files, p.Cert)
		}
	}
	expires, err := security.RenewServerCertificate(auth.From(ctx).Identity, files, req.Certificate)
	if errors.Is(err, security.ErrServerCertificate) {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	if err != nil {
		return nil, err
	}
	return &controlpb.UpdateCertificateResponse{ExpiresAt: timestamppb.New(expires)}, nil
}

type sessionService struct {
	controlpb.UnimplementedSessionServiceServer
	core *core.Runtime
}

func sessionProto(i *session.Info) *controlpb.Session {
	return &controlpb.Session{Id: i.ID, ClientName: i.ClientName,
		Identity: &commonpb.Identity{Name: i.Identity.Name, Admin: i.Identity.Admin,
			Permissions: i.Identity.Permissions.Names()},
		CreatedAt: timestamppb.New(i.Created), ExpiresAt: timestamppb.New(i.Expires)}
}

func tokensProto(tokens []session.PlaneToken) []*controlpb.PlaneToken {
	ans := []*controlpb.PlaneToken{}
	for _, t := range tokens {
		ans = append(ans, &controlpb.PlaneToken{Plane: t.Plane.Proto(), Token: t.Value, ExpiresAt: timestamppb.New(t.Expires)})
	}
	return ans
}

func (s *sessionService) OpenSession(ctx context.Context, req *controlpb.OpenSessionRequest) (*controlpb.OpenSessionResponse, error) {
	if v := req.ProtocolVersion; v != "" && !compatible(v) {
		return nil, errs.Precondition("protocol version %s not supported, the runtime uses %s", v, version.Protocol)
	}
	if s.core.Stopping.Load() {
		return nil, errs.Precondition("the runtime is stopping")
	}
	if len(req.ClientName) > 256 {
		return nil, errs.Invalid("client name too long")
	}
	a := auth.From(ctx)
	info, renew, tokens, err := s.core.Sessions.Open(*a.Identity, req.ClientName, req.Ttl.AsDuration())
	if err != nil {
		return nil, err
	}
	ans := &controlpb.OpenSessionResponse{Session: sessionProto(info), RuntimeInstanceId: s.core.InstanceID,
		ProtocolVersion: version.Protocol, Capabilities: capabilities(s.core), Tokens: tokensProto(tokens), RenewToken: renew}
	for _, e := range s.core.Endpoints() {
		if h := e.Health(); h.Name == a.Listener {
			ans.Endpoints = append(ans.Endpoints, &controlpb.PlaneEndpoint{Plane: e.Plane().Proto(),
				Transport: h.Transport, Address: h.Address})
		}
	}
	return ans, nil
}

// compatible compares the major version.
func compatible(v string) bool {
	major := func(s string) string {
		for i, c := range s {
			if c == '.' {
				return s[:i]
			}
		}
		return s
	}
	return major(v) == major(version.Protocol)
}

func (s *sessionService) GetSession(ctx context.Context, _ *controlpb.GetSessionRequest) (*controlpb.GetSessionResponse, error) {
	a := auth.From(ctx)
	i, err := s.core.Sessions.Get(a.Identity, a.Session.ID)
	if err != nil {
		return nil, err
	}
	return &controlpb.GetSessionResponse{Session: sessionProto(i)}, nil
}

func (s *sessionService) RenewSession(ctx context.Context, req *controlpb.RenewSessionRequest) (*controlpb.RenewSessionResponse, error) {
	i, tokens, err := s.core.Sessions.Renew(auth.From(ctx).Identity, req.SessionId, req.RenewToken)
	if err != nil {
		return nil, err
	}
	return &controlpb.RenewSessionResponse{Session: sessionProto(i), Tokens: tokensProto(tokens)}, nil
}

func (s *sessionService) CloseSession(ctx context.Context, req *controlpb.CloseSessionRequest) (*controlpb.CloseSessionResponse, error) {
	a := auth.From(ctx)
	id := req.SessionId
	if id == "" {
		id = a.Session.ID
	}
	if err := s.core.Sessions.Close(a.Identity, id); err != nil {
		return nil, err
	}
	return &controlpb.CloseSessionResponse{}, nil
}

func (s *sessionService) ListSessions(ctx context.Context, req *controlpb.ListSessionsRequest) (*controlpb.ListSessionsResponse, error) {
	items, page := paginate(s.core.Sessions.List(auth.From(ctx).Identity), req.Page, func(i *session.Info) string { return i.ID })
	ans := &controlpb.ListSessionsResponse{Page: page}
	for _, i := range items {
		ans.Sessions = append(ans.Sessions, sessionProto(i))
	}
	return ans, nil
}

type executionService struct {
	controlpb.UnimplementedExecutionServiceServer
	core *core.Runtime
}

func (s *executionService) Start(ctx context.Context, req *controlpb.StartRequest) (*controlpb.StartResponse, error) {
	a := auth.From(ctx)
	ws, err := s.core.Workspaces.Get(a.Identity, req.WorkspaceId)
	if err != nil {
		return nil, err
	}
	e, err := s.core.Executions.Start(a.Identity, a.Session.ID, ws, req)
	if err != nil {
		return nil, err
	}
	// The session could end during the start, after its cleanup.
	if a.Session.Context().Err() != nil {
		s.core.Executions.SessionEnded(a.Session.ID)
	}
	return &controlpb.StartResponse{Execution: e.Proto()}, nil
}

func (s *executionService) Status(ctx context.Context, req *controlpb.StatusRequest) (*controlpb.StatusResponse, error) {
	e, err := s.core.Executions.Get(auth.From(ctx).Identity, req.ExecutionId)
	if err != nil {
		return nil, err
	}
	return &controlpb.StatusResponse{Execution: e.Proto()}, nil
}

func (s *executionService) List(ctx context.Context, req *controlpb.ListExecutionsRequest) (*controlpb.ListExecutionsResponse, error) {
	items, page := paginate(s.core.Executions.List(auth.From(ctx).Identity, req.WorkspaceId, req.RunningOnly),
		req.Page, (*controlpb.Execution).GetId)
	return &controlpb.ListExecutionsResponse{Executions: items, Page: page}, nil
}

func (s *executionService) Wait(ctx context.Context, req *controlpb.WaitRequest) (*controlpb.WaitResponse, error) {
	e, err := s.core.Executions.Get(auth.From(ctx).Identity, req.ExecutionId)
	if err != nil {
		return nil, err
	}
	timeout := s.core.Config.Planes.Control.MaxWait
	if t := req.Timeout.AsDuration(); t > 0 {
		timeout = min(t, timeout)
	}
	// The answer must be sent before the deadline of the request.
	if d, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(d)*9/10)
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-e.Done():
		return &controlpb.WaitResponse{Execution: e.Proto(), Done: true}, nil
	case <-t.C:
		return &controlpb.WaitResponse{Execution: e.Proto()}, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

func (s *executionService) Cancel(ctx context.Context, req *controlpb.CancelRequest) (*controlpb.CancelResponse, error) {
	var grace *time.Duration
	if req.GracePeriod != nil {
		d := req.GracePeriod.AsDuration()
		grace = &d
	}
	e, err := s.core.Executions.Cancel(auth.From(ctx).Identity, req.ExecutionId, grace)
	if err != nil {
		return nil, err
	}
	return &controlpb.CancelResponse{Execution: e.Proto()}, nil
}

func (s *executionService) Signal(ctx context.Context, req *controlpb.SignalRequest) (*controlpb.SignalResponse, error) {
	return &controlpb.SignalResponse{}, s.core.Executions.Signal(auth.From(ctx).Identity, req.ExecutionId, req.Signal)
}

func (s *executionService) GetExecutionMetadata(ctx context.Context, req *controlpb.GetExecutionMetadataRequest) (*controlpb.GetExecutionMetadataResponse, error) {
	return s.core.Executions.Metadata(auth.From(ctx).Identity, req.ExecutionId)
}

type workspaceService struct {
	controlpb.UnimplementedWorkspaceServiceServer
	core *core.Runtime
}

func workspaceProto(i workspace.Info) *controlpb.Workspace {
	ans := &controlpb.Workspace{Id: i.ID, Name: i.Name, Owner: i.Owner, Labels: i.Labels,
		QuotaBytes: i.QuotaBytes, SessionPolicy: i.SessionPolicy, CreatedAt: timestamppb.New(i.Created)}
	if s := i.Isolation; s != nil {
		ans.Isolation = &controlpb.Isolation{Profile: s.Profile, Mode: s.Mode(), Network: s.Network, Arch: s.Arch, Root: s.Root}
	}
	return ans
}

func (s *workspaceService) CreateWorkspace(ctx context.Context, req *controlpb.CreateWorkspaceRequest) (*controlpb.CreateWorkspaceResponse, error) {
	w, err := s.core.Workspaces.Create(auth.From(ctx).Identity, req)
	if err != nil {
		return nil, err
	}
	return &controlpb.CreateWorkspaceResponse{Workspace: workspaceProto(w.Info())}, nil
}

func (s *workspaceService) GetWorkspace(ctx context.Context, req *controlpb.GetWorkspaceRequest) (*controlpb.GetWorkspaceResponse, error) {
	w, err := s.core.Workspaces.Get(auth.From(ctx).Identity, req.WorkspaceId)
	if err != nil {
		return nil, err
	}
	return &controlpb.GetWorkspaceResponse{Workspace: workspaceProto(w.Info())}, nil
}

func (s *workspaceService) ListWorkspaces(ctx context.Context, req *controlpb.ListWorkspacesRequest) (*controlpb.ListWorkspacesResponse, error) {
	items, page := paginate(s.core.Workspaces.List(auth.From(ctx).Identity), req.Page, func(i workspace.Info) string { return i.ID })
	ans := &controlpb.ListWorkspacesResponse{Page: page}
	for _, i := range items {
		ans.Workspaces = append(ans.Workspaces, workspaceProto(i))
	}
	return ans, nil
}

func (s *workspaceService) UpdateWorkspace(ctx context.Context, req *controlpb.UpdateWorkspaceRequest) (*controlpb.UpdateWorkspaceResponse, error) {
	w, err := s.core.Workspaces.Update(auth.From(ctx).Identity, req)
	if err != nil {
		return nil, err
	}
	return &controlpb.UpdateWorkspaceResponse{Workspace: workspaceProto(w.Info())}, nil
}

func (s *workspaceService) DestroyWorkspace(ctx context.Context, req *controlpb.DestroyWorkspaceRequest) (*controlpb.DestroyWorkspaceResponse, error) {
	id := auth.From(ctx).Identity
	if _, err := s.core.Workspaces.Get(id, req.WorkspaceId); err != nil {
		return nil, err
	}
	if req.Force {
		if err := s.core.Executions.CancelWorkspace(ctx, req.WorkspaceId); err != nil {
			return nil, err
		}
		if err := s.core.Transfers.CancelWorkspace(ctx, req.WorkspaceId); err != nil {
			return nil, err
		}
	}
	return &controlpb.DestroyWorkspaceResponse{}, s.core.Workspaces.Destroy(id, req.WorkspaceId)
}

func (s *workspaceService) GetWorkspaceUsage(ctx context.Context, req *controlpb.GetWorkspaceUsageRequest) (*controlpb.GetWorkspaceUsageResponse, error) {
	w, err := s.core.Workspaces.Get(auth.From(ctx).Identity, req.WorkspaceId)
	if err != nil {
		return nil, err
	}
	bytes, files, err := s.core.Workspaces.Usage(ctx, w)
	if err != nil {
		return nil, err
	}
	ans := &controlpb.GetWorkspaceUsageResponse{Bytes: bytes, Files: files, QuotaBytes: w.Info().QuotaBytes}
	ans.MemoryBytes, ans.CpuUsec, ans.Processes = s.core.Executions.Usage(w.ID())
	return ans, nil
}

type secretService struct {
	controlpb.UnimplementedSecretServiceServer
	core *core.Runtime
}

func (s *secretService) InjectSecret(ctx context.Context, req *controlpb.InjectSecretRequest) (*controlpb.InjectSecretResponse, error) {
	defer clear(req.Value)
	id := auth.From(ctx).Identity
	if req.WorkspaceId != "" {
		if _, err := s.core.Workspaces.Get(id, req.WorkspaceId); err != nil {
			return nil, err
		}
	}
	v, replaced, err := s.core.Secrets.Inject(id, secrets.Options{Name: req.Name, Value: req.Value, TTL: req.Ttl.AsDuration(),
		WorkspaceID: req.WorkspaceId, Replace: req.Replace})
	if err != nil {
		return nil, err
	}
	if req.WorkspaceId != "" {
		// Removed in the meantime, maybe before the secret was registered.
		if _, err := s.core.Workspaces.Get(id, req.WorkspaceId); err != nil {
			s.core.Secrets.WorkspaceRemoved(req.WorkspaceId)
			return nil, err
		}
	}
	return &controlpb.InjectSecretResponse{Secret: v, Replaced: replaced}, nil
}

func (s *secretService) AttachSecret(ctx context.Context, req *controlpb.AttachSecretRequest) (*controlpb.AttachSecretResponse, error) {
	id := auth.From(ctx).Identity
	e, err := s.core.Executions.Get(id, req.ExecutionId)
	if err != nil {
		return nil, err
	}
	select {
	case <-e.Done():
		return nil, errs.Precondition("the execution %s is finished", e.ID)
	default:
	}
	p, err := s.core.Secrets.Attach(id, req.SecretId, req.ExecutionId, req.File)
	if err != nil {
		return nil, err
	}
	return &controlpb.AttachSecretResponse{Path: p}, nil
}

func (s *secretService) DetachSecret(ctx context.Context, req *controlpb.DetachSecretRequest) (*controlpb.DetachSecretResponse, error) {
	return &controlpb.DetachSecretResponse{}, s.core.Secrets.Detach(auth.From(ctx).Identity, req.SecretId, req.ExecutionId)
}

func (s *secretService) RevokeSecret(ctx context.Context, req *controlpb.RevokeSecretRequest) (*controlpb.RevokeSecretResponse, error) {
	return &controlpb.RevokeSecretResponse{}, s.core.Secrets.Revoke(auth.From(ctx).Identity, req.SecretId)
}

func (s *secretService) ListSecretReferences(ctx context.Context, req *controlpb.ListSecretReferencesRequest) (*controlpb.ListSecretReferencesResponse, error) {
	items, page := paginate(s.core.Secrets.List(auth.From(ctx).Identity), req.Page, (*controlpb.Secret).GetId)
	return &controlpb.ListSecretReferencesResponse{Secrets: items, Page: page}, nil
}

func (s *secretService) GetSecretStatus(ctx context.Context, req *controlpb.GetSecretStatusRequest) (*controlpb.GetSecretStatusResponse, error) {
	v, err := s.core.Secrets.Get(auth.From(ctx).Identity, req.SecretId)
	if err != nil {
		return nil, err
	}
	return &controlpb.GetSecretStatusResponse{Secret: v}, nil
}

type transferService struct {
	controlpb.UnimplementedTransferControlServiceServer
	core *core.Runtime
}

func (s *transferService) PrepareUpload(ctx context.Context, req *controlpb.PrepareUploadRequest) (*controlpb.PrepareTransferResponse, error) {
	a := auth.From(ctx)
	w, err := s.core.Workspaces.Get(a.Identity, req.WorkspaceId)
	if err != nil {
		return nil, err
	}
	return s.core.Transfers.PrepareUpload(ctx, a.Identity, a.Session.ID, w, req)
}

func (s *transferService) PrepareFetch(ctx context.Context, req *controlpb.PrepareFetchRequest) (*controlpb.PrepareTransferResponse, error) {
	a := auth.From(ctx)
	w, err := s.core.Workspaces.Get(a.Identity, req.WorkspaceId)
	if err != nil {
		return nil, err
	}
	return s.core.Transfers.PrepareFetch(a.Identity, a.Session.ID, w, req)
}

func (s *transferService) GetTransferStatus(ctx context.Context, req *controlpb.GetTransferStatusRequest) (*controlpb.GetTransferStatusResponse, error) {
	t, err := s.core.Transfers.Get(auth.From(ctx).Identity, req.TransferId)
	if err != nil {
		return nil, err
	}
	return &controlpb.GetTransferStatusResponse{Transfer: t.Proto()}, nil
}

func (s *transferService) ListTransfers(ctx context.Context, req *controlpb.ListTransfersRequest) (*controlpb.ListTransfersResponse, error) {
	items, page := paginate(s.core.Transfers.List(auth.From(ctx).Identity, req.WorkspaceId, req.ActiveOnly),
		req.Page, (*controlpb.Transfer).GetId)
	return &controlpb.ListTransfersResponse{Transfers: items, Page: page}, nil
}

func (s *transferService) CancelTransfer(ctx context.Context, req *controlpb.CancelTransferRequest) (*controlpb.CancelTransferResponse, error) {
	t, err := s.core.Transfers.Cancel(auth.From(ctx).Identity, req.TransferId)
	if err != nil {
		return nil, err
	}
	return &controlpb.CancelTransferResponse{Transfer: t.Proto()}, nil
}
