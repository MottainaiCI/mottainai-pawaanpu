/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package transfers implements the transfers of the data plane. They are
// authorized by the control plane.
package transfers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/filesystem"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/workspace"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/archive"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/archive/tarformers"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	datapb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/data"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type (
	state  = controlpb.TransferState
	policy = controlpb.DestinationPolicy
)

const (
	prepared     = controlpb.TransferState_TRANSFER_STATE_PREPARED
	connecting   = controlpb.TransferState_TRANSFER_STATE_CONNECTING
	transferring = controlpb.TransferState_TRANSFER_STATE_TRANSFERRING
	verifying    = controlpb.TransferState_TRANSFER_STATE_VERIFYING
	committing   = controlpb.TransferState_TRANSFER_STATE_COMMITTING
	completed    = controlpb.TransferState_TRANSFER_STATE_COMPLETED
	failed       = controlpb.TransferState_TRANSFER_STATE_FAILED
	cancelled    = controlpb.TransferState_TRANSFER_STATE_CANCELLED
	expired      = controlpb.TransferState_TRANSFER_STATE_EXPIRED

	failIfExists = controlpb.DestinationPolicy_DESTINATION_POLICY_FAIL_IF_EXISTS
	replace      = controlpb.DestinationPolicy_DESTINATION_POLICY_REPLACE
	mergeTree    = controlpb.DestinationPolicy_DESTINATION_POLICY_MERGE

	kindArchive = controlpb.TransferKind_TRANSFER_KIND_ARCHIVE
	kindFile    = controlpb.TransferKind_TRANSFER_KIND_FILE
	kindRootfs  = controlpb.TransferKind_TRANSFER_KIND_ROOTFS

	upload = controlpb.TransferDirection_TRANSFER_DIRECTION_UPLOAD
	fetch  = controlpb.TransferDirection_TRANSFER_DIRECTION_FETCH

	progressInterval = 500 * time.Millisecond
	// Authorizations not used and transfers in progress.
	maxPending = 256
)

var (
	errCancelled = errs.New(codes.Canceled, commonpb.ErrorReason_ERROR_REASON_TRANSFER_CANCELLED, "transfer cancelled")
	errIdle      = status.Error(codes.DeadlineExceeded, "transfer without activity")
	shaRegex     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func integrity(format string, a ...interface{}) error {
	return errs.New(codes.DataLoss, commonpb.ErrorReason_ERROR_REASON_INTEGRITY, format, a...)
}

// Rootfs is the destination of an upload that isn't a workspace.
type Rootfs interface {
	Name() string
	// Stage returns the private directory of a transfer.
	Stage(id string) string
	// Space verifies the space for the next file.
	Space(size uint64) error
	// Verify checks the files extracted on the directory content of stage.
	Verify(stage string) error
	Commit(stage, sha256 string, bytes, files uint64) error
	// Failed is called if the transfer ends with an error.
	Failed(err error)
}

// Transfer is an operation authorized by the control plane.
type Transfer struct {
	info     *controlpb.Transfer // Protected by mu.
	mu       sync.Mutex
	identity security.Identity
	token    security.Token
	ws       *workspace.Workspace // nil with rootfs.
	rootfs   Rootfs
	policy   policy
	sha      string
	mode     os.FileMode
	limits   tarformers.Limits
	expires  time.Time
	cancel   context.CancelCauseFunc // Defined when the stream is connected.

	lastProgress time.Time
}

// Proto returns the state of the transfer.
func (t *Transfer) Proto() *controlpb.Transfer {
	t.mu.Lock()
	defer t.mu.Unlock()
	i := t.info
	return &controlpb.Transfer{Id: i.Id, SessionId: i.SessionId, WorkspaceId: i.WorkspaceId, Owner: i.Owner,
		Direction: i.Direction, Kind: i.Kind, Path: i.Path, Compression: i.Compression, State: i.State,
		Error: i.Error, ExpectedSize: i.ExpectedSize, WireBytes: i.WireBytes, ContentBytes: i.ContentBytes,
		Entries: i.Entries, Sha256: i.Sha256, Atomic: i.Atomic, CreatedAt: i.CreatedAt,
		ExpiresAt: i.ExpiresAt, FinishedAt: i.FinishedAt}
}

func ended(s state) bool { return s >= completed }

// Manager contains the transfers.
type Manager struct {
	onFinish func(*controlpb.Transfer)

	cfg         config.TransfersConfig
	data        config.DataPlaneConfig
	ttl         time.Duration
	compression archive.Compression
	events      *events.Manager
	slots       resources.Semaphore
	bandwidth   *resources.Bandwidth

	staged         atomic.Int64
	received, sent atomic.Uint64

	mu        sync.Mutex
	transfers map[string]*Transfer
}

func NewManager(cfg config.TransfersConfig, data config.DataPlaneConfig, ttl time.Duration,
	ev *events.Manager) (*Manager, error) {
	c, err := archive.ParseCompression(data.Compression)
	if err != nil {
		return nil, err
	}
	return &Manager{cfg: cfg, data: data, ttl: ttl, compression: c, events: ev,
		slots:     resources.NewSemaphore(data.MaxConcurrentTransfers),
		bandwidth: resources.NewBandwidth(uint64(data.BandwidthLimit)),
		transfers: map[string]*Transfer{}}, nil
}

// owner returns the uid and gid of the new files.
func (s *Stream) owner() (int, int) { u := s.ws.RunAs(); return int(u.UID), int(u.GID) }

func (m *Manager) publish(t *Transfer, event string, sev eventspb.Severity) {
	i := t.Proto()
	m.events.Publish(events.Event{Type: event, ResourceType: events.ResourceTransfer, ResourceID: i.Id,
		Owner: i.Owner, Severity: sev, SessionID: i.SessionId, WorkspaceID: i.WorkspaceId, TransferID: i.Id,
		Payload: map[string]interface{}{"wire_bytes": i.WireBytes, "content_bytes": i.ContentBytes,
			"entries": i.Entries, "error": i.Error}})
}

// OnFinish registers a function called at the end of the transfers. It must
// be called before the first transfer.
func (m *Manager) OnFinish(f func(*controlpb.Transfer)) { m.onFinish = f }

func (m *Manager) setState(t *Transfer, s state, err error) {
	t.mu.Lock()
	if ended(t.info.State) {
		t.mu.Unlock()
		return
	}
	t.info.State = s
	if ended(s) {
		t.info.FinishedAt = timestamppb.Now()
		if err != nil {
			t.info.Error = status.Convert(err).Message()
		}
	}
	t.mu.Unlock()
	sev := eventspb.Severity_SEVERITY_INFO
	if err != nil {
		sev = eventspb.Severity_SEVERITY_ERROR
	}
	m.publish(t, "transfer."+strings.ToLower(strings.TrimPrefix(s.String(), "TRANSFER_STATE_")), sev)
	if ended(s) && m.onFinish != nil {
		m.onFinish(t.Proto())
	}
}

func (m *Manager) checkCompression(c archive.Compression) (archive.Compression, error) {
	if c == commonpb.Compression_COMPRESSION_UNSPECIFIED {
		return m.compression, nil
	}
	for _, s := range archive.Supported {
		if s == c {
			return c, nil
		}
	}
	return 0, errs.Invalid("compression not supported")
}

func (m *Manager) add(id *security.Identity, sessionID string, ws *workspace.Workspace, t *Transfer) (*controlpb.PrepareTransferResponse, error) {
	now := time.Now()
	t.identity, t.ws, t.expires = *id, ws, now.Add(m.ttl)
	t.info.Id, t.info.SessionId, t.info.Owner = security.NewID("trf"), sessionID, id.Name
	if ws != nil {
		t.info.WorkspaceId = ws.ID()
	}
	t.info.State = prepared
	t.info.CreatedAt, t.info.ExpiresAt = timestamppb.New(now), timestamppb.New(t.expires)
	var token string
	token, t.token = security.NewToken("pwx." + t.info.Id)

	m.mu.Lock()
	active, own := 0, 0
	for _, o := range m.transfers {
		i := o.Proto()
		if ended(i.State) {
			continue
		}
		active++
		// The authorizations not used in time are ended later.
		if i.Owner == id.Name && (i.State != prepared || now.Before(o.expires)) {
			own++
		}
	}
	if max := id.Limits.MaxTransfers; max > 0 && own >= max {
		m.mu.Unlock()
		return nil, errs.Identity("max_transfers", max)
	}
	if active >= maxPending {
		m.mu.Unlock()
		return nil, errs.Exhausted("too many transfers prepared")
	}
	m.transfers[t.info.Id] = t
	m.mu.Unlock()
	m.publish(t, "transfer.prepared", eventspb.Severity_SEVERITY_INFO)
	return &controlpb.PrepareTransferResponse{Transfer: t.Proto(), TransferToken: token,
		ChunkSize: uint32(m.data.ChunkSize)}, nil
}

// PrepareUpload authorizes an upload.
func (m *Manager) PrepareUpload(ctx context.Context, id *security.Identity, sessionID string, ws *workspace.Workspace,
	req *controlpb.PrepareUploadRequest) (*controlpb.PrepareTransferResponse, error) {
	c, err := m.checkCompression(req.Compression)
	if err != nil {
		return nil, err
	}
	t := &Transfer{policy: req.Policy, sha: strings.ToLower(req.ExpectedSha256), mode: os.FileMode(req.FileMode)}
	if t.sha != "" && !shaRegex.MatchString(t.sha) {
		return nil, errs.Invalid("invalid expected_sha256")
	}
	var dest string
	switch req.Kind {
	case kindArchive:
		dest, err = filesystem.Clean(req.Destination)
		if t.policy == 0 {
			t.policy = mergeTree
		}
		if err == nil && dest == "." && t.policy != mergeTree {
			err = errs.Invalid("the root of the workspace can be only merged")
		}
	case kindFile:
		dest, err = filesystem.CleanEntry(req.Destination)
		if t.policy == 0 {
			t.policy = replace
		}
		if t.policy == mergeTree {
			err = errs.Invalid("policy not valid for a file")
		}
		if t.mode == 0 {
			t.mode = 0644
		}
		t.mode &= 0777
	default:
		err = errs.Invalid("kind of the transfer not defined")
	}
	if err != nil {
		return nil, err
	}
	if t.policy != failIfExists && t.policy != replace && t.policy != mergeTree {
		return nil, errs.Invalid("invalid policy")
	}
	if t.policy == failIfExists {
		if _, err := ws.Root().Lstat(dest); err == nil {
			return nil, status.Errorf(codes.AlreadyExists, "%s already exists", dest)
		}
	}
	t.limits = tarformers.Limits{MaxSize: uint64(m.cfg.MaxExtractedSize),
		MaxFileSize: uint64(m.cfg.MaxFileSize), MaxEntries: m.cfg.MaxEntries}
	left, err := quotaLeft(ctx, ws)
	if err != nil {
		return nil, err
	}
	if left == 0 || req.ExpectedSize > left {
		return nil, errs.New(codes.ResourceExhausted, commonpb.ErrorReason_ERROR_REASON_QUOTA,
			"quota of the workspace exceeded")
	}
	t.limits.MaxSize = min(t.limits.MaxSize, left)
	if req.ExpectedSize > t.limits.MaxSize {
		return nil, errs.Exhausted("the size is over the limit of the runtime")
	}
	t.info = &controlpb.Transfer{Direction: upload, Kind: req.Kind, Path: dest, Compression: c, ExpectedSize: req.ExpectedSize}
	return m.add(id, sessionID, ws, t)
}

// PrepareRootfs authorizes the upload of the rootfs of an isolation profile.
func (m *Manager) PrepareRootfs(id *security.Identity, sessionID string, r Rootfs, compression archive.Compression,
	sha string) (*controlpb.PrepareTransferResponse, error) {
	c, err := m.checkCompression(compression)
	if err != nil {
		return nil, err
	}
	t := &Transfer{rootfs: r, sha: strings.ToLower(sha), limits: tarformers.Limits{MaxSize: uint64(m.cfg.MaxExtractedSize),
		MaxFileSize: uint64(m.cfg.MaxFileSize), MaxEntries: m.cfg.MaxEntries}}
	if t.sha != "" && !shaRegex.MatchString(t.sha) {
		return nil, errs.Invalid("invalid expected_sha256")
	}
	t.info = &controlpb.Transfer{Direction: upload, Kind: kindRootfs, Path: r.Name(), Compression: c}
	return m.add(id, sessionID, nil, t)
}

// quotaLeft returns the bytes available on the workspace.
func quotaLeft(ctx context.Context, ws *workspace.Workspace) (uint64, error) {
	quota := ws.Info().QuotaBytes
	if quota == 0 {
		return math.MaxUint64, nil
	}
	used, _, err := filesystem.Usage(ctx, ws.Root())
	if err != nil {
		return 0, errs.FromOS(err)
	}
	return quota - min(used, quota), nil
}

// PrepareFetch authorizes a fetch.
func (m *Manager) PrepareFetch(id *security.Identity, sessionID string, ws *workspace.Workspace,
	req *controlpb.PrepareFetchRequest) (*controlpb.PrepareTransferResponse, error) {
	c, err := m.checkCompression(req.Compression)
	if err != nil {
		return nil, err
	}
	src, err := filesystem.Clean(req.Source)
	if err != nil {
		return nil, err
	}
	info, err := ws.Root().Stat(src)
	if err != nil {
		return nil, errs.FromOS(err)
	}
	t := &Transfer{info: &controlpb.Transfer{Direction: fetch, Kind: req.Kind, Path: src, Compression: c}}
	switch {
	case req.Kind == kindArchive && info.IsDir():
	case req.Kind == kindFile && info.Mode().IsRegular():
		t.info.ExpectedSize = uint64(info.Size())
	case req.Kind == kindArchive || req.Kind == kindFile:
		return nil, errs.Invalid("the type of %s doesn't match the kind of the transfer", src)
	default:
		return nil, errs.Invalid("kind of the transfer not defined")
	}
	return m.add(id, sessionID, ws, t)
}

// Get returns a transfer accessible by the identity.
func (m *Manager) Get(id *security.Identity, tid string) (*Transfer, error) {
	m.mu.Lock()
	t := m.transfers[tid]
	m.mu.Unlock()
	if t == nil || !id.CanAccess(t.identity.Name) {
		return nil, errs.NotFound("transfer", tid)
	}
	m.checkExpired(t)
	return t, nil
}

func (m *Manager) all() []*Transfer {
	m.mu.Lock()
	defer m.mu.Unlock()
	ans := []*Transfer{}
	for _, t := range m.transfers {
		ans = append(ans, t)
	}
	return ans
}

// List returns the transfers of the identity, sorted by id.
func (m *Manager) List(id *security.Identity, workspaceID string, active bool) []*controlpb.Transfer {
	ans := []*controlpb.Transfer{}
	for _, t := range m.all() {
		m.checkExpired(t)
		i := t.Proto()
		if id.CanAccess(i.Owner) && (workspaceID == "" || i.WorkspaceId == workspaceID) && !(active && ended(i.State)) {
			ans = append(ans, i)
		}
	}
	sort.Slice(ans, func(i, j int) bool { return ans[i].Id < ans[j].Id })
	return ans
}

func (m *Manager) checkExpired(t *Transfer) {
	t.mu.Lock()
	exp := t.info.State == prepared && !time.Now().Before(t.expires)
	t.mu.Unlock()
	if exp {
		m.setState(t, expired, nil)
	}
}

func (m *Manager) cancelTransfer(t *Transfer, cause error) {
	t.mu.Lock()
	cancel, state := t.cancel, t.info.State
	t.mu.Unlock()
	if state == committing {
		return // The publication is not interrupted.
	}
	if cancel != nil {
		cancel(cause) // The state is modified at the end of the stream.
		return
	}
	m.setState(t, cancelled, nil)
}

// Cancel stops a transfer.
func (m *Manager) Cancel(id *security.Identity, tid string) (*Transfer, error) {
	t, err := m.Get(id, tid)
	if err == nil {
		m.cancelTransfer(t, errCancelled)
	}
	return t, err
}

// SessionEnded cancels the transfers of a session.
func (m *Manager) SessionEnded(sessionID string) {
	for _, t := range m.all() {
		if i := t.Proto(); i.SessionId == sessionID && !ended(i.State) {
			m.cancelTransfer(t, errCancelled)
		}
	}
}

// CancelWorkspace cancels the transfers of a workspace and waits for them.
func (m *Manager) CancelWorkspace(ctx context.Context, workspaceID string) error {
	for _, t := range m.all() {
		if t.ws == nil || t.ws.ID() != workspaceID {
			continue
		}
		m.cancelTransfer(t, errCancelled)
		for !ended(t.Proto().State) {
			select {
			case <-time.After(20 * time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return nil
}

// Active returns the number of the streams in progress.
func (m *Manager) Active() int { return m.slots.InUse() }

// Counters returns the bytes on staging, received and sent.
func (m *Manager) Counters() (staging, received, sent uint64) {
	return uint64(max(m.staged.Load(), 0)), m.received.Load(), m.sent.Load()
}

// Cleanup expires the authorizations and removes the old transfers.
func (m *Manager) Cleanup() {
	for _, t := range m.all() {
		m.checkExpired(t)
		i := t.Proto()
		if ended(i.State) && time.Since(i.FinishedAt.AsTime()) > m.cfg.Retention {
			m.mu.Lock()
			delete(m.transfers, i.Id)
			m.mu.Unlock()
		}
	}
}

// Stream is a transfer connected to the data plane.
type Stream struct {
	*Transfer
	m    *Manager
	ctx  context.Context
	stop context.CancelCauseFunc
	idle *time.Timer
	// unhook disables the interruption of the stream.
	unhook func() bool
}

// Connect validates the authorization of a stream. The authorization is used
// only once. interrupt is called to unblock the stream.
func (m *Manager) Connect(ctx context.Context, id *security.Identity, sessionID, tid, token string,
	dir controlpb.TransferDirection, kind controlpb.TransferKind, interrupt func(error)) (*Stream, error) {
	m.mu.Lock()
	t := m.transfers[tid]
	m.mu.Unlock()
	// The same error for all the cases: it doesn't reveal if the id exists.
	if t == nil || t.identity.Key != id.Key || t.info.SessionId != sessionID || !t.token.Verify(token) ||
		t.info.Direction != dir || t.info.Kind != kind {
		return nil, errs.New(codes.PermissionDenied,
			commonpb.ErrorReason_ERROR_REASON_TRANSFER_UNAUTHORIZED, "transfer not authorized")
	}
	m.checkExpired(t)
	if !m.slots.TryAcquire() {
		return nil, errs.Exhausted("too many concurrent transfers")
	}
	if t.ws != nil {
		if err := t.ws.Acquire(); err != nil {
			m.slots.Release()
			return nil, err
		}
	}
	s := &Stream{Transfer: t, m: m}
	t.mu.Lock()
	if st := t.info.State; st != prepared {
		t.mu.Unlock()
		if t.ws != nil {
			t.ws.Release()
		}
		m.slots.Release()
		reason := commonpb.ErrorReason_ERROR_REASON_TRANSFER_UNAUTHORIZED
		if st == expired {
			reason = commonpb.ErrorReason_ERROR_REASON_TRANSFER_EXPIRED
		}
		return nil, errs.New(codes.PermissionDenied, reason, "transfer authorization expired or already used")
	}
	t.info.State = connecting
	s.ctx, s.stop = context.WithCancelCause(ctx)
	t.cancel = s.stop
	t.mu.Unlock()

	s.idle = time.AfterFunc(m.data.IdleTimeout, func() { s.stop(errIdle) })
	s.unhook = context.AfterFunc(s.ctx, func() { interrupt(context.Cause(s.ctx)) })
	m.publish(t, "transfer.connecting", eventspb.Severity_SEVERITY_INFO)
	return s, nil
}

// finish releases the resources and sets the final state.
func (s *Stream) finish(err error) error {
	s.idle.Stop()
	s.unhook()
	if err != nil {
		if s.ctx.Err() != nil {
			// The error of the stream is only the effect of the cancellation.
			err = context.Cause(s.ctx)
			if errors.Is(err, context.Canceled) {
				err = status.Error(codes.Canceled, "connection interrupted")
			}
		}
		err = convert(err)
	}
	if s.ws != nil {
		s.ws.Release()
	}
	s.m.slots.Release()
	switch {
	case err == nil:
		s.m.setState(s.Transfer, completed, nil)
	case errors.Is(err, errCancelled):
		s.m.setState(s.Transfer, cancelled, nil)
	default:
		s.m.setState(s.Transfer, failed, err)
		if s.rootfs != nil {
			s.rootfs.Failed(err)
		}
	}
	s.stop(nil)
	return err
}

func convert(err error) error {
	switch {
	case errors.Is(err, tarformers.ErrUnsafe):
		return errs.New(codes.InvalidArgument, commonpb.ErrorReason_ERROR_REASON_UNSAFE_ARCHIVE, "%s", err)
	case errors.Is(err, tarformers.ErrLimit):
		return errs.New(codes.ResourceExhausted, commonpb.ErrorReason_ERROR_REASON_LIMIT, "%s", err)
	}
	return errs.FromOS(err)
}

func (s *Stream) progress(wire int, size, entries uint64) {
	s.idle.Reset(s.m.data.IdleTimeout)
	s.mu.Lock()
	s.info.WireBytes += uint64(wire)
	s.info.ContentBytes += size
	s.info.Entries += entries
	now := time.Now()
	send := now.Sub(s.lastProgress) >= progressInterval
	if send {
		s.lastProgress = now
	}
	s.mu.Unlock()
	if send {
		s.m.publish(s.Transfer, "transfer.progress", eventspb.Severity_SEVERITY_INFO)
	}
}

// Upload receives the data, extracts them on the staging directory and
// publishes them only if the stream is complete and valid.
func (s *Stream) Upload(recv func() (*datapb.UploadChunk, error)) (*datapb.UploadResult, error) {
	var stage string
	if s.rootfs != nil {
		stage = s.rootfs.Stage(s.info.Id)
	} else {
		stage = filepath.Join(s.ws.StagingPath(), s.info.Id)
	}
	reserved := int64(0)
	err := func() error {
		if err := os.Mkdir(stage, 0700); err != nil {
			return err
		}
		return s.upload(stage, &reserved, recv)
	}()
	os.RemoveAll(stage)
	s.m.staged.Add(-reserved)
	if err = s.finish(err); err != nil {
		return nil, err
	}
	i := s.Proto()
	return &datapb.UploadResult{TransferId: i.Id, ContentBytes: i.ContentBytes, Entries: i.Entries, Atomic: i.Atomic}, nil
}

func (s *Stream) upload(stage string, reserved *int64, recv func() (*datapb.UploadChunk, error)) error {
	s.m.setState(s.Transfer, transferring, nil)
	pr, pw := io.Pipe()
	extracted := make(chan error, 1)
	target := filepath.Join(stage, "content")
	go func() {
		err := s.extract(pr, target, reserved)
		if err != nil {
			pr.CloseWithError(err) // It stops the reception.
		}
		extracted <- err
	}()

	h := sha256.New()
	err := s.receive(recv, h, pw)
	if err != nil {
		pw.CloseWithError(err)
		<-extracted
		return err
	}
	s.m.setState(s.Transfer, verifying, nil)
	pw.Close()
	if err := <-extracted; err != nil {
		return err
	}
	i := s.Proto()
	if i.ExpectedSize > 0 && i.ContentBytes != i.ExpectedSize {
		return integrity("received %d bytes instead of the %d declared", i.ContentBytes, i.ExpectedSize)
	}

	if s.rootfs != nil {
		if err := s.rootfs.Verify(stage); err != nil {
			return err
		}
	}
	// From here the operation is not interrupted.
	if err := s.ctx.Err(); err != nil {
		return err
	}
	s.m.setState(s.Transfer, committing, nil)
	if s.rootfs != nil {
		if err := s.rootfs.Commit(stage, i.Sha256, i.ContentBytes, i.Entries); err != nil {
			return err
		}
		s.mu.Lock()
		s.info.Atomic = true
		s.mu.Unlock()
		return nil
	}
	l := s.ws.CommitLock()
	l.Lock()
	defer l.Unlock()
	left, err := quotaLeft(s.ctx, s.ws)
	if err != nil {
		return err
	}
	if i.ContentBytes > left {
		return errs.New(codes.ResourceExhausted, commonpb.ErrorReason_ERROR_REASON_QUOTA,
			"quota of the workspace exceeded")
	}
	uid, gid := s.owner()
	atomic, err := filesystem.Publish(s.ws.Root(), target, i.Path, s.policy, uid, gid)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.info.Atomic = atomic
	s.mu.Unlock()
	return nil
}

// receive copies the stream to the extraction and verifies the trailer.
func (s *Stream) receive(recv func() (*datapb.UploadChunk, error), h hash.Hash, w io.Writer) error {
	total := uint64(0)
	for {
		c, err := recv()
		if errors.Is(err, io.EOF) {
			return integrity("incomplete stream")
		}
		if err != nil {
			return err
		}
		switch p := c.Payload.(type) {
		case *datapb.UploadChunk_Data:
			total += uint64(len(p.Data))
			if total > uint64(s.m.cfg.MaxCompressedSize) {
				return errs.Exhausted("stream over the limit of %s", s.m.cfg.MaxCompressedSize)
			}
			if err := s.m.bandwidth.Wait(s.ctx, len(p.Data)); err != nil {
				return err
			}
			h.Write(p.Data)
			s.m.received.Add(uint64(len(p.Data)))
			if _, err := w.Write(p.Data); err != nil {
				return err
			}
			s.progress(len(p.Data), 0, 0)
		case *datapb.UploadChunk_Trailer:
			sum := hex.EncodeToString(h.Sum(nil))
			if p.Trailer.Size != total || p.Trailer.Sha256 != sum || (s.sha != "" && s.sha != sum) {
				return integrity("checksum of the stream not valid")
			}
			s.mu.Lock()
			s.info.Sha256 = sum
			s.mu.Unlock()
			return nil
		default:
			return errs.Invalid("empty message")
		}
	}
}

func (s *Stream) reserve(reserved *int64, n uint64) error {
	if s.m.staged.Add(int64(n)) > int64(s.m.cfg.MaxStagingSize) {
		s.m.staged.Add(-int64(n))
		return errs.Exhausted("staging space exhausted")
	}
	*reserved += int64(n)
	return nil
}

func (s *Stream) extract(r io.Reader, target string, reserved *int64) error {
	i := s.Proto()
	z, err := archive.NewReader(r, i.Compression)
	if err != nil {
		return errs.Invalid("invalid compressed stream: %s", err)
	}
	defer z.Close()
	uid, gid := 0, 0
	if s.rootfs == nil {
		uid, gid = s.owner()
	}
	if i.Kind == kindArchive || i.Kind == kindRootfs {
		if err := os.Mkdir(target, 0700); err != nil {
			return err
		}
		_, err = tarformers.Extract(s.ctx, z, target, tarformers.Options{Limits: s.limits, UID: uid, GID: gid, Rootfs: i.Kind == kindRootfs,
			OnEntry: func(size uint64) error {
				if s.rootfs != nil {
					if err := s.rootfs.Space(size); err != nil {
						return err
					}
				}
				if err := s.reserve(reserved, size); err != nil {
					return err
				}
				s.progress(0, size, 1)
				return nil
			}})
		if err == nil {
			err = os.Chown(target, uid, gid)
		}
		if err == nil {
			err = os.Chmod(target, 0755)
		}
	} else {
		err = s.writeFile(z, target, uid, gid, reserved)
	}
	if err != nil {
		return streamError(err)
	}
	// The data after the end of the compressed stream are not valid.
	if n, err := io.Copy(io.Discard, r); err != nil {
		return err
	} else if n > 0 {
		return errs.Invalid("unexpected data after the end of the stream")
	}
	return nil
}

// streamError converts the errors of the decoders, that have no type.
func streamError(err error) error {
	var pe *fs.PathError
	if _, ok := status.FromError(err); ok || errors.Is(err, tarformers.ErrUnsafe) ||
		errors.Is(err, tarformers.ErrLimit) || errors.As(err, &pe) {
		return err
	}
	return errs.Invalid("invalid stream: %s", err)
}

func (s *Stream) writeFile(r io.Reader, target string, uid, gid int, reserved *int64) error {
	f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	limit := min(s.limits.MaxFileSize, s.limits.MaxSize)
	total, buf := uint64(0), make([]byte, 64*1024)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if total += uint64(n); total > limit {
				return fmt.Errorf("%w: more than %d bytes", tarformers.ErrLimit, limit)
			}
			if err := s.reserve(reserved, uint64(n)); err != nil {
				return err
			}
			if _, err := f.Write(buf[:n]); err != nil {
				return err
			}
			s.progress(0, uint64(n), 0)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	s.progress(0, 0, 1)
	if err := f.Chown(uid, gid); err != nil {
		return err
	}
	if err := f.Chmod(s.mode); err != nil {
		return err
	}
	return f.Close()
}

// chunkWriter sends the compressed data.
type chunkWriter struct {
	s     *Stream
	send  func(*datapb.FetchChunk) error
	h     hash.Hash
	total uint64
	buf   []byte
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		c := min(len(p), cap(w.buf)-len(w.buf))
		w.buf = append(w.buf, p[:c]...)
		p = p[c:]
		if len(w.buf) == cap(w.buf) {
			if err := w.flush(); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

func (w *chunkWriter) flush() error {
	if len(w.buf) == 0 {
		return nil
	}
	if err := w.s.m.bandwidth.Wait(w.s.ctx, len(w.buf)); err != nil {
		return err
	}
	w.h.Write(w.buf)
	w.total += uint64(len(w.buf))
	if err := w.send(&datapb.FetchChunk{Payload: &datapb.FetchChunk_Data{Data: w.buf}}); err != nil {
		return err
	}
	w.s.m.sent.Add(uint64(len(w.buf)))
	w.s.progress(len(w.buf), 0, 0)
	// The message can't be modified after the send.
	w.buf = make([]byte, 0, cap(w.buf))
	return nil
}

// Fetch sends the source authorized.
func (s *Stream) Fetch(send func(*datapb.FetchChunk) error) error { return s.finish(s.fetch(send)) }

func (s *Stream) fetch(send func(*datapb.FetchChunk) error) error {
	s.m.setState(s.Transfer, transferring, nil)
	i := s.Proto()
	w := &chunkWriter{s: s, send: send, h: sha256.New(), buf: make([]byte, 0, int(s.m.data.ChunkSize))}
	z, err := archive.NewWriter(w, i.Compression)
	if err != nil {
		return err
	}
	root, uid := s.ws.Root(), s.ws.RunAs().UID
	if i.Kind == kindArchive {
		err = filesystem.WriteTree(s.ctx, root, i.Path, uid, z, func(size uint64) { s.progress(0, size, 1) })
	} else {
		var f *os.File
		if f, _, err = filesystem.OpenRegular(root, i.Path, uid); err == nil {
			var n int64
			n, err = io.Copy(z, f)
			f.Close()
			s.progress(0, uint64(n), 1)
		}
	}
	if cerr := z.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = w.flush()
	}
	if err != nil {
		return err
	}
	s.m.setState(s.Transfer, verifying, nil)
	sum := hex.EncodeToString(w.h.Sum(nil))
	s.mu.Lock()
	s.info.Sha256 = sum
	s.mu.Unlock()
	return send(&datapb.FetchChunk{Payload: &datapb.FetchChunk_Trailer{
		Trailer: &datapb.Trailer{Sha256: sum, Size: w.total}}})
}
