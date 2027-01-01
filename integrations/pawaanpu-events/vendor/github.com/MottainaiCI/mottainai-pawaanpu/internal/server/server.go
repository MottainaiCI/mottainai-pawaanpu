/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package server implements the listeners of the planes. Every plane has its
// own gRPC server for every transport, so the connections are never shared.
package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/audit"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/core"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/permission"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/server/auth"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/session"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	datapb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/data"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
)

const (
	// Time to let a service interrupted return by itself.
	interruptGrace = 200 * time.Millisecond
	maxBackoff     = 30 * time.Second
	overhead       = 64 << 10 // Of a message over its data.
)

// class is the group of the limits of a method.
type class int

const (
	normal class = iota
	reserved
	waiter
)

var (
	// Methods available also when the other requests exhaust the limits.
	classes = map[string]class{
		controlpb.RuntimeService_Health_FullMethodName:                 reserved,
		controlpb.ExecutionService_Cancel_FullMethodName:               reserved,
		controlpb.ExecutionService_Signal_FullMethodName:               reserved,
		controlpb.TransferControlService_CancelTransfer_FullMethodName: reserved,
		controlpb.SessionService_CloseSession_FullMethodName:           reserved,
		controlpb.SessionService_RenewSession_FullMethodName:           reserved,
		controlpb.ExecutionService_Wait_FullMethodName:                 waiter,
	}
	// Methods that require only an authenticated client.
	withoutSession = map[string]bool{
		controlpb.RuntimeService_Health_FullMethodName:       true,
		controlpb.RuntimeService_GetVersion_FullMethodName:   true,
		controlpb.SessionService_OpenSession_FullMethodName:  true,
		controlpb.SessionService_RenewSession_FullMethodName: true,
	}
)

// Limits are the limits of the requests of a plane, shared by its transports.
type Limits struct {
	slots       map[class]resources.Semaphore
	idempotency *idempotency
	timeout     time.Duration
	maxWait     time.Duration
}

// NewLimits creates the limits of a plane.
func NewLimits(cfg *config.Config) *Limits {
	c := cfg.Planes.Control
	return &Limits{idempotency: newIdempotency(), timeout: c.DefaultTimeout, maxWait: c.MaxWait, slots: map[class]resources.Semaphore{
		normal: resources.NewSemaphore(c.MaxConcurrentRequests), reserved: resources.NewSemaphore(c.ReservedRequests),
		waiter: resources.NewSemaphore(c.MaxWaiters)}}
}

// Options of a listener.
type Options struct {
	Plane          session.Plane
	Name           string // Name of the listener.
	Transport      string
	Address        string // Only informative.
	Listen         func() (net.Listener, error)
	Credentials    credentials.TransportCredentials
	Policy         *security.Policy
	MaxConnections int
	Limits         *Limits
	Register       func(grpc.ServiceRegistrar)
	Stats          stats.Handler // Optional.
	// Failed is called when the listener can't be recovered.
	Failed func(error)
}

// PlaneServer is a listener of a plane.
type PlaneServer struct {
	opts Options
	core *core.Runtime
	grpc *grpc.Server
	stop chan struct{}
	done chan struct{}

	mu      sync.Mutex
	address string
	err     error
	serving bool
}

// New creates a server. It registers only the services of the plane.
func New(c *core.Runtime, o Options) *PlaneServer {
	s := &PlaneServer{opts: o, core: c, address: o.Address, stop: make(chan struct{}), done: make(chan struct{})}
	p := c.Config.Planes
	recvSize, streams := int(p.Control.MaxRequestSize),
		p.Control.MaxConcurrentRequests+p.Control.ReservedRequests+p.Control.MaxWaiters
	options := []grpc.ServerOption{
		grpc.Creds(o.Credentials),
		grpc.UnaryInterceptor(s.unary), grpc.StreamInterceptor(s.stream),
		grpc.ConnectionTimeout(c.Config.Limits.PerConnection.HandshakeTimeout), grpc.MaxHeaderListSize(16 << 10),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 30 * time.Second, Timeout: 20 * time.Second,
			MaxConnectionIdle: c.Config.Limits.PerConnection.IdleTimeout}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}),
	}
	switch o.Plane {
	case session.DataPlane:
		// The windows limit the data received but not yet processed.
		window := int64(p.Data.MaxBufferPerTransfer)
		conn := min(window*int64(p.Data.MaxConcurrentTransfers), 1<<30)
		options = append(options, grpc.InitialWindowSize(int32(window)), grpc.InitialConnWindowSize(int32(conn)))
		recvSize, streams = int(p.Data.ChunkSize)+overhead, 2*p.Data.MaxConcurrentTransfers
	case session.EventsPlane:
		recvSize, streams = 256<<10, 2*(p.Events.MaxSubscribers+p.Events.MaxTerminalSessions)
	}
	options = append(options, grpc.MaxRecvMsgSize(recvSize), grpc.MaxConcurrentStreams(uint32(streams)))
	if o.Stats != nil {
		options = append(options, grpc.StatsHandler(o.Stats))
	}
	s.grpc = grpc.NewServer(options...)
	o.Register(s.grpc)
	return s
}

func (s *PlaneServer) Plane() session.Plane { return s.opts.Plane }

// Health returns the state of the listener.
func (s *PlaneServer) Health() *controlpb.ListenerHealth {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := &controlpb.ListenerHealth{Name: s.opts.Name, Plane: string(s.opts.Plane), Transport: s.opts.Transport,
		Address: s.address, Serving: s.serving}
	if s.err != nil {
		h.Error = s.err.Error()
	}
	return h
}

func (s *PlaneServer) setState(serving bool, err error) {
	s.mu.Lock()
	s.serving, s.err = serving, err
	s.mu.Unlock()
}

func (s *PlaneServer) listen() (net.Listener, error) {
	l, err := s.opts.Listen()
	if err != nil {
		return nil, fmt.Errorf("error on listen on %s (%s plane, %s): %w", s.opts.Address, s.opts.Plane, s.opts.Name, err)
	}
	s.mu.Lock()
	if s.opts.Transport == "tcp" { // The port could be chosen by the kernel.
		s.address = l.Addr().String()
	}
	s.mu.Unlock()
	return &limitListener{Listener: l, slots: resources.NewSemaphore(s.opts.MaxConnections)}, nil
}

// Start opens the listener. An error here stops the daemon.
func (s *PlaneServer) Start() error {
	l, err := s.listen()
	if err != nil {
		return err
	}
	s.setState(true, nil)
	go s.serve(l)
	return nil
}

func (s *PlaneServer) stopped() bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

func (s *PlaneServer) serve(l net.Listener) {
	defer close(s.done)
	backoff := time.Second
	for {
		started := time.Now()
		err := s.grpc.Serve(l)
		if s.stopped() || errors.Is(err, grpc.ErrServerStopped) {
			s.setState(false, nil)
			return
		}
		if err == nil {
			err = errors.New("listener closed")
		}
		s.setState(false, err)
		s.core.Log.WithFields(s.fields()).Errorf("listener failed: %s", err)
		payload := map[string]interface{}{"plane": string(s.opts.Plane), "transport": s.opts.Transport, "listener": s.opts.Name}
		s.core.PublishRuntime(events.Event{Type: "runtime.listener_failed",
			Severity: eventspb.Severity_SEVERITY_ERROR, Payload: payload})
		if s.core.Config.Agent.ListenerRecovery == "exit" {
			s.opts.Failed(err)
			return
		}
		if time.Since(started) > maxBackoff {
			backoff = time.Second
		}
		for {
			select {
			case <-s.stop:
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, maxBackoff)
			if l, err = s.listen(); err == nil {
				break
			}
			s.setState(false, err)
		}
		s.setState(true, nil)
		s.core.PublishRuntime(events.Event{Type: "runtime.listener_recovered", Payload: payload})
	}
}

func (s *PlaneServer) fields() map[string]interface{} {
	return map[string]interface{}{"plane": s.opts.Plane, "transport": s.opts.Transport, "listener": s.opts.Name}
}

// Stop waits for the requests in progress until the end of the context.
func (s *PlaneServer) Stop(ctx context.Context) {
	s.mu.Lock()
	if s.stopped() {
		s.mu.Unlock()
		return
	}
	close(s.stop)
	s.mu.Unlock()
	graceful := make(chan struct{})
	go func() { s.grpc.GracefulStop(); close(graceful) }()
	select {
	case <-graceful:
	case <-ctx.Done():
		s.grpc.Stop()
		<-graceful
	}
	<-s.done
}

func recovered(c *core.Runtime, method string, err *error) {
	if p := recover(); p != nil {
		c.Log.WithField("method", method).Errorf("panic: %v\n%s", p, debug.Stack())
		*err = status.Error(codes.Internal, "internal error")
	}
}

// authorize authenticates the client and, if required, its session.
func (s *PlaneServer) authorize(ctx context.Context, method string) (*auth.Info, error) {
	id, err := s.opts.Policy.Authenticate(ctx)
	if err != nil {
		return nil, err
	}
	i := &auth.Info{Identity: id, Listener: s.opts.Name}
	// The session could be opened on another transport: the policy is always
	// that of the listener in use.
	if err := permitted(id, method); err != nil {
		return i, err
	}
	if withoutSession[method] {
		return i, nil
	}
	sid, token := auth.Credentials(ctx)
	i.Session, err = s.core.Sessions.Authorize(id, s.opts.Plane, sid, token)
	return i, err
}

// audited returns true for the operations of the audit log: those that modify
// something, that read secrets or outputs, and all those refused.
func audited(method string, code codes.Code) bool {
	if code == codes.Unauthenticated || code == codes.PermissionDenied {
		return true
	}
	switch method {
	case controlpb.RuntimeService_UpdateRevocationList_FullMethodName, controlpb.RuntimeService_UpdateCertificate_FullMethodName,
		controlpb.SessionService_OpenSession_FullMethodName, controlpb.SessionService_CloseSession_FullMethodName,
		controlpb.TransferControlService_PrepareUpload_FullMethodName, controlpb.TransferControlService_PrepareFetch_FullMethodName,
		controlpb.TransferControlService_CancelTransfer_FullMethodName,
		controlpb.IsolationService_RollbackRootfs_FullMethodName,
		controlpb.IsolationService_PrepareRootfs_FullMethodName, datapb.RootfsTransferService_UploadRootfs_FullMethodName:
		return true
	}
	switch permissions[method] {
	case none, permission.RuntimeRead, permission.SessionList, permission.WorkspaceRead, permission.ExecutionRead,
		permission.FilesystemRead, permission.SecretsRead, permission.EventsSubscribe, permission.IsolationRead:
		return false
	}
	return true
}

func (s *PlaneServer) audit(ctx context.Context, method string, i *auth.Info, err error, messages ...interface{}) {
	if s.core.Audit == nil || !audited(method, status.Code(err)) {
		return
	}
	r := &audit.Record{Time: time.Now().UTC(), Transport: s.opts.Transport, Listener: s.opts.Name, Method: method,
		Code: status.Code(err).String(), Resources: audit.Resources(messages...)}
	if p, ok := peer.FromContext(ctx); ok && s.opts.Transport != "unix" {
		r.Peer = p.Addr.String()
	}
	if i != nil {
		r.Client, r.Admin, r.Session = i.Identity.Name, i.Identity.Admin, i.SessionID()
	}
	if err != nil {
		r.Error = status.Convert(err).Message()
	}
	if t := auth.Metadata(ctx, protocol.MetadataTransfer); t != "" {
		r.Resources["transfer"] = t[:min(len(t), 64)]
	}
	if err := s.core.Audit.Write(r); err != nil {
		s.core.Log.Errorf("error on write audit log: %s", err)
	}
}

func (s *PlaneServer) logRequest(ctx context.Context, method string, i *auth.Info, start time.Time, err error) {
	s.core.Metrics.Request(string(s.opts.Plane), s.opts.Transport, method, status.Code(err), time.Since(start))
	f := s.fields()
	f["method"], f["code"], f["duration"] = method, status.Code(err).String(), time.Since(start).String()
	if i != nil {
		f["client"], f["session"] = i.Identity.Name, i.SessionID()
	}
	e := s.core.Log.WithContext(ctx).WithFields(f)
	switch status.Code(err) {
	case codes.Unauthenticated, codes.PermissionDenied:
		e.Warn("request refused")
	case codes.Internal, codes.Unknown:
		e.Errorf("request failed: %s", err)
	default:
		e.Debug("request")
	}
}

func (s *PlaneServer) unary(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (resp interface{}, err error) {
	defer recovered(s.core, info.FullMethod, &err)
	start := time.Now()
	var i *auth.Info
	defer func() {
		s.logRequest(ctx, info.FullMethod, i, start, err)
		s.audit(ctx, info.FullMethod, i, err, req, resp)
	}()
	if i, err = s.authorize(ctx, info.FullMethod); err != nil {
		return nil, err
	}
	if err = permittedRequest(i.Identity, req); err != nil {
		return nil, err
	}
	c := classes[info.FullMethod]
	slots := s.opts.Limits.slots[c]
	if !slots.TryAcquire() {
		return nil, errs.Exhausted("too many concurrent requests")
	}
	defer slots.Release()

	timeout := s.opts.Limits.timeout
	if c == waiter {
		timeout = s.opts.Limits.maxWait
	}
	ctx, cancelTimeout := context.WithTimeout(ctx, timeout)
	defer cancelTimeout()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	i.Interrupt = cancel
	if i.Session != nil {
		sctx := i.Session.Context()
		defer context.AfterFunc(sctx, func() { cancel(context.Cause(sctx)) })()
	}
	execute := func() (interface{}, error) { return h(auth.With(ctx, i), req) }
	if key := auth.Metadata(ctx, protocol.MetadataIdempotencyKey); key != "" && idempotent[info.FullMethod] {
		resp, err = s.opts.Limits.idempotency.do(ctx, i.Identity.Name, info.FullMethod, key, req, execute)
	} else {
		resp, err = execute()
	}
	if err != nil {
		err = contextError(ctx, err)
	}
	return resp, err
}

// contextError returns the cause of the cancellation of a request.
func contextError(ctx context.Context, err error) error {
	if ctx.Err() == nil {
		return err
	}
	if c := context.Cause(ctx); c != nil {
		if _, ok := status.FromError(c); ok {
			return c
		}
	}
	if _, ok := status.FromError(err); ok && status.Code(err) != codes.Unknown {
		return err
	}
	return status.FromContextError(ctx.Err()).Err()
}

// firstMessage keeps the first message received, that selects the resource
// of a stream.
type firstMessage struct {
	grpc.ServerStream
	mu    sync.Mutex
	first map[string]string
}

func (s *firstMessage) RecvMsg(m interface{}) error {
	err := s.ServerStream.RecvMsg(m)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.first == nil && err == nil {
		s.first = audit.Resources(m)
		if t, ok := m.(*eventspb.TerminalInput); ok {
			s.first = audit.Resources(t.GetAttach())
		}
	}
	return err
}

func (s *firstMessage) get() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.first
}

type serverStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *serverStream) Context() context.Context { return s.ctx }

// stream runs the service on another goroutine: a service blocked by a slow
// client can be interrupted only ending the RPC.
func (s *PlaneServer) stream(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) (err error) {
	start := time.Now()
	i, err := s.authorize(ss.Context(), info.FullMethod)
	first := &firstMessage{ServerStream: ss}
	defer func() {
		s.logRequest(ss.Context(), info.FullMethod, i, start, err)
		s.audit(ss.Context(), info.FullMethod, i, err, first.get())
	}()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ss.Context())
	defer cancel(nil)
	i.Interrupt = cancel
	sctx := i.Session.Context()
	defer context.AfterFunc(sctx, func() { cancel(context.Cause(sctx)) })()

	result := make(chan error, 1)
	go func() {
		var err error
		defer func() { result <- err }()
		defer recovered(s.core, info.FullMethod, &err)
		err = h(srv, &serverStream{ServerStream: first, ctx: auth.With(ctx, i)})
	}()
	select {
	case err = <-result:
	case <-ctx.Done():
		select {
		case err = <-result:
		case <-time.After(interruptGrace):
			err = ctx.Err()
		}
	}
	if err != nil {
		err = contextError(ctx, err)
	}
	return err
}

// limitListener closes the connections over the limit.
type limitListener struct {
	net.Listener
	slots resources.Semaphore
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.slots.TryAcquire() {
			return &limitConn{Conn: c, release: sync.OnceFunc(l.slots.Release)}, nil
		}
		c.Close()
	}
}

type limitConn struct {
	net.Conn
	release func()
}

// NetConn returns the original connection, for the peer credentials.
func (c *limitConn) NetConn() net.Conn { return c.Conn }

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}
