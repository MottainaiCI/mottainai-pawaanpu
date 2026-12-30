/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package pawaanpu is the client of Mottainai Pawaanpu.
//
// The client opens the connections of the three planes, keeps the session
// valid and selects the plane of every operation:
//
//	client, err := pawaanpu.Dial(ctx, pawaanpu.Endpoint{Transport: "vsock", CID: 105}, options)
//	workspace, err := client.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{Name: "build"})
//	err = client.Archives.Upload(ctx, workspace.ID, "./sources", "sources/")
package pawaanpu

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"log/slog"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/client/connection"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/client/session"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type (
	// Endpoint is the address of a runtime.
	Endpoint = connection.Endpoint
	// PlanePorts contains the ports of the planes.
	PlanePorts = connection.PlanePorts
)

// Options of the client.
type Options struct {
	// TLS is mandatory for vsock and tcp, see ClientTLS.
	TLS        *tls.Config
	ClientName string
	SessionTTL time.Duration // Default and maximum of the runtime.
	// Timeout of the control operations without a deadline. Default 30s.
	Timeout time.Duration
	// ReconnectTimeout is the max time to restore the streams of events and
	// logs and the wait of the executions. Default 2m.
	ReconnectTimeout time.Duration
	DataConnections  int // Default 2.
	Logger           *slog.Logger
	// OnSession is called for every session opened. If the runtime is
	// restarted the client opens a new session: the executions of the
	// previous instance don't exist anymore.
	OnSession func(*controlpb.OpenSessionResponse)

	// Hooks, i.e. for OpenTelemetry. The messages could contain secrets.
	UnaryInterceptors  []grpc.UnaryClientInterceptor
	StreamInterceptors []grpc.StreamClientInterceptor
	DialOptions        []grpc.DialOption
}

// ClientTLS loads the certificate of the client and the CA of the runtime.
// With an empty server name the client verifies the host (tcp) or the name
// mottainai-pawaanpu (vsock).
func ClientTLS(cert, key, ca, serverName string) (*tls.Config, error) {
	return pki.ClientTLS(cert, key, ca, serverName)
}

// Client is connected to a runtime. It's safe for concurrent use.
type Client struct {
	Runtime    *RuntimeClient
	Sessions   *SessionsClient
	Workspaces *WorkspacesClient
	Execution  *ExecutionClient
	Filesystem *FilesystemClient
	Secrets    *SecretsClient
	Transfers  *TransfersClient
	Isolation  *IsolationClient
	Archives   *ArchivesClient
	Files      *FilesClient
	Logs       *LogsClient
	Events     *EventsClient
	Terminal   *TerminalClient

	opts Options
	conn *connection.Set
	keep *session.Keeper
}

// Dial connects to a runtime and opens a session.
func Dial(ctx context.Context, e Endpoint, o Options) (*Client, error) {
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	if o.ReconnectTimeout <= 0 {
		o.ReconnectTimeout = 2 * time.Minute
	}
	if o.DataConnections <= 0 {
		o.DataConnections = 2
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	c := &Client{opts: o}
	conn, err := connection.Open(e, connection.Options{TLS: o.TLS, DataConnections: o.DataConnections,
		DialOptions: o.DialOptions,
		Unary:       append([]grpc.UnaryClientInterceptor{c.unary}, o.UnaryInterceptors...),
		Stream:      append([]grpc.StreamClientInterceptor{c.stream}, o.StreamInterceptors...)})
	if err != nil {
		return nil, err
	}
	ctx, cancel := c.timeout(ctx)
	defer cancel()
	keep, err := session.Open(ctx, conn.Control, session.Options{ClientName: o.ClientName, TTL: o.SessionTTL,
		Logger: o.Logger, OnOpen: o.OnSession})
	if err != nil {
		conn.Close()
		return nil, wrapError(err)
	}
	c.conn, c.keep = conn, keep

	transfers := controlpb.NewTransferControlServiceClient(conn.Control)
	c.Runtime = &RuntimeClient{c, controlpb.NewRuntimeServiceClient(conn.Control)}
	c.Sessions = &SessionsClient{c, controlpb.NewSessionServiceClient(conn.Control)}
	c.Workspaces = &WorkspacesClient{c, controlpb.NewWorkspaceServiceClient(conn.Control)}
	c.Execution = &ExecutionClient{c, controlpb.NewExecutionServiceClient(conn.Control)}
	c.Filesystem = &FilesystemClient{c, controlpb.NewFilesystemControlServiceClient(conn.Control)}
	c.Secrets = &SecretsClient{c, controlpb.NewSecretServiceClient(conn.Control)}
	c.Transfers = &TransfersClient{c, transfers}
	c.Isolation = &IsolationClient{c, controlpb.NewIsolationServiceClient(conn.Control)}
	c.Archives = &ArchivesClient{c}
	c.Files = &FilesClient{c}
	c.Logs = &LogsClient{c, eventspb.NewLogServiceClient(conn.Events)}
	c.Events = &EventsClient{c, eventspb.NewEventServiceClient(conn.Events)}
	c.Terminal = &TerminalClient{c, eventspb.NewTerminalServiceClient(conn.Events)}
	return c, nil
}

// Session returns the session in use, with the capabilities of the runtime.
func (c *Client) Session() *controlpb.OpenSessionResponse { return c.keep.Current() }

// State returns the state of the connections of every plane.
func (c *Client) State() (control, data, events connectivity.State) { return c.conn.State() }

// Close closes the session and the connections. The executions of the session
// follow their policy.
func (c *Client) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := c.keep.Close(ctx)
	c.conn.Close()
	return wrapError(err)
}

func (c *Client) timeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, c.opts.Timeout)
}

func methodPlane(method string) commonpb.Plane {
	switch {
	case strings.HasPrefix(method, "/mottainai.pawaanpu.v1.data."):
		return commonpb.Plane_PLANE_DATA
	case strings.HasPrefix(method, "/mottainai.pawaanpu.v1.events."):
		return commonpb.Plane_PLANE_EVENTS
	}
	return commonpb.Plane_PLANE_CONTROL
}

// readOnly returns true for the methods that can be repeated.
func readOnly(method string) bool {
	name := method[strings.LastIndexByte(method, '/')+1:]
	for _, p := range []string{"Get", "List", "Stat", "Wait", "Search", "Checksum", "ReadLink", "Health"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

type idempotencyKey struct{}

// WithIdempotencyKey defines the key of a request that creates an execution, a
// workspace or a secret: the runtime executes only once the requests of a
// client with the same key and returns to the others the same answer, for one
// hour or until its restart. The client creates a key for every request, so
// this is needed only to repeat a request from the application.
func WithIdempotencyKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, idempotencyKey{}, key)
}

// creates contains the methods with an idempotency key.
var creates = map[string]bool{
	controlpb.ExecutionService_Start_FullMethodName:           true,
	controlpb.WorkspaceService_CreateWorkspace_FullMethodName: true,
	controlpb.SecretService_InjectSecret_FullMethodName:       true,
	controlpb.IsolationService_CreateProfile_FullMethodName:   true,
}

// Max time to repeat a creation interrupted by the connection.
const createRetry = 5 * time.Second

// unary adds the credentials to the requests. A request refused for its token
// was not executed, so it can be repeated. If the session is lost only the
// methods that don't modify the runtime are repeated.
func (c *Client) unary(ctx context.Context, method string, req, reply interface{}, cc *grpc.ClientConn,
	invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	switch method {
	case controlpb.SessionService_OpenSession_FullMethodName, controlpb.SessionService_RenewSession_FullMethodName,
		controlpb.SessionService_CloseSession_FullMethodName:
		return invoke(ctx, method, req, reply, cc, opts...) // Managed by the keeper.
	}
	if creates[method] {
		key, _ := ctx.Value(idempotencyKey{}).(string)
		if key == "" {
			key = rand.Text()
		}
		ctx = metadata.AppendToOutgoingContext(ctx, protocol.MetadataIdempotencyKey, key)
	}
	actx, generation := c.keep.Context(ctx, methodPlane(method))
	err := invoke(actx, method, req, reply, cc, opts...)
	// With the key it doesn't matter if the runtime received the request.
	for start, wait := time.Now(), 100*time.Millisecond; creates[method] && status.Code(err) == codes.Unavailable &&
		time.Since(start) < createRetry; wait = min(wait*2, time.Second) {
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
		actx, generation = c.keep.Context(ctx, methodPlane(method))
		err = invoke(actx, method, req, reply, cc, opts...)
	}
	if status.Code(err) != codes.Unauthenticated {
		return err
	}
	if rerr := c.keep.Refresh(ctx, generation); rerr != nil {
		return err
	}
	if Reason(err) == commonpb.ErrorReason_ERROR_REASON_TOKEN_INVALID || readOnly(method) {
		actx, _ = c.keep.Context(ctx, methodPlane(method))
		return invoke(actx, method, req, reply, cc, opts...)
	}
	return err
}

func (c *Client) stream(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string,
	open grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	ctx, _ = c.keep.Context(ctx, methodPlane(method))
	return open(ctx, desc, cc, method, opts...)
}

// retry repeats a read operation interrupted by the connection or by the
// session. It returns false if the error is definitive.
type retry struct {
	c     *Client
	since time.Time
	wait  time.Duration
}

func (r *retry) ok() { r.since = time.Time{} }

func (r *retry) again(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	switch status.Code(err) {
	case codes.Unavailable:
	case codes.Unauthenticated:
		_, generation := r.c.keep.Context(ctx, commonpb.Plane_PLANE_CONTROL)
		if r.since.IsZero() || time.Since(r.since) > time.Second {
			_ = r.c.keep.Refresh(ctx, generation)
		}
	default:
		return false
	}
	now := time.Now()
	if r.since.IsZero() {
		r.since, r.wait = now, 100*time.Millisecond
	} else if now.Sub(r.since) > r.c.opts.ReconnectTimeout {
		return false
	}
	r.c.opts.Logger.Debug("connection interrupted, retry", "error", err)
	select {
	case <-ctx.Done():
		return false
	case <-time.After(r.wait):
	}
	r.wait = min(r.wait*2, 3*time.Second)
	return true
}
