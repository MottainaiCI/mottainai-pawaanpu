/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package integration

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/permission"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/identity"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ErrDenied is returned if the rules don't permit an operation.
var ErrDenied = errors.New("operation not permitted")

// Config is common to the gateway and to the MCP server.
type Config struct {
	Runtimes []registry.Runtime `yaml:"runtimes"`
	// RuntimeCA verifies the certificates of the runtimes.
	RuntimeCA string `yaml:"runtime_ca"`
	// Delegation is the CA that signs the certificates of the users.
	Delegation struct {
		CA       string        `yaml:"ca"`
		Key      string        `yaml:"key"`
		Lifetime time.Duration `yaml:"lifetime"`
	} `yaml:"delegation"`
	Access Access     `yaml:"access"`
	Pool   PoolConfig `yaml:"pool"`
}

// Backend gives to the users the runtimes that they can use.
type Backend struct {
	Registry *registry.Registry
	Pool     *Pool
	access   Access
	// Dynamic is true if the users can create their runtimes.
	Dynamic bool
}

// NewBackend creates the backend. With credentials nil the users are delegated.
func NewBackend(cfg Config, clientName string, credentials Credentials, log *slog.Logger) (*Backend, error) {
	if err := cfg.Access.Prepare(); err != nil {
		return nil, err
	}
	if credentials == nil {
		d, err := identity.NewDelegator(cfg.Delegation.CA, cfg.Delegation.Key, cfg.Delegation.Lifetime)
		if err != nil {
			return nil, err
		}
		credentials = d.Certificate
	}
	b := &Backend{Registry: registry.New(), access: cfg.Access}
	for _, r := range cfg.Runtimes {
		if r.Endpoint.ServerName == "" {
			r.Endpoint.ServerName = r.ID
		}
		if err := b.Registry.AddStatic(r); err != nil {
			return nil, err
		}
	}
	var err error
	b.Pool, err = NewPool(cfg.Pool, b.Registry, cfg.RuntimeCA, clientName, credentials, log)
	return b, err
}

// Runtime returns a runtime visible to the user, without its addresses, and
// the permissions of the user. The runtimes not visible don't exist.
func (b *Backend) Runtime(u *identity.User, id string) (*registry.Runtime, *permission.Set, error) {
	rt, err := b.Registry.Get(id)
	if err != nil {
		return nil, nil, err
	}
	p := b.access.Permissions(u, rt)
	if p == nil || len(p.Names()) == 0 {
		return nil, nil, registry.ErrNotFound
	}
	return public(rt), p, nil
}

func public(rt *registry.Runtime) *registry.Runtime {
	rt.Endpoint = registry.Endpoint{Transport: rt.Endpoint.Transport}
	rt.Registrar = ""
	return rt
}

// List returns the runtimes visible to the user.
func (b *Backend) List(u *identity.User, labels map[string]string) []*registry.Runtime {
	ans := []*registry.Runtime{}
	for _, rt := range b.Registry.List(labels) {
		if b.access.Permissions(u, rt).Has(permission.RuntimeRead) {
			ans = append(ans, public(rt))
		}
	}
	return ans
}

// Permitted returns true if the user has a permission on at least a runtime.
func (b *Backend) Permitted(u *identity.User, p permission.Permission) bool {
	if b.Dynamic && b.access.any(u, p) {
		return true
	}
	for _, rt := range b.Registry.List(nil) {
		if b.access.Permissions(u, rt).Has(p) {
			return true
		}
	}
	return false
}

// Client returns the client of the user for an operation. The runtime verifies
// its own policy too.
func (b *Backend) Client(ctx context.Context, u *identity.User, id string, needed ...permission.Permission) (*pawaanpu.Client, func(), error) {
	_, p, err := b.Runtime(u, id)
	if err != nil {
		return nil, nil, err
	}
	for _, n := range needed {
		if !p.Has(n) {
			return nil, nil, fmt.Errorf("%w: permission %s missing", ErrDenied, n)
		}
	}
	return b.Pool.Get(ctx, id, u.Name)
}

// Close closes the clients.
func (b *Backend) Close() { b.Pool.Close() }

// StaticCredentials always uses the same certificate, i.e. for a local server
// with only one user.
func StaticCredentials(cert, key string) (Credentials, error) {
	c, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	return func(string) (*tls.Certificate, time.Time, error) { return &c, time.Time{}, nil }, nil
}

// HTTPError is the error for a HTTP client.
type HTTPError struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message"`
}

func (e *HTTPError) Error() string { return e.Message }

// BadRequest creates the error of a request not valid.
func BadRequest(format string, args ...interface{}) error {
	return &HTTPError{Status: http.StatusBadRequest, Code: "INVALID_ARGUMENT", Message: fmt.Sprintf(format, args...)}
}

var httpCodes = map[codes.Code]struct {
	status int
	name   string
}{
	codes.InvalidArgument:    {http.StatusBadRequest, "INVALID_ARGUMENT"},
	codes.OutOfRange:         {http.StatusBadRequest, "OUT_OF_RANGE"},
	codes.NotFound:           {http.StatusNotFound, "NOT_FOUND"},
	codes.AlreadyExists:      {http.StatusConflict, "ALREADY_EXISTS"},
	codes.Aborted:            {http.StatusConflict, "ABORTED"},
	codes.FailedPrecondition: {http.StatusConflict, "FAILED_PRECONDITION"},
	codes.PermissionDenied:   {http.StatusForbidden, "PERMISSION_DENIED"},
	codes.ResourceExhausted:  {http.StatusTooManyRequests, "RESOURCE_EXHAUSTED"},
	codes.Unimplemented:      {http.StatusNotImplemented, "UNIMPLEMENTED"},
	codes.Unavailable:        {http.StatusServiceUnavailable, "UNAVAILABLE"},
	codes.DeadlineExceeded:   {http.StatusGatewayTimeout, "DEADLINE_EXCEEDED"},
	codes.Canceled:           {499, "CANCELLED"},
	// The runtime refuses the gateway: the user can't solve it with other
	// credentials.
	codes.Unauthenticated: {http.StatusBadGateway, "RUNTIME_UNAUTHENTICATED"},
	codes.DataLoss:        {http.StatusBadGateway, "DATA_LOSS"},
}

// AsHTTPError converts an error. The details of those not expected are hidden:
// ok is false and they must be logged.
func AsHTTPError(err error) (e *HTTPError, ok bool) {
	var maxBytes *http.MaxBytesError
	switch {
	case errors.As(err, &e):
		return e, true
	case errors.As(err, &maxBytes):
		return &HTTPError{Status: http.StatusRequestEntityTooLarge, Code: "TOO_LARGE", Message: err.Error()}, true
	case errors.Is(err, registry.ErrNotFound):
		return &HTTPError{Status: http.StatusNotFound, Code: "NOT_FOUND", Message: err.Error()}, true
	case errors.Is(err, registry.ErrOwner):
		return &HTTPError{Status: http.StatusConflict, Code: "ALREADY_EXISTS", Message: err.Error()}, true
	case errors.Is(err, ErrDenied):
		return &HTTPError{Status: http.StatusForbidden, Code: "PERMISSION_DENIED", Message: err.Error()}, true
	case errors.Is(err, ErrBusy):
		return &HTTPError{Status: http.StatusServiceUnavailable, Code: "UNAVAILABLE", Message: err.Error()}, true
	case errors.Is(err, context.Canceled):
		return &HTTPError{Status: 499, Code: "CANCELLED", Message: "request cancelled"}, true
	case errors.Is(err, context.DeadlineExceeded):
		return &HTTPError{Status: http.StatusGatewayTimeout, Code: "DEADLINE_EXCEEDED", Message: "timeout"}, true
	}
	if s, isStatus := status.FromError(err); isStatus {
		if c, found := httpCodes[s.Code()]; found {
			e = &HTTPError{Status: c.status, Code: c.name, Message: s.Message()}
			if r := pawaanpu.Reason(err); r != 0 {
				e.Reason = r.String()
			}
			if s.Code() == codes.Unavailable {
				e.Message = "runtime not available" // The details contain its address.
				return e, false
			}
			return e, true
		}
	}
	return &HTTPError{Status: http.StatusInternalServerError, Code: "INTERNAL", Message: "internal error"}, false
}
