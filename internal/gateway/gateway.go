/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package gateway exposes the runtimes with a REST API. It authenticates the
// users and it executes the operations with the identity of each one: the TLS
// of the clients ends here, so the gateway is part of the trusted components.
package gateway

import (
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/cmdutil"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/permission"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/identity"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

//go:embed openapi.yaml
var openAPI []byte

const maxBody = 1 << 20

// Limits are independent for every plane.
type Limits struct {
	Control int `yaml:"control"` // Requests in progress.
	Data    int `yaml:"data"`    // Transfers in progress.
	Events  int `yaml:"events"`  // Streams and terminals.
	// Of a single user, for data and events.
	UserData   int `yaml:"user_data"`
	UserEvents int `yaml:"user_events"`
	// IdleTimeout interrupts the clients that don't read or write.
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	// Transfers not yet started or terminated kept by the gateway.
	Transfers int `yaml:"transfers"`
}

func (l *Limits) defaults() {
	for _, d := range []struct {
		v   *int
		def int
	}{{&l.Control, 256}, {&l.Data, 32}, {&l.Events, 256}, {&l.UserData, 8}, {&l.UserEvents, 32}, {&l.Transfers, 1000}} {
		if *d.v <= 0 {
			*d.v = d.def
		}
	}
	if l.IdleTimeout <= 0 {
		l.IdleTimeout = time.Minute
	}
}

// Registrar permits to some users to register runtimes.
type Registrar struct {
	Users    []string `yaml:"users"`
	Runtimes []string `yaml:"runtimes"`
}

// Config of the gateway.
type Config struct {
	Address string `yaml:"address"`
	Cert    string `yaml:"cert"`
	Key     string `yaml:"key"`

	Authentication identity.Config `yaml:"authentication"`
	Registrars     []Registrar     `yaml:"registrars"`
	Limits         Limits          `yaml:"limits"`

	integration.Config `yaml:",inline"`
}

// Server is the gateway.
type Server struct {
	cfg       Config
	log       *slog.Logger
	backend   *integration.Backend
	auth      *identity.Authenticator
	listener  net.Listener
	http      *http.Server
	transfers *transfers
	slots     map[plane]resources.Semaphore
	ctx       context.Context // Of the streams.
	cancel    context.CancelFunc

	mu    sync.Mutex
	users map[userSlot]int
}

type plane string

const (
	controlPlane plane = "control"
	dataPlane    plane = "data"
	eventsPlane  plane = "events"
)

type userSlot struct {
	user  string
	plane plane
}

// request is a request of an authenticated user.
type request struct {
	*http.Request
	w       http.ResponseWriter
	s       *Server
	user    *identity.User
	runtime string
	client  *pawaanpu.Client // Not defined for the routes without permission.
	name    string           // For the log: id of the resource.
}

type handler func(*request) error

// route is an operation of the API.
type route struct {
	pattern    string
	plane      plane
	permission permission.Permission // Empty: no client of the runtime.
	handler    handler
}

const prefix = "/api/v1"

// Start opens the listener.
func Start(cfg Config, log *slog.Logger) (*Server, error) {
	cfg.Limits.defaults()
	if cfg.Address == "" {
		cfg.Address = "0.0.0.0:9443"
	}
	auth, err := identity.NewAuthenticator(cfg.Authentication)
	if err != nil {
		return nil, err
	}
	tlsConfig, err := TLSConfig(cfg.Cert, cfg.Key, cfg.Authentication.ClientCA, log)
	if err != nil {
		return nil, err
	}
	for i, r := range cfg.Registrars {
		if len(r.Users) == 0 || len(r.Runtimes) == 0 {
			return nil, fmt.Errorf("registrar %d: users and runtimes are mandatory", i+1)
		}
	}
	s := &Server{cfg: cfg, log: log, auth: auth, transfers: newTransfers(cfg.Limits.Transfers), users: map[userSlot]int{},
		slots: map[plane]resources.Semaphore{controlPlane: resources.NewSemaphore(cfg.Limits.Control),
			dataPlane: resources.NewSemaphore(cfg.Limits.Data), eventsPlane: resources.NewSemaphore(cfg.Limits.Events)}}
	if s.backend, err = integration.NewBackend(cfg.Config, "pawaanpu-gateway", nil, log); err != nil {
		return nil, err
	}
	if s.listener, err = net.Listen("tcp", cfg.Address); err != nil {
		s.backend.Close()
		return nil, err
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.http = &http.Server{Handler: s.mux(), TLSConfig: tlsConfig, ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)}
	go s.http.ServeTLS(s.listener, "", "")
	security.WatchCertificate(s.ctx, cfg.Cert, tlsConfig, func(m string) { log.Warn(m) })
	return s, nil
}

// TLSConfig of a HTTPS server with optional client certificates. The certificate is read
// for every connection: it could be renewed without a restart.
func TLSConfig(cert, key, clientCA string, log *slog.Logger) (*tls.Config, error) {
	c, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, fmt.Errorf("certificate of the server: %w", err)
	}
	t := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: readCertificate(cert, key, &c, log), NextProtos: []string{"h2", "http/1.1"}}
	if clientCA != "" {
		if t.ClientCAs, err = pki.LoadPool(clientCA); err != nil {
			return nil, fmt.Errorf("CA of the clients: %w", err)
		}
		t.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return t, nil
}

// readCertificate returns the certificate of the files. While they aren't valid, i.e. between
// the copies of the key and of the certificate, the last good one remains in use.
func readCertificate(cert, key string, last *tls.Certificate, log *slog.Logger) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	mu, failed := sync.Mutex{}, false
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		c, err := tls.LoadX509KeyPair(cert, key)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			if !failed { // Not for every connection.
				log.Warn("the certificate can't be read, the previous one remains in use", "file", cert, "error", err)
			}
			failed = true
			return last, nil
		}
		if failed {
			log.Info("the certificate is valid again", "file", cert)
		}
		last, failed = &c, false
		return last, nil
	}
}

// Address returns the address of the listener.
func (s *Server) Address() string { return s.listener.Addr().String() }

// Close interrupts the streams, waits for the other requests and closes the
// clients.
func (s *Server) Close() {
	s.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if s.http.Shutdown(ctx) != nil {
		s.http.Close()
	}
	s.backend.Close()
}

func (s *Server) mux() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	m.HandleFunc("GET /openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(openAPI)
	})
	for _, r := range routes {
		m.HandleFunc(r.pattern, func(w http.ResponseWriter, req *http.Request) { s.serve(r, w, req) })
	}
	m.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, &integration.HTTPError{Status: http.StatusNotFound, Code: "NOT_FOUND", Message: "endpoint not found"})
	})
	// The client certificates are sent by the browsers also for the requests
	// of other sites.
	csrf := http.NewCrossOriginProtection()
	csrf.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, &integration.HTTPError{Status: http.StatusForbidden, Code: "PERMISSION_DENIED", Message: "cross-origin request refused"})
	}))
	return csrf.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		m.ServeHTTP(w, r)
	}))
}

// recorder stores the status for the log.
type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *recorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(p)
}

func (s *Server) acquire(user string, p plane) (func(), bool) {
	max := map[plane]int{dataPlane: s.cfg.Limits.UserData, eventsPlane: s.cfg.Limits.UserEvents}[p]
	k := userSlot{user, p}
	s.mu.Lock()
	defer s.mu.Unlock()
	if max > 0 && s.users[k] >= max || !s.slots[p].TryAcquire() {
		return nil, false
	}
	s.users[k]++
	return func() {
		s.slots[p].Release()
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.users[k]--; s.users[k] == 0 {
			delete(s.users, k)
		}
	}, true
}

func (s *Server) serve(rt route, hw http.ResponseWriter, hr *http.Request) {
	start, w := time.Now(), &recorder{ResponseWriter: hw}
	r := &request{Request: hr, w: w, s: s, runtime: hr.PathValue("runtime")}
	name := ""
	err := func() error {
		var err error
		if r.user, err = s.auth.Authenticate(hr); err != nil {
			s.log.Warn("authentication failed", "address", hr.RemoteAddr, "error", err)
			w.Header().Set("WWW-Authenticate", "Bearer")
			msg := "credentials not valid"
			if errors.Is(err, identity.ErrMissing) {
				msg = err.Error()
			} else if !errors.Is(err, identity.ErrInvalid) {
				return &integration.HTTPError{Status: http.StatusServiceUnavailable, Code: "UNAVAILABLE", Message: "identity provider not available"}
			}
			return &integration.HTTPError{Status: http.StatusUnauthorized, Code: "UNAUTHENTICATED", Message: msg}
		}
		name = r.user.Name
		release, ok := s.acquire(name, rt.plane)
		if !ok {
			w.Header().Set("Retry-After", "1")
			return &integration.HTTPError{Status: http.StatusTooManyRequests, Code: "RESOURCE_EXHAUSTED",
				Message: "too many requests in progress"}
		}
		defer release()
		// The streams end with the credentials of the user and with the gateway.
		ctx, cancel := context.WithCancel(hr.Context())
		defer cancel()
		if !r.user.Expires.IsZero() {
			ctx, cancel = context.WithDeadline(ctx, r.user.Expires)
			defer cancel()
		}
		if rt.plane != controlPlane {
			defer context.AfterFunc(s.ctx, cancel)()
		} else {
			hr.Body = http.MaxBytesReader(w, hr.Body, maxBody)
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(30 * time.Second))
		}
		if k := hr.Header.Get("Idempotency-Key"); k != "" {
			ctx = pawaanpu.WithIdempotencyKey(ctx, k)
		}
		if rt.permission != "" {
			var release func()
			if r.client, release, err = s.backend.Client(ctx, r.user, r.runtime, rt.permission); err != nil {
				return err
			}
			defer release()
		}
		r.Request = hr.WithContext(ctx)
		return rt.handler(r)
	}()
	if err != nil {
		e, expected := integration.AsHTTPError(err)
		if !expected {
			s.log.Error("request failed", "route", rt.pattern, "runtime", r.runtime, "user", name, "error", err)
		}
		if w.status == 0 {
			writeError(w, e)
		} else if w.status != http.StatusSwitchingProtocols {
			// The response is incomplete and the client must know it.
			s.audit(rt, r, name, w.status, start, e.Code)
			panic(http.ErrAbortHandler)
		}
		s.audit(rt, r, name, w.status, start, e.Code)
		return
	}
	s.audit(rt, r, name, w.status, start, "")
}

func (s *Server) audit(rt route, r *request, user string, status int, start time.Time, code string) {
	s.log.Info("request", "audit", true, "user", user, "address", r.RemoteAddr, "route", rt.pattern,
		"runtime", r.runtime, "resource", r.PathValue("id")+r.name, "status", status, "error_code", code,
		"duration_ms", time.Since(start).Milliseconds())
}

func writeError(w http.ResponseWriter, e *integration.HTTPError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"error": e})
}

var marshal = protojson.MarshalOptions{UseProtoNames: true, EmitDefaultValues: true}

// json writes a value or a protobuf message.
func (r *request) json(status int, v interface{}) error {
	var data []byte
	var err error
	if m, ok := v.(proto.Message); ok {
		data, err = marshal.Marshal(m)
	} else {
		data, err = json.Marshal(v)
	}
	if err != nil {
		return err
	}
	r.w.Header().Set("Content-Type", "application/json")
	r.w.WriteHeader(status)
	_, _ = r.w.Write(append(data, '\n'))
	return nil
}

// list writes the messages as {"<name>": [...]}.
func list[T proto.Message](r *request, name string, items []T) error {
	ans := make([]json.RawMessage, 0, len(items))
	for _, i := range items {
		data, err := marshal.Marshal(i)
		if err != nil {
			return err
		}
		ans = append(ans, data)
	}
	return r.json(http.StatusOK, map[string]interface{}{name: ans})
}

func (r *request) noContent() error { r.w.WriteHeader(http.StatusNoContent); return nil }

// body reads a JSON body, optional if empty is true.
func (r *request) body(dst interface{}, empty bool) error {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	if len(data) == 0 && empty {
		return nil
	}
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "application/json" {
		return &integration.HTTPError{Status: http.StatusUnsupportedMediaType, Code: "INVALID_ARGUMENT",
			Message: "the Content-Type must be application/json"}
	}
	if m, ok := dst.(proto.Message); ok {
		err = protojson.Unmarshal(data, m)
	} else {
		d := json.NewDecoder(strings.NewReader(string(data)))
		d.DisallowUnknownFields()
		err = d.Decode(dst)
	}
	if err != nil {
		return integration.BadRequest("invalid body: %s", err)
	}
	return nil
}

func (r *request) query(name string) string { return r.URL.Query().Get(name) }

func (r *request) flag(name string) (bool, error) {
	v := r.query(name)
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, integration.BadRequest("invalid parameter %s", name)
	}
	return b, nil
}

func (r *request) number(name string, def uint64, bits int) (uint64, error) {
	v := r.query(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseUint(v, 10, bits)
	if err != nil {
		return 0, integration.BadRequest("invalid parameter %s", name)
	}
	return n, nil
}

func (r *request) duration(name string, def, max time.Duration) (time.Duration, error) {
	v := r.query(name)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, integration.BadRequest("invalid parameter %s", name)
	}
	return min(d, max), nil
}

// Run executes the gateway until the end of the context.
func Run(ctx context.Context, file string, log *slog.Logger) error {
	var cfg Config
	if err := cmdutil.LoadYAML(file, &cfg); err != nil {
		return err
	}
	s, err := Start(cfg, log)
	if err != nil {
		return err
	}
	log.Info("gateway started", "address", s.Address())
	<-ctx.Done()
	s.Close()
	return nil
}
