/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package agent starts and stops the daemon.
package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/core"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/logs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/server"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/server/control"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/server/data"
	serverevents "github.com/MottainaiCI/mottainai-pawaanpu/internal/server/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/session"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/telemetry"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/version"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/tcp"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/unix"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/vsock"

	"github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/stats"
)

const (
	runtimeLogLines = 2000
	// Time for the clients to receive the last events.
	flushDelay  = 300 * time.Millisecond
	stopTimeout = 3 * time.Second
)

// Agent is the daemon.
type Agent struct {
	cfg     *config.Config
	core    *core.Runtime
	log     *logrus.Logger
	servers []*server.PlaneServer
	failed  chan error
	metrics *telemetry.Server
	tracing *telemetry.Tracing
	// Of the listeners and of the metrics, by file.
	certificates map[string]*tls.Config
	stopWatch    context.CancelFunc
}

// NewLogger creates the logger of the daemon.
func NewLogger(cfg *config.LoggingConfig, out io.Writer) *logrus.Logger {
	l := logrus.New()
	l.SetOutput(out)
	if level, err := logrus.ParseLevel(cfg.Level); err == nil {
		l.SetLevel(level)
	}
	if cfg.Format == "json" {
		l.SetFormatter(&logrus.JSONFormatter{})
	} else {
		l.SetFormatter(&logrus.TextFormatter{FullTimestamp: true, DisableColors: true})
	}
	return l
}

// New prepares the daemon and executes the hooks of the start, interrupted by
// the end of ctx. The configuration must be already validated.
func New(ctx context.Context, cfg *config.Config, out io.Writer) (*Agent, error) {
	rl := logs.NewRuntime(runtimeLogLines)
	log := NewLogger(&cfg.Logging, io.MultiWriter(out, rl))
	a := &Agent{cfg: cfg, log: log, failed: make(chan error, 1), certificates: map[string]*tls.Config{}}
	c, err := core.New(ctx, cfg, log, rl)
	if err != nil {
		return nil, err
	}
	a.core = c
	if t := cfg.Tracing; t.Endpoint != "" {
		if a.tracing, err = telemetry.NewTracing(context.Background(), t.Endpoint, t.Insecure, t.SampleRatio, cfg.Agent.Name, c.InstanceID); err != nil {
			c.Close()
			return nil, err
		}
	}
	if err := a.addServers(); err != nil {
		c.Close()
		return nil, err
	}
	return a, nil
}

// transport is the part of a listener that is common to the planes.
type transport struct {
	name        string
	kind        string
	credentials credentials.TransportCredentials
	policy      *security.Policy
	max         int
	address     func(session.Plane) string
	listen      func(session.Plane) (net.Listener, error)
}

// tls returns the credentials and the policy of a transport with a TLS profile.
func (a *Agent) tls(name string, access config.AccessConfig) (credentials.TransportCredentials, *security.Policy, error) {
	p := a.cfg.TLSProfiles[name]
	var delegation []*x509.Certificate
	var err error
	if p.DelegationCA != "" {
		if delegation, err = pki.LoadCertificates(p.DelegationCA); err != nil {
			return nil, nil, fmt.Errorf("tls_profiles.%s.delegation_ca: %w", name, err)
		}
	}
	c, err := pki.ServerTLS(p.Cert, p.Key, p.ClientCA, delegation...)
	if err != nil {
		return nil, nil, fmt.Errorf("tls_profiles.%s: %w", name, err)
	}
	a.certificates[p.Cert] = c
	policy, err := security.NewPolicy(a.cfg, access, false, delegation)
	if err != nil {
		return nil, nil, err
	}
	policy.Revocations = a.core.Revocations
	return security.CloseExpired(credentials.NewTLS(c)), policy, nil
}

func port(p config.PlanePorts, plane session.Plane) uint32 {
	switch plane {
	case session.ControlPlane:
		return p.Control
	case session.DataPlane:
		return p.Data
	}
	return p.Events
}

// transport prepares a listener.
func (a *Agent) transport(l *config.ListenerConfig) (*transport, error) {
	t := &transport{name: l.Name, kind: l.Transport, max: l.Access.MaxConnections}
	var err error
	if l.TLSProfile != "" {
		t.credentials, t.policy, err = a.tls(l.TLSProfile, l.Access)
	} else { // Only unix, already validated.
		t.credentials = unix.NewCredentials()
		t.policy, err = security.NewPolicy(a.cfg, l.Access, true, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("listener %s: %w", l.Name, err)
	}
	t.policy.Namespace = l.Namespace
	if l.TLSProfile != "" {
		cas, err := pki.LoadCertificates(a.cfg.TLSProfiles[l.TLSProfile].ClientCA)
		if err != nil {
			return nil, fmt.Errorf("listener %s: %w", l.Name, err)
		}
		a.core.Revocations.Trust(l.Namespace, cas)
	}

	switch l.Transport {
	case "vsock":
		t.address = func(p session.Plane) string { return fmt.Sprintf("vsock://any:%d", port(l.Ports, p)) }
		t.listen = func(p session.Plane) (net.Listener, error) { return vsock.Listen(port(l.Ports, p)) }
	case "tcp":
		t.address = func(p session.Plane) string {
			return net.JoinHostPort(l.BindAddress, strconv.FormatUint(uint64(port(l.Ports, p)), 10))
		}
		t.listen = func(p session.Plane) (net.Listener, error) { return tcp.Listen(l.BindAddress, port(l.Ports, p)) }
	case "unix":
		mode, err := l.FileMode()
		if err != nil {
			return nil, err
		}
		uid, gid := -1, -1
		if l.Owner != "" {
			u, g, _, _, err := security.LookupUser(l.Owner)
			if err != nil {
				return nil, fmt.Errorf("listener %s: owner %q: %w", l.Name, l.Owner, err)
			}
			uid, gid = int(u), int(g)
		}
		if err := os.MkdirAll(l.Directory, 0755); err != nil {
			return nil, err
		}
		t.address = func(p session.Plane) string {
			name := l.Sockets.Events
			switch p {
			case session.ControlPlane:
				name = l.Sockets.Control
			case session.DataPlane:
				name = l.Sockets.Data
			}
			return filepath.Join(l.Directory, name)
		}
		t.listen = func(p session.Plane) (net.Listener, error) { return unix.Listen(t.address(p), mode, uid, gid) }
	default:
		return nil, fmt.Errorf("listener %s: invalid transport %q", l.Name, l.Transport)
	}
	return t, nil
}

func (a *Agent) transports() ([]*transport, error) {
	ans := []*transport{}
	for _, l := range a.cfg.AllListeners() {
		t, err := a.transport(l)
		if err != nil {
			return nil, err
		}
		ans = append(ans, t)
	}
	return ans, nil
}

func (a *Agent) addServers() error {
	transports, err := a.transports()
	if err != nil {
		return err
	}
	for _, p := range session.Planes {
		var register func(grpc.ServiceRegistrar)
		switch p {
		case session.ControlPlane:
			register = control.Register(a.core)
		case session.DataPlane:
			register = data.Register(a.core)
		case session.EventsPlane:
			register = serverevents.Register(a.core)
		}
		// The limits belong to the plane: more transports share them.
		limits := server.NewLimits(a.cfg)
		var stats stats.Handler
		if a.tracing != nil {
			stats = a.tracing.Handler()
		}
		for _, t := range transports {
			s := server.New(a.core, server.Options{Plane: p, Name: t.name, Transport: t.kind, Address: t.address(p),
				Listen: func() (net.Listener, error) { return t.listen(p) }, Credentials: t.credentials,
				Policy: t.policy, MaxConnections: t.max, Limits: limits, Register: register,
				Stats: stats, Failed: a.fail})
			a.servers = append(a.servers, s)
			a.core.AddEndpoint(s)
		}
	}
	return nil
}

func (a *Agent) fail(err error) {
	select {
	case a.failed <- err:
	default:
	}
}

// startMetrics opens the exporter of the metrics.
func (a *Agent) startMetrics() (err error) {
	m := a.cfg.Metrics
	if !m.Enabled {
		return nil
	}
	var c *tls.Config
	if m.TLSProfile != "" {
		p := a.cfg.TLSProfiles[m.TLSProfile]
		if c, err = pki.ServerTLS(p.Cert, p.Key, p.ClientCA); err != nil {
			return fmt.Errorf("tls_profiles.%s: %w", m.TLSProfile, err)
		}
		a.certificates[p.Cert] = c
	}
	// The metrics are optional: their failure doesn't stop the runtime.
	a.metrics, err = a.core.Metrics.Serve(m.Address, c, func(err error) { a.log.Errorf("metrics server failed: %s", err) })
	return err
}

// MetricsAddress returns the address of the exporter, empty if disabled.
func (a *Agent) MetricsAddress() string {
	if a.metrics == nil {
		return ""
	}
	return a.metrics.Address()
}

// Core returns the state of the runtime.
func (a *Agent) Core() *core.Runtime { return a.core }

// Start opens all the listeners. All of them are mandatory: on error the
// others are closed.
func (a *Agent) Start() error {
	if err := a.startMetrics(); err != nil {
		a.core.Close()
		return fmt.Errorf("error on start metrics: %w", err)
	}
	for i, s := range a.servers {
		if err := s.Start(); err != nil {
			ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
			defer cancel()
			for _, o := range a.servers[:i] {
				o.Stop(ctx)
			}
			a.closeTelemetry(ctx)
			a.core.Close()
			return err
		}
		h := s.Health()
		a.log.WithFields(logrus.Fields{"plane": h.Plane, "transport": h.Transport, "listener": h.Name, "address": h.Address}).Info("listening")
	}
	a.log.WithFields(logrus.Fields{"version": version.Version, "instance": a.core.InstanceID}).Info("runtime started")
	a.core.PublishRuntime(events.Event{Type: "runtime.started"})
	ctx, cancel := context.WithCancel(context.Background())
	a.stopWatch = cancel
	for file, c := range a.certificates {
		security.WatchCertificate(ctx, file, c, func(m string) { a.log.Warn(m) })
	}
	return nil
}

// Failed receives the error of a listener that can't be recovered.
func (a *Agent) Failed() <-chan error { return a.failed }

// Stop terminates the executions, the sessions and the listeners.
func (a *Agent) Stop() error {
	a.log.Info("runtime stopping")
	if a.stopWatch != nil {
		a.stopWatch()
	}
	a.core.Stopping.Store(true)
	a.core.PublishRuntime(events.Event{Type: "runtime.shutdown"})
	ctx, cancel := context.WithTimeout(context.Background(), a.cfg.Agent.ShutdownTimeout)
	defer cancel()
	err := a.core.Executions.Shutdown(ctx)
	time.Sleep(flushDelay)
	a.core.Sessions.Shutdown()

	sctx, scancel := context.WithTimeout(context.Background(), stopTimeout)
	defer scancel()
	done := make(chan struct{})
	for _, s := range a.servers {
		go func() { s.Stop(sctx); done <- struct{}{} }()
	}
	for range a.servers {
		<-done
	}
	a.closeTelemetry(sctx)
	a.core.Close()
	return err
}

func (a *Agent) closeTelemetry(ctx context.Context) {
	if a.metrics != nil {
		a.metrics.Close()
	}
	if a.tracing != nil {
		a.tracing.Close(ctx)
	}
}

// Run starts the daemon and stops it at the end of the context.
func (a *Agent) Run(ctx context.Context) error {
	if err := a.Start(); err != nil {
		return err
	}
	var failure error
	select {
	case <-ctx.Done():
	case failure = <-a.failed:
		failure = fmt.Errorf("listener failed: %w", failure)
	}
	return errors.Join(failure, a.Stop())
}
