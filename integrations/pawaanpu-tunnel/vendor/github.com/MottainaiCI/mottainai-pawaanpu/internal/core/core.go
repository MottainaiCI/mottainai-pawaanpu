/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package core contains the state shared by the planes.
package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/audit"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/execution"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/isolation"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/logs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/profiles"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/secrets"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/session"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/telemetry"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/transfers"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/workspace"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"github.com/sirupsen/logrus"
)

const (
	cleanupInterval = 10 * time.Second
	usageInterval   = 5 * time.Minute
)

// Runtime is the core of the daemon. The managers are safe for concurrent use
// and never wait for the network.
type Runtime struct {
	Config     *config.Config
	InstanceID string
	Started    time.Time
	Log        *logrus.Logger
	RuntimeLog *logs.Runtime
	RunAs      *security.RunAs
	// IsolationError is the reason why the isolation isn't available.
	IsolationError error
	networks       *isolation.Networks
	roots          *isolation.Roots

	Sessions   *session.Manager
	Executions *execution.Manager
	Workspaces *workspace.Manager
	Profiles   *profiles.Store
	Secrets    *secrets.Manager
	Transfers  *transfers.Manager
	Events     *events.Manager
	Logs       *logs.Manager
	// Revocations are the certificates of the clients not valid anymore.
	Revocations *security.Revocations

	Metrics *telemetry.Metrics // nil if disabled.
	Audit   *audit.Log         // nil if disabled.

	Subscribers resources.Semaphore
	Terminals   resources.Semaphore

	Stopping atomic.Bool

	mu        sync.Mutex
	endpoints []Endpoint

	lock   *os.File
	hooked bool // The hooks of the start were executed.
	stop   chan struct{}
	done   chan struct{}
}

// Endpoint is a listener of a plane.
type Endpoint interface {
	Health() *controlpb.ListenerHealth
	Plane() session.Plane
}

// New executes the hooks of the start and creates the managers. The end of ctx
// interrupts only the hooks.
func New(ctx context.Context, cfg *config.Config, log *logrus.Logger, rl *logs.Runtime) (r *Runtime, err error) {
	runAs, err := security.ResolveRunAs(cfg.Execution.User, cfg.Execution.AllowRoot)
	if err != nil {
		return nil, err
	}
	state := cfg.Agent.StateDir
	for _, d := range []string{state, cfg.Agent.RuntimeDir} {
		if err := os.MkdirAll(d, 0711); err != nil {
			return nil, err
		}
	}
	r = &Runtime{Config: cfg, InstanceID: security.NewID("run"), Started: time.Now(), Log: log, RuntimeLog: rl, RunAs: runAs,
		Subscribers: resources.NewSemaphore(cfg.Planes.Events.MaxSubscribers),
		Terminals:   resources.NewSemaphore(cfg.Planes.Events.MaxTerminalSessions),
		stop:        make(chan struct{}), done: make(chan struct{})}
	defer func() {
		if err != nil {
			if r.Secrets != nil {
				r.Secrets.Shutdown()
			}
			r.Audit.Close()
			r.stopHooks()
			if r.lock != nil {
				r.lock.Close()
			}
			r = nil
		}
	}()

	// Two daemons must not use the same directory.
	if r.lock, err = os.OpenFile(filepath.Join(state, "lock"), os.O_CREATE|os.O_RDWR, 0600); err != nil {
		return
	}
	if err = syscall.Flock(int(r.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		err = fmt.Errorf("the directory %s is in use by another daemon: %w", state, err)
		return
	}
	if r.Revocations, err = security.NewRevocations(filepath.Join(state, "revocations")); err != nil {
		return
	}
	if !security.Privileged() {
		log.Warn("the daemon isn't root: the commands of the clients run with its user, so they can read its keys and stop it. " +
			"execution.user and the isolation profiles aren't available. Use it only for one client")
	}
	// Before the profiles: a script could mount their rootfs.
	if err = r.runHooks(ctx, "start", cfg.Hooks.Start); err != nil {
		return
	}
	r.hooked = true

	r.Events = events.NewManager(r.InstanceID, cfg.Planes.Events.QueueSize)
	if cfg.Metrics.Enabled {
		r.Metrics = telemetry.NewMetrics(r.state)
	}
	if cfg.Logging.Audit != "" {
		if r.Audit, err = audit.Open(cfg.Logging.Audit); err != nil {
			return
		}
	}
	lc := cfg.Logging.Execution
	logDir := filepath.Join(state, "logs")
	if !lc.SpoolToDisk {
		logDir = filepath.Join(cfg.Agent.RuntimeDir, "logs")
	}
	if r.Logs, err = logs.NewManager(logDir, uint64(lc.MaxSizePerExecution), uint64(lc.MaxTotalSize), lc.Retention); err != nil {
		return
	}
	policy := controlpb.SessionPolicy_SESSION_POLICY_TERMINATE
	if cfg.Execution.OnSessionEnd == "keep" {
		policy = controlpb.SessionPolicy_SESSION_POLICY_KEEP
	}
	r.IsolationError = isolation.Probe(cfg.Agent.RuntimeDir, cfg.Execution.IsolationUIDStart, cfg.Execution.IsolationUIDCount)
	if r.IsolationError != nil && len(cfg.Profiles()) > 0 {
		log.Errorf("the isolation of the workspaces is not available: %s", r.IsolationError)
	}
	var upstream *isolation.Upstream
	if upstream, err = isolation.NewUpstream(cfg.IsolationProxy); err != nil {
		return
	}
	r.networks, r.roots = isolation.NewNetworks(log, upstream), isolation.NewRoots()
	// The users of the workspaces with a rootfs are separated, so without them
	// the other profiles are available.
	rootfsError := r.IsolationError
	if rootfsError == nil {
		u := cfg.Execution
		rootfsError = isolation.ProbeUsers(u.IsolationUIDStart+u.IsolationUIDCount, u.IsolationRootfsMax*isolation.RootfsIDs)
		used := cfg.IsolationManagement
		for _, p := range cfg.Profiles() {
			used = used || p.Rootfs != ""
		}
		if rootfsError != nil && used {
			log.Errorf("the isolation profiles with a rootfs are not available: %s", rootfsError)
		}
	}
	if r.Profiles, err = profiles.New(cfg, log, r.Events, rootfsError); err != nil {
		return
	}
	iso := workspace.Isolation{Profiles: r.Profiles, UIDStart: cfg.Execution.IsolationUIDStart,
		UIDCount: cfg.Execution.IsolationUIDCount, RootfsMax: cfg.Execution.IsolationRootfsMax, Mount: r.roots.Mount, Unsupported: r.IsolationError,
		RootfsUnsupported: rootfsError}
	if r.Workspaces, err = workspace.NewManager(filepath.Join(state, "workspaces"), runAs, policy, cfg.Workspaces.MaxWorkspaces, iso, r.Events); err != nil {
		return
	}
	if r.Secrets, err = secrets.NewManager(cfg.Secrets, cfg.Agent.RuntimeDir, r.Events); err != nil {
		return
	}
	if r.Executions, err = execution.NewManager(cfg.Execution, lc.LimitPolicy, isolation.RootDir(cfg.Agent.RuntimeDir), r.networks, r.roots,
		r.Events, r.Logs, r.Secrets); err != nil {
		return
	}
	if r.Transfers, err = transfers.NewManager(cfg.Transfers, cfg.Planes.Data, cfg.Sessions.AuthorizationTTL, r.Events); err != nil {
		return
	}
	r.Workspaces.OnDestroy(func(id string) {
		r.Executions.Forget(id)
		r.networks.Remove(id)
		r.roots.Remove(id)
		r.Secrets.WorkspaceRemoved(id)
	})
	r.Profiles.Bind(r.Workspaces, func(ctx context.Context, id string) error {
		if err := r.Executions.CancelWorkspace(ctx, id); err != nil {
			return err
		}
		return r.Transfers.CancelWorkspace(ctx, id)
	})
	r.Sessions = session.NewManager(r.Events, cfg.Sessions.DefaultTTL, cfg.Sessions.AuthorizationTTL, cfg.Sessions.MaxSessions)
	r.Sessions.OnEnd(r.Transfers.SessionEnded)
	r.Sessions.OnEnd(r.Executions.SessionEnded)
	r.Executions.OnFinish(func(e *controlpb.Execution) {
		r.Metrics.Finished(events.ResourceExecution, telemetry.StateName(e.State.String(), "EXECUTION_STATE_"),
			e.FinishedAt.AsTime().Sub(e.StartedAt.AsTime()))
	})
	r.Transfers.OnFinish(func(t *controlpb.Transfer) {
		r.Metrics.Finished(events.ResourceTransfer, telemetry.StateName(t.State.String(), "TRANSFER_STATE_"),
			t.FinishedAt.AsTime().Sub(t.CreatedAt.AsTime()))
	})
	go r.cleanup()
	return r, nil
}

// state returns the values of the metrics.
func (r *Runtime) state() telemetry.State {
	s := telemetry.State{Sessions: r.Sessions.Count(), Executions: r.Executions.Running(), Transfers: r.Transfers.Active(),
		Subscribers: r.Subscribers.InUse(), Terminals: r.Terminals.InUse(), Workspaces: r.Workspaces.Count(), LogBytes: r.Logs.Size()}
	s.Staging, s.Received, s.Sent = r.Transfers.Counters()
	return s
}

// usage updates the disk space of the workspaces: it reads all the trees, so
// it's done only for the metrics and not on their request.
func (r *Runtime) usage() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-r.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	t := time.NewTicker(usageInterval)
	defer t.Stop()
	for {
		total := uint64(0)
		for _, i := range r.Workspaces.List(&security.Identity{Admin: true}) {
			w, err := r.Workspaces.Get(&security.Identity{Admin: true}, i.ID)
			if err != nil {
				continue
			}
			if n, _, err := r.Workspaces.Usage(ctx, w); err == nil {
				total += n
			}
		}
		r.Metrics.Usage(total)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (r *Runtime) cleanup() {
	defer close(r.done)
	cleaned := make(chan struct{})
	go func() { r.Profiles.Run(r.stop); close(cleaned) }()
	defer func() { <-cleaned }()
	if r.Metrics != nil {
		usage := make(chan struct{})
		go func() { r.usage(); close(usage) }()
		defer func() { <-usage }()
	}
	t := time.NewTicker(cleanupInterval)
	defer t.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
			r.Transfers.Cleanup()
			r.Executions.Cleanup()
		}
	}
}

// AddEndpoint registers a listener for the health information.
func (r *Runtime) AddEndpoint(e Endpoint) {
	r.mu.Lock()
	r.endpoints = append(r.endpoints, e)
	r.mu.Unlock()
}

// Endpoints returns the listeners.
func (r *Runtime) Endpoints() []Endpoint {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Endpoint(nil), r.endpoints...)
}

// PublishRuntime publishes an event of the runtime, visible to all.
func (r *Runtime) PublishRuntime(e events.Event) {
	e.ResourceType, e.ResourceID = events.ResourceRuntime, r.InstanceID
	r.Events.Publish(e)
}

// Close releases the resources when the listeners are stopped.
func (r *Runtime) Close() {
	close(r.stop)
	<-r.done
	r.Executions.Close()
	r.networks.Close()
	r.roots.Close()
	r.Secrets.Shutdown()
	r.Audit.Close()
	r.stopHooks()
	r.lock.Close()
}
