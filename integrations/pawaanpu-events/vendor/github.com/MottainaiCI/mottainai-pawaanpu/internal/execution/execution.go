/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package execution runs the processes of the clients.
package execution

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/filesystem"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/isolation"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/logs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/secrets"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/workspace"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	running = controlpb.ExecutionState_EXECUTION_STATE_RUNNING
	// Max time to read the output left after the end of the process.
	drainTimeout = 2 * time.Second
)

// ErrStdinClosed is returned if the process doesn't accept input.
var ErrStdinClosed = errs.Precondition("the stdin of the execution is closed")

// Execution is a process group started by a client.
type Execution struct {
	ID, WorkspaceID, SessionID, Owner string

	req     *controlpb.StartRequest // Without the values of the environment.
	policy  controlpb.SessionPolicy
	runAs   *security.RunAs
	sandbox *isolation.Process // nil without isolation.
	log     *logs.Log
	envs    []string
	cgroup  *resources.Cgroup
	started time.Time
	done    chan struct{}

	stdinSem chan struct{} // Serializes the writers of the stdin.

	mu        sync.Mutex
	pid       int
	reaped    bool
	stdin     *os.File // Pipe or PTY.
	state     controlpb.ExecutionState
	stopState controlpb.ExecutionState // State to use at the end if stopped.
	message   string
	exitCode  int32
	finished  time.Time
	killTimer *time.Timer
}

// Log returns the output of the execution.
func (e *Execution) Log() *logs.Log { return e.log }

// Done is closed at the end of the execution.
func (e *Execution) Done() <-chan struct{} { return e.done }

// TTY returns true if the execution has a PTY.
func (e *Execution) TTY() bool { return e.req.Tty }

// Proto returns the state of the execution.
func (e *Execution) Proto() *controlpb.Execution {
	e.mu.Lock()
	defer e.mu.Unlock()
	ans := &controlpb.Execution{Id: e.ID, WorkspaceId: e.WorkspaceID, SessionId: e.SessionID,
		Name: e.req.Name, State: e.state, ExitCode: e.exitCode, Message: e.message,
		StartedAt: timestamppb.New(e.started), Pid: uint32(e.pid), Tty: e.req.Tty}
	if !e.finished.IsZero() {
		ans.FinishedAt = timestamppb.New(e.finished)
	}
	return ans
}

// signal sends a signal to the process group.
func (e *Execution) signal(sig syscall.Signal) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.reaped {
		return errs.Precondition("the execution %s is finished", e.ID)
	}
	return syscall.Kill(-e.pid, sig)
}

func (e *Execution) kill() {
	_ = e.signal(syscall.SIGKILL)
	if e.cgroup != nil {
		_ = e.cgroup.Kill()
	}
}

// stop terminates the execution: SIGTERM and, after the grace period,
// SIGKILL. The first stop defines the final state.
func (e *Execution) stop(state controlpb.ExecutionState, message string, grace time.Duration) {
	e.mu.Lock()
	if e.reaped {
		e.mu.Unlock()
		return
	}
	if e.stopState == controlpb.ExecutionState_EXECUTION_STATE_UNSPECIFIED {
		e.stopState, e.message = state, message
	}
	if grace > 0 {
		if e.killTimer != nil {
			e.killTimer.Stop()
		}
		e.killTimer = time.AfterFunc(grace, e.kill)
	}
	e.mu.Unlock()
	if grace <= 0 {
		e.kill()
		return
	}
	_ = e.signal(syscall.SIGTERM)
	if e.req.Tty { // The interactive shells ignore SIGTERM.
		_ = e.signal(syscall.SIGHUP)
	}
}

// WriteStdin writes to the stdin or to the PTY. It blocks if the process
// doesn't read, until the end of the context.
func (e *Execution) WriteStdin(ctx context.Context, data []byte) error {
	select {
	case e.stdinSem <- struct{}{}:
		defer func() { <-e.stdinSem }()
	case <-ctx.Done():
		return ctx.Err()
	}
	e.mu.Lock()
	f := e.stdin
	e.mu.Unlock()
	if f == nil {
		return ErrStdinClosed
	}
	_ = f.SetWriteDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { _ = f.SetWriteDeadline(time.Now()) })
	defer stop()
	if _, err := f.Write(data); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !e.req.Tty {
			e.closeStdin()
		}
		return ErrStdinClosed
	}
	return nil
}

// CloseStdin closes the pipe of the stdin.
func (e *Execution) CloseStdin(ctx context.Context) error {
	if e.req.Tty {
		return errs.Invalid("the stdin of a terminal can't be closed: send the EOF character")
	}
	select {
	case e.stdinSem <- struct{}{}:
		defer func() { <-e.stdinSem }()
	case <-ctx.Done():
		return ctx.Err()
	}
	e.closeStdin()
	return nil
}

func (e *Execution) closeStdin() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stdin != nil {
		e.stdin.Close()
		e.stdin = nil
	}
}

// Resize modifies the size of the terminal.
func (e *Execution) Resize(rows, cols uint32) error {
	if !e.req.Tty {
		return errs.Invalid("the execution %s doesn't have a terminal", e.ID)
	}
	if rows == 0 || cols == 0 || rows > 65535 || cols > 65535 {
		return errs.Invalid("invalid size of the terminal")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stdin == nil {
		return errs.Precondition("the execution %s is finished", e.ID)
	}
	return pty.Setsize(e.stdin, &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)})
}

// Manager contains the executions.
type Manager struct {
	onFinish func(*controlpb.Execution)

	cfg       config.ExecutionConfig
	logPolicy logs.Policy
	root      string // Mount point of the isolated commands.
	networks  *isolation.Networks
	roots     *isolation.Roots
	events    *events.Manager
	logs      *logs.Manager
	secrets   *secrets.Manager
	cgroups   *resources.Cgroups
	slots     resources.Semaphore
	owners    resources.Counter // Running.

	mu         sync.Mutex
	closed     bool
	executions map[string]*Execution
}

func NewManager(cfg config.ExecutionConfig, logPolicy, root string, networks *isolation.Networks, roots *isolation.Roots, ev *events.Manager,
	lm *logs.Manager, sm *secrets.Manager) (*Manager, error) {
	cg, err := resources.NewCgroups(cfg.CgroupParent)
	if err != nil {
		return nil, err
	}
	m := &Manager{cfg: cfg, root: root, networks: networks, roots: roots, events: ev, logs: lm, secrets: sm, cgroups: cg,
		slots: resources.NewSemaphore(cfg.MaxConcurrent), executions: map[string]*Execution{}}
	switch logPolicy {
	case "drop_newest":
		m.logPolicy = logs.DropNewest
	case "terminate":
		m.logPolicy = logs.Terminate
	}
	return m, nil
}

// OnFinish registers a function called at the end of the executions. It must
// be called before the first Start.
func (m *Manager) OnFinish(f func(*controlpb.Execution)) { m.onFinish = f }

func (m *Manager) publish(e *Execution, event string, sev eventspb.Severity, payload map[string]interface{}) {
	m.events.Publish(events.Event{Type: event, ResourceType: events.ResourceExecution, ResourceID: e.ID,
		Owner: e.Owner, Severity: sev, SessionID: e.SessionID, WorkspaceID: e.WorkspaceID,
		ExecutionID: e.ID, Payload: payload})
}

// environment returns the environment of a process. The variables of the
// daemon are never inherited.
func (m *Manager) environment(req *controlpb.StartRequest, id string, ws *workspace.Workspace, secretsDir string, secretEnv map[string]string) (map[string]string, error) {
	env := map[string]string{
		"PATH": m.cfg.Path, "HOME": ws.RunAs().Home, "USER": ws.RunAs().Name, "LOGNAME": ws.RunAs().Name,
		"LANG": "C.UTF-8",
	}
	if s := ws.Isolation(); s != nil {
		maps.Copy(env, s.ProxyEnv())
	}
	if req.Tty {
		env["TERM"] = "xterm"
	}
	for k, v := range req.Env {
		if !secrets.ValidEnvName(k) || strings.ContainsRune(v, 0) {
			return nil, errs.Invalid("invalid variable %q", k)
		}
		env[k] = v
	}
	maps.Copy(env, secretEnv)
	env["PAWAANPU_EXECUTION_ID"] = id
	env["PAWAANPU_WORKSPACE_ID"] = ws.ID()
	env["PAWAANPU_SECRETS_DIR"] = secretsDir
	return env, nil
}

// lookPath searches the command on the PATH of the process. A path with a
// slash is relative to the working directory.
func lookPath(name, pathEnv string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	for _, d := range filepath.SplitList(pathEnv) {
		if !filepath.IsAbs(d) {
			continue
		}
		p := filepath.Join(d, name)
		if i, err := os.Stat(p); err == nil && i.Mode().IsRegular() && i.Mode()&0111 != 0 {
			return p, nil
		}
	}
	return "", errs.Invalid("command %q not found", name)
}

// Start creates an execution on the workspace.
func (m *Manager) Start(id *security.Identity, sessionID string, ws *workspace.Workspace, req *controlpb.StartRequest) (*Execution, error) {
	if len(req.Command) == 0 || req.Command[0] == "" {
		return nil, errs.Invalid("command not defined")
	}
	for _, a := range req.Command {
		if strings.ContainsRune(a, 0) {
			return nil, errs.Invalid("invalid argument")
		}
	}
	// The workspace could be created by the same client on a listener without
	// isolation, or before its configuration.
	profile := ""
	if s := ws.Isolation(); s != nil {
		profile = s.Profile
	}
	if !id.CanUse(profile) {
		return nil, errs.Precondition("the workspace %s doesn't have the isolation %s: create a new one", ws.ID(), id.Isolation)
	}
	dir, err := filesystem.Clean(req.WorkingDir)
	if err != nil {
		return nil, err
	}
	if info, err := ws.Root().Stat(dir); err != nil {
		return nil, errs.FromOS(err)
	} else if !info.IsDir() {
		return nil, errs.Invalid("the working directory %s is not a directory", dir)
	}
	limits := resources.Limits{Memory: uint64(m.cfg.MemoryLimit), CPUMillis: m.cfg.CPULimitMillis, Pids: m.cfg.PidsLimit}
	// The client can only reduce the limits of the configuration.
	lower := func(cur, v uint64) uint64 {
		if v != 0 && (cur == 0 || v < cur) {
			return v
		}
		return cur
	}
	limits.Memory = lower(limits.Memory, req.MemoryLimit)
	limits.CPUMillis = uint32(lower(uint64(limits.CPUMillis), uint64(req.CpuLimitMillis)))
	limits.Pids = uint32(lower(uint64(limits.Pids), uint64(req.PidsLimit)))
	if !limits.Empty() && m.cgroups == nil {
		return nil, errs.Precondition("the limits require execution.cgroup_parent")
	}

	e := &Execution{ID: security.NewID("exe"), WorkspaceID: ws.ID(), SessionID: sessionID, Owner: id.Name, runAs: ws.RunAs(),
		policy: req.SessionPolicy, state: running, done: make(chan struct{}), stdinSem: make(chan struct{}, 1)}
	if e.policy == controlpb.SessionPolicy_SESSION_POLICY_UNSPECIFIED {
		e.policy = ws.Info().SessionPolicy
	}
	e.envs = slices.Sorted(maps.Keys(req.Env))
	e.req = &controlpb.StartRequest{Name: req.Name, Command: req.Command, WorkingDir: dir, Tty: req.Tty,
		Secrets: req.Secrets, SessionPolicy: e.policy, LogLimitPolicy: req.LogLimitPolicy}

	if err := ws.Acquire(); err != nil {
		return nil, err
	}
	if !m.slots.TryAcquire() {
		ws.Release()
		return nil, errs.Exhausted("too many executions")
	}
	if ok, _ := m.owners.TryAdd(e.Owner, id.Limits.MaxExecutions, 0); !ok {
		m.slots.Release()
		ws.Release()
		return nil, errs.Identity("max_executions", id.Limits.MaxExecutions)
	}
	if err := m.start(id, e, ws, req, dir, limits); err != nil {
		m.secrets.Release(e.ID)
		m.logs.Remove(e.ID)
		if e.cgroup != nil {
			e.cgroup.Remove()
		}
		m.owners.Remove(e.Owner)
		m.slots.Release()
		ws.Release()
		return nil, errs.FromOS(err)
	}
	return e, nil
}

func (m *Manager) logLimitPolicy(req *controlpb.StartRequest) logs.Policy {
	switch req.LogLimitPolicy {
	case controlpb.LogLimitPolicy_LOG_LIMIT_POLICY_DROP_OLDEST:
		return logs.DropOldest
	case controlpb.LogLimitPolicy_LOG_LIMIT_POLICY_DROP_NEWEST:
		return logs.DropNewest
	case controlpb.LogLimitPolicy_LOG_LIMIT_POLICY_TERMINATE:
		return logs.Terminate
	}
	if req.Tty { // The clients of a terminal read the output from the log.
		return logs.DropOldest
	}
	return m.logPolicy
}

type output struct {
	file   *os.File
	stream eventspb.LogStream
}

func (m *Manager) start(id *security.Identity, e *Execution, ws *workspace.Workspace, req *controlpb.StartRequest,
	dir string, limits resources.Limits) error {
	policy := m.logLimitPolicy(req)
	var err error
	e.log, err = m.logs.Create(e.ID, policy, func() {
		m.publish(e, "execution.log_limit", eventspb.Severity_SEVERITY_WARNING, nil)
		if policy == logs.Terminate {
			go e.stop(controlpb.ExecutionState_EXECUTION_STATE_FAILED, "log limit reached", m.cfg.GracePeriod)
		}
	})
	if err != nil {
		return err
	}
	spec, visible := ws.Isolation(), ""
	sandbox := spec != nil && spec.Sandbox
	if sandbox {
		visible = isolation.SecretsDir
	}
	secretsDir, secretEnv, err := m.secrets.Prepare(id, e.ID, e.WorkspaceID, e.runAs, visible, req.Secrets)
	if err != nil {
		return err
	}
	env, err := m.environment(req, e.ID, ws, secretsDir, secretEnv)
	if err != nil {
		return err
	}
	command := ""
	if !sandbox { // Otherwise it's searched on the files of the workspace.
		if command, err = lookPath(req.Command[0], env["PATH"]); err != nil {
			return err
		}
	}
	// Dir is resolved by the child with the privileges of its user.
	cmd := &exec.Cmd{Path: command, Args: req.Command, Dir: filepath.Join(ws.DataPath(), dir),
		SysProcAttr: &syscall.SysProcAttr{Setsid: true, Credential: e.runAs.Credential()}}
	for _, k := range slices.Sorted(maps.Keys(env)) {
		cmd.Env = append(cmd.Env, k+"="+env[k])
	}

	var outputs []output
	var child, parent []*os.File
	closeAll := func(files []*os.File) {
		for _, f := range files {
			f.Close()
		}
	}
	started := false
	defer func() {
		closeAll(child)
		if !started {
			closeAll(parent)
		}
	}()

	if req.Tty {
		master, slave, err := pty.Open()
		if err != nil {
			return err
		}
		parent, child = append(parent, master), append(child, slave)
		size := &pty.Winsize{Rows: 24, Cols: 80}
		if s := req.TerminalSize; s != nil && s.Rows > 0 && s.Cols > 0 && s.Rows < 65536 && s.Cols < 65536 {
			size = &pty.Winsize{Rows: uint16(s.Rows), Cols: uint16(s.Cols)}
		}
		if err := pty.Setsize(master, size); err != nil {
			return err
		}
		if e.runAs.Switch {
			if err := slave.Chown(int(e.runAs.UID), int(e.runAs.GID)); err != nil {
				return err
			}
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
		cmd.SysProcAttr.Setctty = true
		e.stdin = master
		outputs = []output{{master, eventspb.LogStream_LOG_STREAM_TERMINAL}}
	} else {
		for _, o := range []struct {
			w      *io.Writer
			stream eventspb.LogStream
		}{{&cmd.Stdout, eventspb.LogStream_LOG_STREAM_STDOUT}, {&cmd.Stderr, eventspb.LogStream_LOG_STREAM_STDERR}} {
			r, w, err := os.Pipe()
			if err != nil {
				return err
			}
			parent, child = append(parent, r), append(child, w)
			*o.w = w
			outputs = append(outputs, output{r, o.stream})
		}
		if req.Stdin {
			r, w, err := os.Pipe()
			if err != nil {
				return err
			}
			parent, child = append(parent, w), append(child, r)
			cmd.Stdin = r
			e.stdin = w
		}
	}

	var wl resources.Limits
	if spec != nil {
		wl = resources.Limits{Memory: spec.Memory, CPUMillis: spec.CPUMillis, Pids: spec.Pids}
	}
	if m.cgroups == nil && wl != (resources.Limits{}) {
		return errs.Precondition("the limits of the workspace require execution.cgroup_parent")
	}
	if m.cgroups != nil {
		if sandbox && limits.Pids > 0 {
			limits.Pids += isolation.InitTasks
		}
		if e.cgroup, err = m.cgroups.Create(ws.ID(), wl, e.ID, limits); err != nil {
			return err
		}
		f, err := e.cgroup.Open()
		if err != nil {
			return err
		}
		defer f.Close()
		cmd.SysProcAttr.UseCgroupFD, cmd.SysProcAttr.CgroupFD = true, int(f.Fd())
	}

	if sandbox {
		netns, err := m.networks.Open(ws.ID(), spec)
		if err != nil {
			return errs.Precondition("%s", err)
		}
		if netns != nil {
			defer netns.Close()
		}
		qemu, err := spec.Qemu()
		if err != nil {
			return errs.Precondition("%s", err)
		}
		var root *os.File
		if spec.Rootfs != "" {
			if root, err = m.roots.Open(ws.ID(), spec, ws.RootfsPath()); err != nil {
				return errs.Precondition("%s", err)
			}
			defer root.Close()
		}
		if e.sandbox, err = isolation.Prepare(cmd, &isolation.Command{Spec: spec, Root: m.root, Workspace: ws.DataPath(),
			Tmp: ws.TmpPath(), Home: ws.HomePath(), Secrets: m.secrets.Path(e.ID), GID: e.runAs.GID, Groups: e.runAs.Groups,
			Args: req.Command, Env: cmd.Env, Dir: dir, TTY: req.Tty, Qemu: qemu}, netns, root); err != nil {
			return err
		}
		defer func() {
			if !started {
				e.sandbox.Close()
			}
		}()
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errs.Precondition("the runtime is stopping")
	}
	if err := cmd.Start(); err != nil {
		m.mu.Unlock()
		return errs.Invalid("error on start the command: %s", err)
	}
	e.mu.Lock()
	e.pid, e.started = cmd.Process.Pid, time.Now()
	e.mu.Unlock()
	m.executions[e.ID] = e
	m.mu.Unlock()
	if sandbox {
		if err := e.sandbox.Started(); err != nil {
			// The end of the init kills all its processes.
			e.kill()
			e.mu.Lock()
			_ = cmd.Wait()
			e.reaped = true
			e.mu.Unlock()
			m.mu.Lock()
			delete(m.executions, e.ID)
			m.mu.Unlock()
			close(e.done)
			return errs.Invalid("%s", err)
		}
	}
	started = true
	m.publish(e, "execution.started", eventspb.Severity_SEVERITY_INFO, map[string]interface{}{"name": req.Name})

	timeout := m.cfg.MaxDuration
	if t := req.Timeout.AsDuration(); t > 0 && (timeout == 0 || t < timeout) {
		timeout = t
	}
	go m.supervise(e, ws, cmd, outputs, timeout)
	return nil
}

func (m *Manager) supervise(e *Execution, ws *workspace.Workspace, cmd *exec.Cmd, outputs []output, timeout time.Duration) {
	var readers sync.WaitGroup
	for _, o := range outputs {
		readers.Go(func() {
			buf := make([]byte, 32*1024)
			for {
				n, err := o.file.Read(buf)
				if n > 0 {
					e.log.Write(o.stream, buf[:n])
				}
				if err != nil {
					return
				}
			}
		})
	}
	if timeout > 0 {
		t := time.AfterFunc(timeout, func() {
			e.stop(controlpb.ExecutionState_EXECUTION_STATE_TIMED_OUT, "timeout of "+timeout.String(), m.cfg.GracePeriod)
		})
		defer t.Stop()
	}

	// The process is not reaped yet, so its group can be killed without the
	// risk to signal another process with the same pid.
	for {
		var info unix.Siginfo
		if err := unix.Waitid(unix.P_PID, e.pid, &info, unix.WEXITED|unix.WNOWAIT, nil); !errors.Is(err, unix.EINTR) {
			break
		}
	}
	e.mu.Lock()
	_ = syscall.Kill(-e.pid, syscall.SIGKILL)
	werr := cmd.Wait()
	e.reaped = true
	if e.killTimer != nil {
		e.killTimer.Stop()
	}
	e.mu.Unlock()
	if e.cgroup != nil {
		_ = e.cgroup.Kill()
	}

	// A process that left the group could keep the pipes open.
	drained := make(chan struct{})
	go func() { readers.Wait(); close(drained) }()
	select {
	case <-drained:
	case <-time.After(drainTimeout):
	}
	for _, o := range outputs {
		if !e.req.Tty { // The PTY is closed with the stdin.
			o.file.Close()
		}
	}
	e.closeStdin()
	<-drained
	e.log.Finish()
	m.secrets.Release(e.ID)

	if e.cgroup != nil {
		oom, pids := e.cgroup.LimitEvents()
		for k, n := range map[string]uint64{"memory": oom, "pids": pids} {
			if n > 0 {
				m.publish(e, "execution.resource_limit", eventspb.Severity_SEVERITY_WARNING,
					map[string]interface{}{"resource": k, "count": n})
			}
		}
		e.cgroup.Remove()
	}

	e.mu.Lock()
	e.finished = time.Now()
	e.state = controlpb.ExecutionState_EXECUTION_STATE_EXITED
	if e.stopState != controlpb.ExecutionState_EXECUTION_STATE_UNSPECIFIED {
		e.state = e.stopState
	}
	st, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if e.sandbox != nil {
		if s, sok := e.sandbox.Status(); sok {
			st, werr = s, nil
		}
		e.sandbox.Close()
	}
	if ok && st.Signaled() {
		e.exitCode = 128 + int32(st.Signal())
		if e.message == "" {
			e.message = "killed by " + st.Signal().String()
		}
	} else {
		e.exitCode = int32(st.ExitStatus())
	}
	var ee *exec.ExitError
	if werr != nil && !errors.As(werr, &ee) && e.message == "" {
		e.message = werr.Error()
	}
	state, code := e.state, e.exitCode
	e.mu.Unlock()

	ws.Release()
	m.owners.Remove(e.Owner)
	m.slots.Release()
	sev := eventspb.Severity_SEVERITY_INFO
	if code != 0 {
		sev = eventspb.Severity_SEVERITY_WARNING
	}
	name := strings.ToLower(strings.TrimPrefix(state.String(), "EXECUTION_STATE_"))
	m.publish(e, "execution."+name, sev, map[string]interface{}{"exit_code": code})
	if m.onFinish != nil {
		m.onFinish(e.Proto())
	}
	close(e.done)
}

// Get returns an execution accessible by the identity.
func (m *Manager) Get(id *security.Identity, eid string) (*Execution, error) {
	m.mu.Lock()
	e := m.executions[eid]
	m.mu.Unlock()
	if e == nil || !id.CanAccess(e.Owner) {
		return nil, errs.NotFound("execution", eid)
	}
	return e, nil
}

func (m *Manager) all() []*Execution {
	m.mu.Lock()
	defer m.mu.Unlock()
	ans := []*Execution{}
	for _, e := range m.executions {
		ans = append(ans, e)
	}
	return ans
}

func (e *Execution) isRunning() bool {
	select {
	case <-e.done:
		return false
	default:
		return true
	}
}

// List returns the executions of the identity, sorted by id.
func (m *Manager) List(id *security.Identity, workspaceID string, runningOnly bool) []*controlpb.Execution {
	ans := []*controlpb.Execution{}
	for _, e := range m.all() {
		if !id.CanAccess(e.Owner) || (workspaceID != "" && e.WorkspaceID != workspaceID) ||
			(runningOnly && !e.isRunning()) {
			continue
		}
		ans = append(ans, e.Proto())
	}
	sort.Slice(ans, func(i, j int) bool { return ans[i].Id < ans[j].Id })
	return ans
}

// Cancel stops an execution. It doesn't wait for the end.
func (m *Manager) Cancel(id *security.Identity, eid string, grace *time.Duration) (*Execution, error) {
	e, err := m.Get(id, eid)
	if err != nil {
		return nil, err
	}
	g := m.cfg.GracePeriod
	if grace != nil {
		g = min(max(*grace, 0), time.Hour)
	}
	e.stop(controlpb.ExecutionState_EXECUTION_STATE_CANCELLED, "cancelled by the client", g)
	return e, nil
}

// Signal sends a signal to the process group.
func (m *Manager) Signal(id *security.Identity, eid string, sig int32) error {
	e, err := m.Get(id, eid)
	if err != nil {
		return err
	}
	if sig < 1 || sig > 64 {
		return errs.Invalid("invalid signal %d", sig)
	}
	return errs.FromOS(e.signal(syscall.Signal(sig)))
}

// Metadata returns the description of an execution.
func (m *Manager) Metadata(id *security.Identity, eid string) (*controlpb.GetExecutionMetadataResponse, error) {
	e, err := m.Get(id, eid)
	if err != nil {
		return nil, err
	}
	ans := &controlpb.GetExecutionMetadataResponse{Execution: e.Proto(), Command: e.req.Command,
		EnvNames: e.envs, WorkingDir: path.Clean(e.req.WorkingDir), Uid: e.runAs.UID, Gid: e.runAs.GID,
		SessionPolicy: e.policy, LogLimitPolicy: e.req.LogLimitPolicy, LogSize: e.log.Size()}
	for _, s := range e.req.Secrets {
		ans.SecretIds = append(ans.SecretIds, s.SecretId)
	}
	return ans, nil
}

// SessionEnded applies the policy of the executions of a session.
func (m *Manager) SessionEnded(sessionID string) {
	for _, e := range m.all() {
		if e.SessionID == sessionID && e.policy == controlpb.SessionPolicy_SESSION_POLICY_TERMINATE && e.isRunning() {
			e.stop(controlpb.ExecutionState_EXECUTION_STATE_CANCELLED, "session ended", m.cfg.GracePeriod)
		}
	}
}

// CancelOwners stops the executions of the owners selected by f, with any policy.
func (m *Manager) CancelOwners(f func(owner string) bool, reason string) (n uint32) {
	for _, e := range m.all() {
		if f(e.Owner) && e.isRunning() {
			e.stop(controlpb.ExecutionState_EXECUTION_STATE_CANCELLED, reason, 0)
			n++
		}
	}
	return
}

// CancelWorkspace stops the executions of a workspace and waits for them.
func (m *Manager) CancelWorkspace(ctx context.Context, workspaceID string) error {
	for _, e := range m.all() {
		if e.WorkspaceID != workspaceID {
			continue
		}
		e.stop(controlpb.ExecutionState_EXECUTION_STATE_CANCELLED, "workspace destroyed", 0)
		select {
		case <-e.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// Forget releases the resources of a workspace removed.
func (m *Manager) Forget(workspaceID string) { m.cgroups.Destroy(workspaceID) }

// Close releases the resources after the end of the executions.
func (m *Manager) Close() { m.cgroups.Close() }

// Usage returns the resources in use by the commands of a workspace.
func (m *Manager) Usage(workspaceID string) (memory, cpuMicros, pids uint64) {
	return m.cgroups.Usage(workspaceID)
}

// Running returns the number of the executions in progress.
func (m *Manager) Running() int { return m.slots.InUse() }

// Cleanup removes the old executions with their logs.
func (m *Manager) Cleanup() {
	for _, id := range m.logs.Expired() {
		m.mu.Lock()
		e := m.executions[id]
		if e != nil && !e.isRunning() {
			delete(m.executions, id)
		}
		m.mu.Unlock()
		if e == nil || !e.isRunning() {
			m.logs.Remove(id)
		}
	}
}

// Shutdown stops all the executions and refuses the new ones.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	all := m.all()
	for _, e := range all {
		e.stop(controlpb.ExecutionState_EXECUTION_STATE_CANCELLED, "runtime stopped", m.cfg.GracePeriod)
	}
	for _, e := range all {
		select {
		case <-e.done:
		case <-ctx.Done():
			e.kill()
			select {
			case <-e.done:
			case <-time.After(drainTimeout + time.Second):
				return fmt.Errorf("execution %s still running", e.ID)
			}
		}
	}
	return nil
}
