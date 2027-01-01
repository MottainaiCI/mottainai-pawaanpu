/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package gateway

import (
	"errors"
	"net/http"
	"syscall"
	"time"

	"context"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/permission"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
)

const (
	runtimePath   = prefix + "/runtimes/{runtime}"
	workspacePath = runtimePath + "/workspaces/{id}"
	filesPath     = workspacePath + "/files"
	executionPath = runtimePath + "/executions/{id}"
	transferPath  = runtimePath + "/transfers/{id}"
	secretPath    = runtimePath + "/secrets/{id}"
)

// routes is the API. Every route must be documented on openapi.yaml.
var routes = []route{
	{"GET " + prefix + "/runtimes", controlPlane, "", listRuntimes},
	{"GET " + runtimePath, controlPlane, "", getRuntime},
	{"PUT " + runtimePath + "/registration", controlPlane, "", register},
	{"DELETE " + runtimePath + "/registration", controlPlane, "", deregister},
	{"GET " + runtimePath + "/capabilities", controlPlane, permission.RuntimeRead, func(r *request) error {
		c, err := r.client.Runtime.Capabilities(r.Context())
		return answer(r, http.StatusOK, c, err)
	}},
	{"GET " + runtimePath + "/health", controlPlane, permission.RuntimeRead, func(r *request) error {
		h, err := r.client.Runtime.Health(r.Context())
		if err == nil {
			for _, l := range h.Listeners { // Internal addresses.
				l.Address = ""
			}
		}
		return answer(r, http.StatusOK, h, err)
	}},

	{"POST " + runtimePath + "/sessions", controlPlane, permission.RuntimeRead, func(r *request) error {
		s, err := r.client.Sessions.Get(r.Context())
		return answer(r, http.StatusCreated, s, err)
	}},
	{"DELETE " + runtimePath + "/sessions/{id}", controlPlane, permission.RuntimeRead, closeSession},

	{"GET " + runtimePath + "/isolation-profiles", controlPlane, permission.IsolationRead, func(r *request) error {
		l, err := r.client.Isolation.List(r.Context())
		if err != nil {
			return err
		}
		return list(r, "profiles", pawaanpu.Summaries(l))
	}},

	{"POST " + runtimePath + "/workspaces", controlPlane, permission.WorkspaceCreate, createWorkspace},
	{"GET " + runtimePath + "/workspaces", controlPlane, permission.WorkspaceRead, func(r *request) error {
		l, err := r.client.Workspaces.List(r.Context())
		if err != nil {
			return err
		}
		ans := []*controlpb.Workspace{}
		for _, w := range l {
			ans = append(ans, w.Workspace)
		}
		return list(r, "workspaces", ans)
	}},
	{"GET " + workspacePath, controlPlane, permission.WorkspaceRead, func(r *request) error {
		w, err := r.client.Workspaces.Get(r.Context(), r.PathValue("id"))
		if err != nil {
			return err
		}
		return r.json(http.StatusOK, w.Workspace)
	}},
	{"PATCH " + workspacePath, controlPlane, permission.WorkspaceUpdate, func(r *request) error {
		var req controlpb.UpdateWorkspaceRequest
		if err := r.body(&req, false); err != nil {
			return err
		}
		req.WorkspaceId = r.PathValue("id")
		w, err := r.client.Workspaces.Update(r.Context(), &req)
		if err != nil {
			return err
		}
		return r.json(http.StatusOK, w.Workspace)
	}},
	{"DELETE " + workspacePath, controlPlane, permission.WorkspaceDestroy, func(r *request) error {
		force, err := r.flag("force")
		if err != nil {
			return err
		}
		return done(r, r.client.Workspaces.Destroy(r.Context(), r.PathValue("id"), force))
	}},
	{"GET " + workspacePath + "/usage", controlPlane, permission.WorkspaceRead, func(r *request) error {
		u, err := r.client.Workspaces.Usage(r.Context(), r.PathValue("id"))
		return answer(r, http.StatusOK, u, err)
	}},

	{"GET " + filesPath, controlPlane, permission.FilesystemRead, func(r *request) error {
		l, err := r.client.Filesystem.List(r.Context(), r.PathValue("id"), r.path("path"))
		if err != nil {
			return err
		}
		return list(r, "entries", l)
	}},
	{"DELETE " + filesPath, controlPlane, permission.FilesystemWrite, func(r *request) error {
		recursive, err := r.flag("recursive")
		if err != nil {
			return err
		}
		if r.query("path") == "" {
			return integration.BadRequest("the parameter path is mandatory")
		}
		return done(r, r.client.Filesystem.Remove(r.Context(), r.PathValue("id"), r.query("path"), recursive))
	}},
	{"GET " + filesPath + "/stat", controlPlane, permission.FilesystemRead, func(r *request) error {
		i, err := r.client.Filesystem.Stat(r.Context(), r.PathValue("id"), r.path("path"))
		return answer(r, http.StatusOK, i, err)
	}},
	{"GET " + filesPath + "/checksum", controlPlane, permission.FilesystemRead, func(r *request) error {
		c, err := r.client.Filesystem.Checksum(r.Context(), r.PathValue("id"), r.path("path"))
		return answer(r, http.StatusOK, c, err)
	}},
	{"GET " + filesPath + "/search", controlPlane, permission.FilesystemRead, func(r *request) error {
		l, err := r.client.Filesystem.Search(r.Context(), r.PathValue("id"), r.path("path"), r.query("pattern"))
		if err != nil {
			return err
		}
		return list(r, "entries", l)
	}},
	{"POST " + filesPath + "/directories", controlPlane, permission.FilesystemWrite, func(r *request) error {
		var req controlpb.CreateDirectoryRequest
		if err := r.body(&req, false); err != nil {
			return err
		}
		return done(r, r.client.Filesystem.Mkdir(r.Context(), r.PathValue("id"), req.Path, req.Mode))
	}},
	{"POST " + filesPath + "/rename", controlPlane, permission.FilesystemWrite, func(r *request) error {
		var req controlpb.RenameRequest
		if err := r.body(&req, false); err != nil {
			return err
		}
		return done(r, r.client.Filesystem.Rename(r.Context(), r.PathValue("id"), req.Source, req.Destination))
	}},
	{"POST " + filesPath + "/chmod", controlPlane, permission.FilesystemWrite, func(r *request) error {
		var req controlpb.ChmodRequest
		if err := r.body(&req, false); err != nil {
			return err
		}
		return done(r, r.client.Filesystem.Chmod(r.Context(), r.PathValue("id"), req.Path, req.Mode))
	}},
	{"GET " + filesPath + "/content", dataPlane, permission.FilesystemRead, readFile},
	{"PUT " + filesPath + "/content", dataPlane, permission.FilesystemWrite, writeFile},

	{"POST " + runtimePath + "/executions", controlPlane, permission.ExecutionStart, startExecution},
	{"GET " + runtimePath + "/executions", controlPlane, permission.ExecutionRead, func(r *request) error {
		running, err := r.flag("running")
		if err != nil {
			return err
		}
		l, err := r.client.Execution.List(r.Context(), r.query("workspace_id"), running)
		if err != nil {
			return err
		}
		ans := []*controlpb.Execution{}
		for _, e := range l {
			ans = append(ans, e.Execution)
		}
		return list(r, "executions", ans)
	}},
	{"GET " + executionPath, controlPlane, permission.ExecutionRead, func(r *request) error {
		e, err := r.client.Execution.Status(r.Context(), r.PathValue("id"))
		if err != nil {
			return err
		}
		return r.json(http.StatusOK, e.Execution)
	}},
	{"DELETE " + executionPath, controlPlane, permission.ExecutionCancel, cancelExecution},
	{"POST " + executionPath + "/signal", controlPlane, permission.ExecutionSignal, func(r *request) error {
		var req controlpb.SignalRequest
		if err := r.body(&req, false); err != nil {
			return err
		}
		return done(r, r.client.Execution.Signal(r.Context(), r.PathValue("id"), syscall.Signal(req.Signal)))
	}},
	// It has a long duration, like the streams.
	{"GET " + executionPath + "/wait", eventsPlane, permission.ExecutionRead, waitExecution},
	{"GET " + executionPath + "/logs", eventsPlane, permission.ExecutionLogs, logs},
	{"GET " + executionPath + "/terminal", eventsPlane, permission.ExecutionAttach, terminal},

	{"POST " + runtimePath + "/transfers", controlPlane, "", createTransfer},
	{"GET " + runtimePath + "/transfers", controlPlane, "", listTransfers},
	{"GET " + transferPath, controlPlane, "", getTransfer},
	{"DELETE " + transferPath, controlPlane, "", cancelTransfer},
	{"PUT " + transferPath + "/content", dataPlane, "", uploadContent},
	{"GET " + transferPath + "/content", dataPlane, "", fetchContent},

	{"POST " + runtimePath + "/secrets", controlPlane, permission.SecretsInject, func(r *request) error {
		var req controlpb.InjectSecretRequest
		if err := r.body(&req, false); err != nil {
			// The error could contain a part of the value.
			var e *integration.HTTPError
			if errors.As(err, &e) && e.Status == http.StatusBadRequest {
				return integration.BadRequest("invalid body")
			}
			return err
		}
		opts := []pawaanpu.SecretOption{}
		if req.WorkspaceId != "" {
			opts = append(opts, pawaanpu.ForWorkspace(req.WorkspaceId))
		}
		if req.Replace {
			opts = append(opts, pawaanpu.Replacing())
		}
		s, err := r.client.Secrets.Inject(r.Context(), req.Name, req.Value, req.Ttl.AsDuration(), opts...)
		clear(req.Value)
		if err != nil {
			return err
		}
		r.name = s.ID
		if s.Replaced {
			return r.json(http.StatusOK, s.Secret)
		}
		return r.json(http.StatusCreated, s.Secret)
	}},
	{"GET " + runtimePath + "/secrets", controlPlane, permission.SecretsRead, func(r *request) error {
		l, err := r.client.Secrets.List(r.Context())
		if err != nil {
			return err
		}
		ans := []*controlpb.Secret{}
		for _, s := range l {
			ans = append(ans, s.Secret)
		}
		return list(r, "secrets", ans)
	}},
	{"GET " + secretPath, controlPlane, permission.SecretsRead, func(r *request) error {
		s, err := r.client.Secrets.Status(r.Context(), r.PathValue("id"))
		if err != nil {
			return err
		}
		return r.json(http.StatusOK, s.Secret)
	}},
	{"DELETE " + secretPath, controlPlane, permission.SecretsRevoke, func(r *request) error {
		return done(r, r.client.Secrets.Revoke(r.Context(), r.PathValue("id")))
	}},
	{"PUT " + secretPath + "/attachments/{execution}", controlPlane, permission.SecretsAttach, func(r *request) error {
		var req struct {
			File string `json:"file"`
		}
		if err := r.body(&req, true); err != nil {
			return err
		}
		p, err := r.client.Secrets.Attach(r.Context(), r.PathValue("id"), r.PathValue("execution"), req.File)
		if err != nil {
			return err
		}
		return r.json(http.StatusOK, map[string]string{"path": p})
	}},
	{"DELETE " + secretPath + "/attachments/{execution}", controlPlane, permission.SecretsAttach, func(r *request) error {
		return done(r, r.client.Secrets.Detach(r.Context(), r.PathValue("id"), r.PathValue("execution")))
	}},

	{"GET " + runtimePath + "/events", eventsPlane, permission.EventsSubscribe, events},
}

func answer(r *request, status int, v interface{}, err error) error {
	if err != nil {
		return err
	}
	return r.json(status, v)
}

func done(r *request, err error) error {
	if err != nil {
		return err
	}
	return r.noContent()
}

// path returns a path of the workspace, by default its root.
func (r *request) path(name string) string {
	if p := r.query(name); p != "" {
		return p
	}
	return "."
}

func (r *request) location(kind, id string) {
	r.name = id
	r.w.Header().Set("Location", prefix+"/runtimes/"+r.runtime+"/"+kind+"/"+id)
}

func listRuntimes(r *request) error {
	labels := map[string]string{}
	for k, v := range r.URL.Query() {
		if len(k) < 7 || k[:6] != "label." {
			return integration.BadRequest("invalid parameter %s: use label.<name>=<value>", k)
		}
		labels[k[6:]] = v[0]
	}
	return r.json(http.StatusOK, map[string]interface{}{"runtimes": r.s.backend.List(r.user, labels)})
}

func getRuntime(r *request) error {
	rt, p, err := r.s.backend.Runtime(r.user, r.runtime)
	if err != nil {
		return err
	}
	if !p.Has(permission.RuntimeRead) {
		return registry.ErrNotFound
	}
	return r.json(http.StatusOK, struct {
		*registry.Runtime
		Permissions []string `json:"permissions"`
	}{rt, p.Names()})
}

func (r *request) registrar() error {
	for _, x := range r.s.cfg.Registrars {
		if integration.Match(x.Users, r.user.Name) && integration.Match(x.Runtimes, r.runtime) {
			return nil
		}
	}
	return integration.ErrDenied
}

func register(r *request) error {
	if err := r.registrar(); err != nil {
		return err
	}
	var req registry.Registration
	if err := r.body(&req, false); err != nil {
		return err
	}
	rt, err := r.s.backend.Registry.Register(r.user.Name, registry.Runtime{ID: r.runtime, Labels: req.Labels, Endpoint: req.Endpoint},
		time.Duration(req.TTLSeconds)*time.Second)
	if errors.Is(err, registry.ErrOwner) {
		return err
	}
	if err != nil {
		return integration.BadRequest("%s", err)
	}
	return r.json(http.StatusOK, rt)
}

func deregister(r *request) error {
	if err := r.registrar(); err != nil {
		return err
	}
	return done(r, r.s.backend.Registry.Deregister(r.user.Name, r.runtime))
}

// closeSession closes the session of the user, shared by its requests.
func closeSession(r *request) error {
	if r.client.Session().Session.Id != r.PathValue("id") {
		return &integration.HTTPError{Status: http.StatusNotFound, Code: "NOT_FOUND", Message: "session not found"}
	}
	r.s.backend.Pool.DropUser(r.runtime, r.user.Name)
	return r.noContent()
}

func createWorkspace(r *request) error {
	var req controlpb.CreateWorkspaceRequest
	if err := r.body(&req, true); err != nil {
		return err
	}
	w, err := r.client.Workspaces.Create(r.Context(), pawaanpu.WorkspaceOptions{Name: req.Name, Labels: req.Labels,
		QuotaBytes: req.QuotaBytes, SessionPolicy: keep(req.SessionPolicy), Isolation: req.Isolation})
	if err != nil {
		return err
	}
	r.location("workspaces", w.ID)
	return r.json(http.StatusCreated, w.Workspace)
}

// keep changes the default: the sessions of the gateway are closed when the
// user is idle, and this must not stop the executions.
func keep(p controlpb.SessionPolicy) controlpb.SessionPolicy {
	if p == controlpb.SessionPolicy_SESSION_POLICY_UNSPECIFIED {
		return controlpb.SessionPolicy_SESSION_POLICY_KEEP
	}
	return p
}

func startExecution(r *request) error {
	var req controlpb.StartRequest
	if err := r.body(&req, false); err != nil {
		return err
	}
	o := pawaanpu.ExecutionOptions{WorkspaceID: req.WorkspaceId, Name: req.Name, Command: req.Command, Env: req.Env,
		WorkingDir: req.WorkingDir, Timeout: req.Timeout.AsDuration(), Stdin: req.Stdin, TTY: req.Tty,
		Rows: req.TerminalSize.GetRows(), Cols: req.TerminalSize.GetCols(), SessionPolicy: keep(req.SessionPolicy),
		LogLimitPolicy: req.LogLimitPolicy, MemoryLimit: req.MemoryLimit, CPULimitMillis: req.CpuLimitMillis,
		PidsLimit: req.PidsLimit, SecretEnv: map[string]string{}, SecretFiles: map[string]string{}}
	if len(req.Secrets) > 0 {
		_, p, err := r.s.backend.Runtime(r.user, r.runtime)
		if err != nil {
			return err
		}
		if !p.Has(permission.SecretsAttach) {
			return integration.ErrDenied
		}
	}
	for _, s := range req.Secrets {
		switch {
		case s.GetEnv() != "":
			o.SecretEnv[s.GetEnv()] = s.SecretId
		case s.GetFile() != "":
			o.SecretFiles[s.GetFile()] = s.SecretId
		default:
			return integration.BadRequest("secret without env or file")
		}
	}
	e, err := r.client.Execution.Start(r.Context(), o)
	if err != nil {
		return err
	}
	r.location("executions", e.ID)
	return r.json(http.StatusAccepted, e.Execution)
}

func cancelExecution(r *request) error {
	id, err := r.PathValue("id"), error(nil)
	if r.query("grace") == "" {
		err = r.client.Execution.Cancel(r.Context(), id)
	} else {
		var d time.Duration
		if d, err = r.duration("grace", 0, 10*time.Minute); err != nil {
			return err
		}
		err = r.client.Execution.CancelWithGrace(r.Context(), id, d)
	}
	if err != nil {
		return err
	}
	e, err := r.client.Execution.Status(r.Context(), id)
	if err != nil {
		return err
	}
	return r.json(http.StatusAccepted, e.Execution)
}

// waitExecution returns 200 if the execution is ended, otherwise 202.
func waitExecution(r *request) error {
	d, err := r.duration("timeout", 30*time.Second, 5*time.Minute)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), d)
	defer cancel()
	e, err := r.client.Execution.Wait(ctx, r.PathValue("id"))
	if err == nil {
		return r.json(http.StatusOK, e.Execution)
	}
	if !pawaanpu.IsDeadline(err) || r.Context().Err() != nil {
		return err
	}
	if e, err = r.client.Execution.Status(r.Context(), r.PathValue("id")); err != nil {
		return err
	}
	return r.json(http.StatusAccepted, e.Execution)
}
