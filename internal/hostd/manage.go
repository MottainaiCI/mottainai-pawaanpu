/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/hooks"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/session"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
)

const maxHooks = 8 // In execution at the same time.

// Actions are the operations on the guests, with the names of the options of
// Hooks.
var Actions = []string{"start", "stop", "reboot", "pause", "resume"}

// Destroy of the machines created from a flavor. It isn't included in *: the
// owners don't need it, for the machines of the others it must be explicit.
const Destroy = "destroy"

// ReadEvents permits to read all the events of the guests of a rule. Also this one
// must be explicit.
const ReadEvents = "events"

// drainActions are available also without the hooks. A drain with the reboot
// needs also the action reboot.
var drainActions = []string{"drain", "undrain"}

// Hooks are the scripts that control the guests: hostd doesn't know the
// hypervisor. An action without a script isn't available. They are executed
// with the id of the guest as argument.
type Hooks struct {
	Start   string        `yaml:"start"`
	Stop    string        `yaml:"stop"`
	Reboot  string        `yaml:"reboot"`
	Pause   string        `yaml:"pause"`
	Resume  string        `yaml:"resume"`
	Timeout time.Duration `yaml:"timeout"` // Default 2m.
}

func (h *Hooks) script(action string) string {
	return map[string]string{"start": h.Start, "stop": h.Stop, "reboot": h.Reboot, "pause": h.Pause, "resume": h.Resume}[action]
}

func (h *Hooks) available() (ans []string) {
	for _, a := range Actions {
		if h.script(a) != "" {
			ans = append(ans, a)
		}
	}
	return
}

func (h *Hooks) validate() error {
	if h.Timeout < 0 {
		return errors.New("hooks: invalid timeout")
	}
	if h.Timeout == 0 {
		h.Timeout = 2 * time.Minute
	}
	for _, a := range h.available() {
		f := h.script(a)
		if err := hooks.CheckShared(f); err != nil {
			return fmt.Errorf("hooks.%s: %w", a, err)
		}
	}
	return nil
}

// Manage is the listener for the management of the guests. The other listeners
// don't authenticate the clients, so it's separated and always with mTLS.
type Manage struct {
	Address  string `yaml:"address"` // Empty: disabled.
	Cert     string `yaml:"cert"`
	Key      string `yaml:"key"`
	ClientCA string `yaml:"client_ca"`
	// DelegationCA admits also the users certified by a remote MCP server,
	// with the prefix delegated:.
	DelegationCA string       `yaml:"delegation_ca"`
	Access       []ManageRule `yaml:"access"`
	// Limits of every user.
	Limits ManageLimits `yaml:"limits"`

	delegation []*x509.Certificate
}

// ManageRule permits the actions on the guests to the users (common names of
// the certificates). The first rule that matches user and guest is used.
type ManageRule struct {
	Users   []string `yaml:"users"`
	Guests  []string `yaml:"guests"`
	Actions []string `yaml:"actions"` // Empty: the guests are only visible.
	// Flavors that the users can create. All the rules of a user are used.
	Flavors []string `yaml:"flavors"`
	// Persistent are the flavors of the machines without expiration that the
	// users can create. The names of the users must be complete.
	Persistent []string `yaml:"persistent"`
}

func (m *Manage) validate(hooks *Hooks) error {
	if err := hooks.validate(); err != nil {
		return err
	}
	if m.Address == "" {
		if len(hooks.available()) > 0 {
			return errors.New("the hooks need manage.address")
		}
		return nil
	}
	if err := m.Limits.validate(); err != nil {
		return err
	}
	if len(m.Access) == 0 {
		return errors.New("manage.access is mandatory: without rules nobody can use it")
	}
	for i, r := range m.Access {
		if len(r.Users) == 0 || len(r.Guests)+len(r.Flavors)+len(r.Persistent) == 0 {
			return fmt.Errorf("manage.access[%d]: users, and guests, flavors or persistent, are mandatory", i)
		}
		for _, u := range r.Users {
			if len(r.Persistent) > 0 && (u == "" || strings.ContainsAny(u, `*?[\`)) {
				return fmt.Errorf("manage.access[%d]: with persistent the names of the users must be complete, not %q", i, u)
			}
		}
		for _, a := range r.Actions {
			if a != "*" && a != Destroy && a != ReadEvents && !slices.Contains(Actions, a) && !slices.Contains(drainActions, a) {
				return fmt.Errorf("manage.access[%d]: unknown action %q", i, a)
			}
		}
	}
	return nil
}

// allowed returns the actions of a user on a guest. If it isn't visible ok is
// false.
func (m *Manage) allowed(user, guest string) (actions []string, ok bool) {
	for _, r := range m.Access {
		if integration.Match(r.Users, user) && integration.Match(r.Guests, guest) {
			if slices.Contains(r.Actions, "*") {
				actions = slices.Concat(Actions, drainActions)
				for _, a := range []string{Destroy, ReadEvents} {
					if slices.Contains(r.Actions, a) {
						actions = append(actions, a)
					}
				}
				return actions, true
			}
			return r.Actions, true
		}
	}
	return nil, false
}

// auditor returns true if a user can read all the events of a guest.
func (m *Manage) auditor(user, guest string) bool {
	actions, _ := m.allowed(user, guest)
	return slices.Contains(actions, ReadEvents)
}

// supported returns the operations available on a guest.
func (h *Host) supported(g *guest) []string {
	switch {
	case g.machine == nil:
		return append(h.hooksOf(g).available(), drainActions...)
	case g.machine.persistent:
		return append([]string{"start", "stop", "reboot"}, drainActions...)
	}
	return drainActions
}

// control executes an action, or a drain with its options.
func (h *Host) control(ctx context.Context, user, id, action string, o host.DrainOptions) error {
	allowed, visible := h.cfg.Manage.allowed(user, id)
	h.mu.Lock()
	g := h.guests[id]
	var m *machine
	owned, shared := false, false
	if g != nil && g.machine != nil {
		m = g.machine
		owned, shared = m.owner == user, m.member(user)
	}
	h.mu.Unlock()
	permitted := func(a string) bool { return owned || slices.Contains(allowed, a) }
	switch {
	case g == nil || !visible && !owned && !shared:
		return &apiError{http.StatusNotFound, "NOT_FOUND", "guest " + id + " not found"}
	case !slices.Contains(Actions, action) && !slices.Contains(drainActions, action):
		return &apiError{http.StatusNotFound, "NOT_FOUND", "unknown action"}
	case !permitted(action) || action == "drain" && o.Reboot && !permitted("reboot"):
		if action == "drain" && permitted(action) {
			action = "reboot"
		}
		return &apiError{http.StatusForbidden, "PERMISSION_DENIED", action + " of " + id + " not permitted"}
	case action == "drain":
		return h.drainGuest(user, id, o)
	case action == "undrain":
		return h.undrainGuest(user, id)
	case m != nil:
		return h.powerVM(id, action, user, "")
	}
	event := map[string]string{"start": host.VMStarted, "stop": host.VMStopped, "reboot": host.VMRebooting, "pause": host.VMPaused, "resume": host.VMResumed}[action]
	if err := h.hook(ctx, id, action, user); err != nil {
		return err
	}
	h.emit(g, host.Event{Type: event, Actor: user})
	return nil
}

type apiError struct {
	status        int
	Code, Message string
}

func (e *apiError) Error() string { return e.Message }

// Run executes the hook of an action and waits for its end.
func (h *Host) hook(ctx context.Context, id, action, user string) error {
	h.mu.Lock()
	g := h.guests[id]
	switch {
	case g == nil:
		h.mu.Unlock()
		return &apiError{http.StatusNotFound, "NOT_FOUND", "guest " + id + " not found"}
	case g.machine != nil:
		h.mu.Unlock()
		return &apiError{http.StatusNotImplemented, "NOT_AVAILABLE", "the hooks aren't available for the machines created from a flavor"}
	case h.hooksOf(g).script(action) == "":
		h.mu.Unlock()
		return &apiError{http.StatusNotImplemented, "NOT_AVAILABLE", "the host doesn't define the hook " + action}
	case h.busy[id] == "" && len(h.busy) >= maxHooks:
		h.mu.Unlock()
		return &apiError{http.StatusServiceUnavailable, "UNAVAILABLE", "too many operations in progress"}
	}
	release, err := h.reserve(id, action)
	guest, src, scripts, name := g.Guest, g.source, h.hooksOf(g), ""
	h.mu.Unlock()
	if err != nil {
		return err
	}
	defer func() {
		release()
		// The new state is visible without waiting for the next interval.
		if src != nil {
			signal(src.refresh)
		} else {
			signal(h.refresh)
		}
	}()
	if src != nil {
		name = src.Name
	}

	// An operation interrupted halfway would leave the guest in an unknown
	// state: it doesn't depend on the connection of the client.
	labels, _ := json.Marshal(guest.Labels)
	env := append(os.Environ(), "PAWAANPU_CONFIG="+h.cfg.file, "PAWAANPU_ACTION="+action, "PAWAANPU_GUEST="+id, "PAWAANPU_USER="+user,
		"PAWAANPU_GUEST_STATE="+guest.State, "PAWAANPU_GUEST_LABELS="+string(labels), "PAWAANPU_GUEST_SOURCE="+name)
	if guest.Endpoint.CID != 0 {
		env = append(env, fmt.Sprintf("PAWAANPU_GUEST_CID=%d", guest.Endpoint.CID))
	}
	out, err := hooks.Run(context.WithoutCancel(ctx), scripts.Timeout, env, scripts.script(action), id)
	if err == nil {
		return nil
	}
	h.log.Error("hook failed", "guest", id, "action", action, "error", err, "output", out)
	// The output could contain details of the host.
	return &apiError{http.StatusBadGateway, "HOOK_FAILED", action + " of " + id + " failed: " + err.Error()}
}

func (h *Host) manageHandler() http.Handler {
	write := func(w http.ResponseWriter, status int, v interface{}) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(w http.ResponseWriter, err error) *apiError {
		var e *apiError
		if !errors.As(err, &e) {
			h.log.Error("management request failed", "error", err)
			e = &apiError{http.StatusInternalServerError, "INTERNAL", "internal error"}
		}
		write(w, e.status, map[string]interface{}{"error": map[string]string{"code": e.Code, "message": e.Message}})
		return e
	}
	mux := http.NewServeMux()
	// operation executes a request with the audit of its result.
	operation := func(action string, f func(r *http.Request, name string) (guest string, status int, ans interface{}, err error), details ...interface{}) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			start, name, action := time.Now(), h.user(r), action
			if action == "" {
				action = r.PathValue("action")
			}
			id, status, ans, err := f(r, name)
			code := ""
			if err != nil {
				e := fail(w, err)
				status, code = e.status, e.Code
				h.refused(name, id, action, e)
			} else {
				write(w, status, ans)
			}
			h.log.Info("guest action", append([]interface{}{"audit", true, "user", name, "address", r.RemoteAddr, "guest", id, "action", action,
				"status", status, "error_code", code, "duration_ms", time.Since(start).Milliseconds()}, details...)...)
		}
	}
	body := func(r *http.Request, dst interface{}) error {
		d := json.NewDecoder(r.Body) // Already limited.
		d.DisallowUnknownFields()
		if err := d.Decode(dst); err != nil {
			return &apiError{http.StatusBadRequest, "INVALID_ARGUMENT", "invalid request: " + err.Error()}
		}
		return nil
	}
	describe := func(r *http.Request, name, id string) (*host.Guest, error) {
		g, ok, err := h.describe(name, id, r.TLS.PeerCertificates[0].PublicKey)
		if err == nil && !ok {
			err = &apiError{http.StatusNotFound, "NOT_FOUND", "guest " + id + " not found"}
		}
		return g, err
	}
	mux.HandleFunc("GET /v1/flavors", func(w http.ResponseWriter, r *http.Request) {
		write(w, http.StatusOK, map[string]interface{}{"flavors": h.flavors(h.user(r))})
	})
	mux.HandleFunc("GET /v1/guests", func(w http.ResponseWriter, r *http.Request) {
		ans := []*host.Guest{}
		h.readSystems(r.Context(), h.user(r))
		guests, _ := h.State()
		for _, g := range guests {
			if m, ok, _ := h.describe(h.user(r), g.ID, nil); ok {
				ans = append(ans, m)
			}
		}
		write(w, http.StatusOK, map[string]interface{}{"guests": ans})
	})
	mux.HandleFunc("GET /v1/guests/{id}", func(w http.ResponseWriter, r *http.Request) {
		name, id := h.user(r), r.PathValue("id")
		g, err := describe(r, name, id)
		if n, _ := strconv.Atoi(r.URL.Query().Get("wait_seconds")); err == nil && n > 0 && (g.State == host.Creating || g.State == host.Starting) {
			h.waitVM(r.Context(), id, time.Duration(min(n, 3600))*time.Second)
			g, err = describe(r, name, id)
		}
		if err != nil {
			fail(w, err)
			return
		}
		write(w, http.StatusOK, g)
	})
	mux.HandleFunc("POST /v1/guests", operation("create", func(r *http.Request, name string) (string, int, interface{}, error) {
		var req host.Create
		if err := h.vmsEnabled(); err != nil {
			return "", 0, nil, err
		}
		if err := body(r, &req); err != nil {
			return "", 0, nil, err
		}
		id, err := h.createVM(name, req)
		if err != nil {
			return "", 0, nil, err
		}
		g, err := describe(r, name, id)
		return id, http.StatusAccepted, g, err
	}))
	mux.HandleFunc("POST /v1/guests/{id}/renew", operation("renew", func(r *http.Request, name string) (string, int, interface{}, error) {
		id := r.PathValue("id")
		var req struct {
			TTLSeconds uint32 `json:"ttl_seconds"`
		}
		err := body(r, &req)
		if err == nil {
			err = h.renewVM(name, id, req.TTLSeconds)
		}
		if err != nil {
			return id, 0, nil, err
		}
		g, err := describe(r, name, id)
		return id, http.StatusOK, g, err
	}))
	mux.HandleFunc("PUT /v1/guests/{id}/members/{user}", func(w http.ResponseWriter, r *http.Request) {
		member := r.PathValue("user")
		operation("share", func(r *http.Request, name string) (string, int, interface{}, error) {
			id := r.PathValue("id")
			return id, http.StatusOK, map[string]string{"id": id, "user": member}, h.shareVM(name, id, member)
		}, "member", member)(w, r)
	})
	mux.HandleFunc("DELETE /v1/guests/{id}/members/{user}", func(w http.ResponseWriter, r *http.Request) {
		member := r.PathValue("user")
		operation("unshare", func(r *http.Request, name string) (string, int, interface{}, error) {
			id, status := r.PathValue("id"), http.StatusOK
			ans, err := h.unshareVM(name, id, member)
			if err == nil && ans.State == host.RevocationPending {
				status = http.StatusAccepted // The user is removed, but the machine doesn't know it.
			}
			return id, status, ans, err
		}, "member", member)(w, r)
	})
	mux.HandleFunc("DELETE /v1/guests/{id}", operation(Destroy, func(r *http.Request, name string) (string, int, interface{}, error) {
		id := r.PathValue("id")
		return id, http.StatusOK, map[string]string{"id": id}, h.destroyVM(name, id)
	}))
	mux.HandleFunc("POST /v1/guests/{id}/drain", operation("drain", func(r *http.Request, name string) (string, int, interface{}, error) {
		id := r.PathValue("id")
		var o host.DrainOptions
		err := body(r, &o)
		if err == nil {
			err = h.control(r.Context(), name, id, "drain", o)
		}
		if err != nil {
			return id, 0, nil, err
		}
		g, err := describe(r, name, id)
		return id, http.StatusOK, g, err
	}))
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		name, q := h.user(r), r.URL.Query()
		n, _ := strconv.Atoi(q.Get("wait_seconds"))
		wait := time.After(min(time.Duration(max(n, 0))*time.Second, host.MaxWait))
		for after := q.Get("after"); ; {
			ans, notify, err := h.readEvents(name, after)
			if err != nil {
				fail(w, err)
				return
			}
			if len(ans.Events) > 0 || ans.Gap != nil || n <= 0 {
				write(w, http.StatusOK, ans)
				return
			}
			after = ans.Cursor
			select {
			case <-notify:
				continue
			case <-wait:
			case <-h.polls.Done():
			case <-r.Context().Done():
				return
			}
			write(w, http.StatusOK, ans)
			return
		}
	})
	mux.HandleFunc("POST /v1/guests/{id}/{action}", operation("", func(r *http.Request, name string) (string, int, interface{}, error) {
		id, action, start := r.PathValue("id"), r.PathValue("action"), time.Now()
		err := h.control(r.Context(), name, id, action, host.DrainOptions{})
		return id, http.StatusOK, map[string]interface{}{"id": id, "action": action, "duration_ms": time.Since(start).Milliseconds()}, err
	}))
	limits := newLimiter(h.cfg.Manage.Limits)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := h.user(r)
		if name == "" {
			discard(w, r)
			fail(w, &apiError{http.StatusUnauthorized, "UNAUTHENTICATED", "certificate without a name, or expired"})
			return
		}
		release, report, err := limits.acquire(name, waits(r))
		if err != nil {
			// Without an event: a user could replace all the others.
			if report {
				h.log.Warn("requests refused", "audit", true, "user", name, "address", r.RemoteAddr, "reason", err.Error())
			}
			discard(w, r)
			w.Header().Set("Retry-After", "1")
			fail(w, err)
			return
		}
		defer release()
		if err := limits.receive(w, r); err != nil {
			fail(w, err)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// user returns the name of the certificate, already verified by the server.
// The prefix of the delegated users depends only on the CA.
func (h *Host) user(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return ""
	}
	leaf := r.TLS.VerifiedChains[0][0]
	if !time.Now().Before(leaf.NotAfter) { // On a connection still open.
		return ""
	}
	name := leaf.Subject.CommonName
	for _, c := range r.TLS.VerifiedChains {
		for _, ca := range h.cfg.Manage.delegation {
			if slices.ContainsFunc(c[1:], ca.Equal) {
				if name == "" {
					return ""
				}
				return security.DelegatedPrefix + name
			}
		}
	}
	if strings.HasPrefix(name, security.DelegatedPrefix) {
		return ""
	}
	return name
}

// ports returns those of the listeners for the clients.
func (h *Host) ports() host.Ports {
	return host.Ports{Control: h.public.Port(session.ControlPlane), Data: h.public.Port(session.DataPlane), Events: h.public.Port(session.EventsPlane)}
}

// StartManage opens the listener of the management, if it's configured. The
// function returned waits for the operations in progress.
func (h *Host) StartManage() (addr string, stop func(), err error) {
	m := &h.cfg.Manage
	if m.Address == "" {
		return "", func() {}, nil
	}
	if m.DelegationCA != "" {
		if m.delegation, err = pki.LoadCertificates(m.DelegationCA); err != nil {
			return "", nil, fmt.Errorf("manage: %w", err)
		}
	}
	c, err := pki.ServerTLS(m.Cert, m.Key, m.ClientCA, m.delegation...)
	if err != nil {
		return "", nil, fmt.Errorf("manage: %w", err)
	}
	l, err := net.Listen("tcp", m.Address)
	if err != nil {
		return "", nil, fmt.Errorf("manage: %w", err)
	}
	s := &http.Server{Handler: h.manageHandler(), TLSConfig: c, ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout: time.Minute, MaxHeaderBytes: 16 * 1024, ErrorLog: slog.NewLogLogger(h.log.Handler(), slog.LevelDebug)}
	go s.ServeTLS(l, "", "")
	watch, stopWatch := context.WithCancel(context.Background())
	security.WatchCertificate(watch, m.Cert, c, func(m string) { h.log.Warn(m) })
	h.log.Info("management started", "address", l.Addr().String(), "actions", append([]string{}, h.cfg.Hooks.available()...), "flavors", append([]string{}, slices.Sorted(maps.Keys(h.cfg.Flavors))...))
	return l.Addr().String(), func() {
		stopWatch()
		h.endPolls()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = s.Shutdown(ctx)
	}, nil
}
