/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package tui

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Row is an object of a resource.
type Row struct {
	ID    string
	Cells []string
	Raw   any
}

// Action is a verb on the selected row.
type Action struct {
	Key, Name string
	// Mutating actions are disabled in read-only mode.
	Mutating bool
	// Confirm asks before the execution.
	Confirm bool
	// Allowed returns false if the action isn't available for the row.
	Allowed func(r Row) bool
	// Run executes the action and returns the message to show.
	Run func(e *Env, r Row) (string, error)
	// Command, in place of Run, suspends the UI during a command.
	Command func(e *Env, r Row) (*exec.Cmd, error)
}

// Resource is a type of object, shown in a table.
type Resource struct {
	Name    string
	Aliases []string
	Short   string
	Columns []string
	// Optional is the number of the last columns omitted in a narrow terminal,
	// from the last one, before cutting the others.
	Optional int
	// Arg describes the argument of the command.
	Arg string
	// List returns the rows.
	List func(e *Env, arg string) ([]Row, error)
	// Describe returns the object to show, by default that of the row.
	Describe func(e *Env, r Row) (any, error)
	// Open is executed by enter, by default describe.
	Open    func(a *App, r Row) cmd
	Actions []Action
}

// resources are in the order of the help.
var resources []*Resource

func init() {
	resources = []*Resource{profilesResource(), guestsResource(), workspacesResource(), executionsResource()}
}

func findResource(name string) *Resource {
	for _, r := range resources {
		if r.Name == name || slices.Contains(r.Aliases, name) {
			return r
		}
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func since(t *timestamppb.Timestamp) string {
	if t == nil {
		return "-"
	}
	return age(time.Since(t.AsTime()))
}

func profilesResource() *Resource {
	return &Resource{Name: "profiles", Aliases: []string{"profile", "pr", "contexts", "context", "ctx"},
		Short: "Saved connections", Arg: "[name]", Columns: []string{"NAME", "ENDPOINT", "HOST", "GUEST", "CERTIFICATE"},
		List: func(e *Env, _ string) ([]Row, error) {
			l, err := e.Backend.Profiles()
			if err != nil {
				return nil, err
			}
			var ans []Row
			for _, p := range l {
				ans = append(ans, Row{ID: p.Name, Raw: p,
					Cells: []string{p.Name, orDash(p.Endpoint), orDash(p.Host), orDash(p.Guest), orDash(p.Cert)}})
			}
			return ans, nil
		},
		Open: func(a *App, r Row) cmd { return a.openProfile(r.Raw.(Profile)) },
	}
}

func guestAllowed(action string) func(Row) bool {
	return func(r Row) bool { return slices.Contains(r.Raw.(host.Guest).Actions, action) }
}

func guestsResource() *Resource {
	action := func(key, name string, confirm bool, f func(e *Env, h *host.Client, id string) error) Action {
		return Action{Key: key, Name: name, Mutating: true, Confirm: confirm, Allowed: guestAllowed(name),
			Run: func(e *Env, r Row) (string, error) {
				h, err := e.host()
				if err != nil {
					return "", err
				}
				return name + " of " + r.ID + " requested", f(e, h, r.ID)
			}}
	}
	hook := func(key, name string, confirm bool) Action {
		return action(key, name, confirm, func(_ *Env, h *host.Client, id string) error {
			ctx, cancel := callContext()
			defer cancel()
			return h.Action(ctx, id, name)
		})
	}
	return &Resource{Name: "guests", Aliases: []string{"guest", "g", "vm"},
		Short: "Guests of the host of the profile", Columns: []string{"ID", "STATE", "HEALTH", "FLAVOR", "OWNER", "EXPIRES", "ADDRESSES", "CPU", "DISK", "ACTIONS", "SOURCE"}, Optional: 5,
		List: func(e *Env, _ string) ([]Row, error) {
			h, err := e.host()
			if err != nil {
				return nil, err
			}
			ctx, cancel := callContext()
			defer cancel()
			l, err := h.List(ctx)
			if err != nil {
				return nil, err
			}
			var ans []Row
			for _, g := range l {
				expires, health := "-", "unhealthy"
				if g.Persistent {
					expires = "never"
				}
				if g.ExpiresAt != nil {
					expires = "in " + age(time.Until(*g.ExpiresAt))
				}
				if g.Healthy {
					health = "healthy"
				}
				ans = append(ans, Row{ID: g.ID, Raw: g, Cells: []string{g.ID, orDash(g.State), health, orDash(g.Flavor),
					orDash(g.Owner), expires, orDash(strings.Join(g.System.Addresses(), ",")), orDash(g.System.CPU()), orDash(g.System.Disk()), orDash(strings.Join(g.Actions, ",")), orDash(g.Source)}})
			}
			return ans, nil
		},
		Describe: func(e *Env, r Row) (any, error) {
			h, err := e.host()
			if err != nil {
				return nil, err
			}
			ctx, cancel := callContext()
			defer cancel()
			g, err := h.Get(ctx, r.ID, 0)
			if err != nil {
				return nil, err
			}
			g.Access = nil // Certificates.
			return g, nil
		},
		Open: func(a *App, r Row) cmd { return a.openGuest(r.ID) },
		Actions: []Action{
			{Key: "s", Name: "shell", Mutating: true, Command: func(e *Env, r Row) (*exec.Cmd, error) {
				if _, err := e.host(); err != nil {
					return nil, err
				}
				// The command would wait for a guest that is starting.
				if s := r.Raw.(host.Guest).State; s != "" && s != host.Running && s != host.Drain && s != host.DrainReboot {
					return nil, fmt.Errorf("the guest %s is in the state %s", r.ID, s)
				}
				return e.Backend.Command(*e.Profile, r.ID, "shell"), nil
			}},
			hook("t", "start", false), hook("o", "stop", true), hook("b", "reboot", true),
			action("n", "drain", true, func(_ *Env, h *host.Client, id string) error {
				ctx, cancel := callContext()
				defer cancel()
				_, err := h.Drain(ctx, id, host.DrainOptions{})
				return err
			}),
			hook("u", "undrain", false),
			action("w", "renew", false, func(_ *Env, h *host.Client, id string) error {
				ctx, cancel := callContext()
				defer cancel()
				_, err := h.Renew(ctx, id, 0)
				return err
			}),
			action("ctrl+d", "destroy", true, func(_ *Env, h *host.Client, id string) error {
				ctx, cancel := callContext()
				defer cancel()
				return h.Destroy(ctx, id)
			}),
		},
	}
}

func labels(m map[string]string) string {
	var l []string
	for k, v := range m {
		l = append(l, k+"="+v)
	}
	slices.Sort(l)
	return strings.Join(l, ",")
}

func workspacesResource() *Resource {
	return &Resource{Name: "workspaces", Aliases: []string{"workspace", "ws"},
		Short: "Workspaces of the runtime", Columns: []string{"ID", "NAME", "OWNER", "ISOLATION", "LABELS", "AGE"},
		List: func(e *Env, _ string) ([]Row, error) {
			c, err := e.runtime()
			if err != nil {
				return nil, err
			}
			ctx, cancel := callContext()
			defer cancel()
			l, err := c.Workspaces.List(ctx)
			if err != nil {
				return nil, err
			}
			var ans []Row
			for _, w := range l {
				ans = append(ans, Row{ID: w.ID, Raw: w.Workspace, Cells: []string{w.ID, orDash(w.Name), orDash(w.Owner),
					orDash(w.GetIsolation().GetProfile()), orDash(labels(w.Labels)), since(w.CreatedAt)}})
			}
			return ans, nil
		},
		Open: func(a *App, r Row) cmd { return a.push(newListView(findResource("executions"), r.ID)) },
		Actions: []Action{
			{Key: "s", Name: "shell", Mutating: true, Command: func(e *Env, r Row) (*exec.Cmd, error) {
				if _, err := e.runtime(); err != nil {
					return nil, err
				}
				return e.Backend.Command(*e.Profile, e.Guest, "shell", r.ID), nil
			}},
			// Without force: a workspace in use isn't removed.
			{Key: "ctrl+d", Name: "remove", Mutating: true, Confirm: true, Run: func(e *Env, r Row) (string, error) {
				c, err := e.runtime()
				if err != nil {
					return "", err
				}
				ctx, cancel := callContext()
				defer cancel()
				return "workspace " + r.ID + " removed", c.Workspaces.Destroy(ctx, r.ID, false)
			}},
		},
	}
}

func executionState(x *pawaanpu.Execution) string {
	switch x.State {
	case controlpb.ExecutionState_EXECUTION_STATE_EXITED:
		return fmt.Sprintf("exited %d", x.ExitCode)
	case controlpb.ExecutionState_EXECUTION_STATE_TIMED_OUT:
		return "timed out"
	}
	return strings.ToLower(strings.TrimPrefix(x.State.String(), "EXECUTION_STATE_"))
}

func executionRunning(r Row) bool {
	return r.Raw.(*controlpb.Execution).State == controlpb.ExecutionState_EXECUTION_STATE_RUNNING
}

func executionsResource() *Resource {
	return &Resource{Name: "executions", Aliases: []string{"execution", "ex", "ps"}, Arg: "[workspace|running]",
		Short: "Executions of the runtime", Columns: []string{"ID", "NAME", "STATE", "WORKSPACE", "STARTED", "DURATION"},
		List: func(e *Env, arg string) ([]Row, error) {
			c, err := e.runtime()
			if err != nil {
				return nil, err
			}
			ctx, cancel := callContext()
			defer cancel()
			ws, running := arg, false
			if arg == "running" {
				ws, running = "", true
			}
			l, err := c.Execution.List(ctx, ws, running)
			if err != nil {
				return nil, err
			}
			// The last started is the first.
			slices.SortStableFunc(l, func(a, b *pawaanpu.Execution) int {
				return b.StartedAt.AsTime().Compare(a.StartedAt.AsTime())
			})
			var ans []Row
			for _, x := range l {
				duration := "-"
				if x.StartedAt != nil {
					end := time.Now()
					if x.FinishedAt != nil {
						end = x.FinishedAt.AsTime()
					}
					duration = age(end.Sub(x.StartedAt.AsTime()))
				}
				ans = append(ans, Row{ID: x.ID, Raw: x.Execution, Cells: []string{x.ID, orDash(x.Name), executionState(x),
					x.WorkspaceId, since(x.StartedAt), duration}})
			}
			return ans, nil
		},
		Describe: func(e *Env, r Row) (any, error) {
			c, err := e.runtime()
			if err != nil {
				return nil, err
			}
			ctx, cancel := callContext()
			defer cancel()
			return c.Execution.Metadata(ctx, r.ID)
		},
		Open: func(a *App, r Row) cmd { return a.push(newLogView(r.ID)) },
		Actions: []Action{
			{Key: "a", Name: "attach", Mutating: true, Allowed: executionRunning, Command: func(e *Env, r Row) (*exec.Cmd, error) {
				if _, err := e.runtime(); err != nil {
					return nil, err
				}
				return e.Backend.Command(*e.Profile, e.Guest, "attach", r.ID), nil
			}},
			{Key: "x", Name: "cancel", Mutating: true, Confirm: true, Allowed: executionRunning, Run: func(e *Env, r Row) (string, error) {
				c, err := e.runtime()
				if err != nil {
					return "", err
				}
				ctx, cancel := callContext()
				defer cancel()
				return "execution " + r.ID + " cancelled", c.Execution.Cancel(ctx, r.ID)
			}},
		},
	}
}

// document converts an object for the view describe.
func document(v any) (any, error) {
	var data []byte
	var err error
	if m, ok := v.(proto.Message); ok {
		data, err = protojson.Marshal(m)
	} else {
		data, err = json.Marshal(v)
	}
	if err != nil {
		return nil, err
	}
	var ans any
	return ans, json.Unmarshal(data, &ans)
}
