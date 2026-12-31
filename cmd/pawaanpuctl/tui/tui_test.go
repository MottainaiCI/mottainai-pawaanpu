/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package tui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// backend has a real runtime, also for the running guest of a fake host.
type backend struct {
	r        *Runtime
	host     *httptest.Server
	profiles []Profile

	mu       sync.Mutex
	requests []string
	commands [][]string
}

func (b *backend) Profiles() ([]Profile, error) { return b.profiles, nil }
func (b *backend) Host(p Profile) (*host.Client, error) {
	return host.New(strings.Replace(p.Host, "127.0.0.1", "localhost", 1), hostTLS(b.host))
}
func (b *backend) dial(ctx context.Context) (*pawaanpu.Client, error) {
	e, _, err := pawaanpu.ParseEndpoint("unix:"+b.r.Dir+"/run", "")
	if err != nil {
		return nil, err
	}
	return pawaanpu.Dial(ctx, e, pawaanpu.Options{})
}
func (b *backend) Dial(ctx context.Context, p Profile) (*pawaanpu.Client, error) {
	if p.Name == "broken" {
		return nil, errors.New("unreachable\x1b[2J runtime")
	}
	return b.dial(ctx)
}
func (b *backend) DialGuest(ctx context.Context, _ *host.Client, g *host.Guest) (*pawaanpu.Client, error) {
	if g.Access == nil {
		return nil, errors.New("no access")
	}
	return b.dial(ctx)
}
func (b *backend) Command(p Profile, guest string, args ...string) *exec.Cmd {
	b.commands = append(b.commands, append([]string{p.Name, guest}, args...))
	return exec.Command("true")
}

func (b *backend) handle(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	b.requests = append(b.requests, r.Method+" "+r.URL.Path)
	b.mu.Unlock()
	up := host.Guest{ID: "up", State: host.Running, Healthy: true, Actions: []string{"destroy", "drain"}}
	down := host.Guest{ID: "down", State: host.Stopped, Actions: []string{"start"}}
	var ans any = map[string]any{"guests": []host.Guest{down, up}}
	switch r.URL.Path {
	case "/v1/guests/up":
		up.Access = &host.Access{CA: "PRIVATE"}
		ans = up
	case "/v1/guests/down":
		ans = down
	}
	_ = json.NewEncoder(w).Encode(ans)
}

func (b *backend) requested(s string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Contains(b.requests, s)
}

// ui executes the program without a terminal.
type ui struct {
	t    *testing.T
	a    *App
	b    *backend
	msgs chan tea.Msg
}

func (u *ui) run(c tea.Cmd) {
	if c == nil {
		return
	}
	go func() {
		switch m := c().(type) {
		case nil:
		case tea.BatchMsg:
			for _, x := range m {
				u.run(x)
			}
		default:
			select {
			case u.msgs <- m:
			case <-time.After(20 * time.Second):
			}
		}
	}()
}

func (u *ui) screen() string { return ansi.Strip(u.a.View().Content) }

// wait handles the messages until the screen contains all the texts.
func (u *ui) wait(texts ...string) string {
	u.t.Helper()
	end := time.After(15 * time.Second)
	for {
		s := u.screen()
		if !slices.ContainsFunc(texts, func(x string) bool { return !strings.Contains(s, x) }) {
			return s
		}
		select {
		case m := <-u.msgs:
			_, c := u.a.Update(m)
			u.run(c)
		case <-end:
			u.t.Fatalf("%q not found in\n%s", texts, s)
		}
	}
}

func (u *ui) keys(keys ...string) {
	for _, k := range keys {
		m := tea.KeyPressMsg{}
		switch k {
		case "enter":
			m.Code = tea.KeyEnter
		case "esc":
			m.Code = tea.KeyEscape
		case "down":
			m.Code = tea.KeyDown
		case "ctrl+d":
			m.Code, m.Mod = 'd', tea.ModCtrl
		default:
			for _, r := range k {
				_, c := u.a.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
				u.run(c)
			}
			continue
		}
		_, c := u.a.Update(m)
		u.run(c)
	}
}

func start(t *testing.T, opts Options, readOnly bool) *ui {
	b := &backend{r: Start(t, nil)}
	b.host = httptest.NewTLSServer(http.HandlerFunc(b.handle))
	t.Cleanup(b.host.Close)
	b.profiles = []Profile{{Name: "direct", Endpoint: "unix"}, {Name: "broken", Endpoint: "unix"},
		{Name: "lab", Host: b.host.Listener.Addr().String(), Guest: "up"}}
	u := &ui{t: t, b: b, a: New(&Env{Backend: b, ReadOnly: readOnly}, opts), msgs: make(chan tea.Msg)}
	t.Cleanup(u.a.Close)
	u.run(u.a.Init())
	return u
}

// Without a host: workspaces, executions and logs.
func TestRuntime(t *testing.T) {
	u := start(t, Options{}, false)
	u.wait("profiles[3]", "direct", "broken")
	c := u.b.r.Client("alice")
	ctx := Context(t)
	w, err := c.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{Name: "build"})
	Must(t, err)
	x, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: w.ID, Name: "job\x1b[31m",
		Command: []string{"sh", "-c", `printf 'one\033[2Jtwo\nold\rnew\n'; echo last; exec sleep 100`}})
	Must(t, err)

	// A failure doesn't change the view.
	u.keys("down", "enter")
	u.wait("unreachable runtime", "profiles[3]")
	u.keys("g", "enter")
	u.wait("workspaces[1]", w.ID, "build")
	u.keys("enter")
	u.wait("executions("+w.ID+")[1]", x.ID, "running", "job")
	u.keys("d")
	u.wait("describe("+x.ID+")", "workspaceId: "+w.ID)
	u.keys("esc", "enter")
	if s := u.wait("onetwo", "new", "last"); strings.Contains(s, "old") {
		t.Errorf("unexpected logs\n%s", s)
	}
	if strings.Contains(u.a.View().Content, "\x1b[2J") {
		t.Error("escape sequence of the output")
	}
	// The terminals are commands.
	u.keys("esc", "a")
	if l := u.b.commands; len(l) != 1 || !slices.Equal(l[0], []string{"direct", "", "attach", x.ID}) {
		t.Errorf("unexpected commands %q", l)
	}
	u.keys("x")
	u.wait("cancel " + x.ID + "? (y/N)")
	u.keys("n")
	u.wait("cancelled")
	if x, err = c.Execution.Status(ctx, x.ID); err != nil || x.Finished() {
		t.Fatalf("cancelled without a confirmation: %v %v", x, err)
	}
	u.keys("x", "y")
	x, err = c.Execution.Wait(ctx, x.ID)
	Must(t, err)
	u.wait("execution "+x.ID+" cancelled", "job   cancelled")
	u.keys("x")
	u.wait("cancel isn't available")

	u.keys(":ws", "enter")
	u.wait("workspaces[1]", w.ID)
	u.keys("ctrl+d", "y")
	u.wait("workspaces[0]", "nothing found")
	u.keys(":guests", "enter")
	u.wait("the profile direct has no host")
	u.keys("esc")
	u.wait("profiles[3]")
}

// With a host: its guests first.
func TestHost(t *testing.T) {
	u := start(t, Options{Profile: "lab"}, false)
	u.wait("guests[2]", "down", "stopped", "up", "running", "healthy")
	u.keys(":ws", "enter")
	u.wait("select a guest first", "guests[2]")
	// The guest of the profile is already selected.
	u.keys("d")
	if s := u.wait("describe(up)", "state: running"); strings.Contains(s, "PRIVATE") {
		t.Error("credentials in the description")
	}
	u.keys("esc", "g", "enter")
	u.wait("the guest down is in the state stopped", "guests[2]")
	u.keys("ctrl+d")
	u.wait("destroy isn't available for down")
	u.keys("G", "enter")
	u.wait("workspaces[0]", "Guest:   up")
	u.keys("esc")
	u.wait("guests[2]")
	u.keys("s")
	if l := u.b.commands; len(l) != 1 || !slices.Equal(l[0], []string{"lab", "up", "shell"}) {
		t.Errorf("unexpected commands %q", l)
	}
	u.keys("ctrl+d")
	u.wait("destroy up? (y/N)")
	if u.b.requested("DELETE /v1/guests/up") {
		t.Error("removed without a confirmation")
	}
	u.keys("y")
	u.wait("destroy of up requested")
	if !u.b.requested("DELETE /v1/guests/up") {
		t.Error("guest not removed")
	}
	u.keys("/", "stop", "enter")
	u.wait("guests[1/2]")
	u.keys("esc", "esc")
	u.wait("profiles[3]")
}

func TestReadOnly(t *testing.T) {
	u := start(t, Options{Profile: "lab"}, true)
	u.wait("guests[2]", "[read-only]")
	for _, k := range []string{"n", "s", "ctrl+d"} {
		u.keys(k)
		u.wait("read-only mode")
		if u.a.confirm != nil {
			t.Error("confirmation in read-only mode")
		}
		u.a.flash = ""
	}
	if len(u.b.commands) != 0 {
		t.Errorf("unexpected commands %q", u.b.commands)
	}
	u.keys(":profiles nothing", "enter")
	u.wait(`profile "nothing" not found`)
}

func TestLogBuffer(t *testing.T) {
	b := logBuffer{}
	for _, s := range []string{"a\x1b[3", "1mb\nc", "d"} {
		b.write(s)
	}
	if s := b.text(); s != "ab\ncd" {
		t.Errorf("unexpected text %q", s)
	}
	b.write(strings.Repeat("\n", logMaxLines+10) + strings.Repeat("x", logMaxLine+1))
	if len(b.lines) != logMaxLines || b.partial != "" {
		t.Errorf("unexpected buffer %d %d", len(b.lines), len(b.partial))
	}
}

// Every size of the terminal must be accepted.
func TestOmitColumns(t *testing.T) {
	// The guests: only CPU, DISK and ACTIONS don't fit, or are cut.
	guests := []int{15, 7, 7, 7, 6, 8, 11, 6, 12, 49}
	for total, want := range map[int][]int{150: guests, 116: {15, 7, 7, 7, 6, 8, 11, 6, 12, 28}, 78: guests[:8], 40: guests[:6]} {
		if w := omitColumns(slices.Clone(guests), 4, total); !slices.Equal(w, want) {
			t.Errorf("unexpected widths with %d: %v", total, w)
		}
	}
	if w := omitColumns(slices.Clone(guests), 0, 20); len(w) != len(guests) {
		t.Errorf("columns omitted: %v", w)
	}
}

func TestSizes(t *testing.T) {
	u := start(t, Options{}, false)
	u.wait("profiles[3]")
	for _, k := range []string{"", "?", ":"} {
		u.keys(k)
		for _, s := range [][2]int{{1, 1}, {10, 3}, {40, 10}, {300, 100}} {
			u.a.Update(tea.WindowSizeMsg{Width: s[0], Height: s[1]})
			_ = u.a.View()
		}
		u.keys("esc")
	}
}
