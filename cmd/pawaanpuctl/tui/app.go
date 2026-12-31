/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package tui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

type cmd = tea.Cmd

const headerHeight = 6

// Options of the UI.
type Options struct {
	// Refresh is the interval of the automatic refresh, 0 disables it.
	Refresh time.Duration
	// Profile is opened at the start, after the list of the profiles.
	Profile string
	Version string
}

type (
	refreshMsg    struct{}
	flashClearMsg struct{ id int }
	actionDoneMsg struct {
		text string
		err  error
	}
	// connectedMsg is the end of a connection. The last one requested wins.
	connectedMsg struct {
		id   int
		from Env // The environment copied by the connection.
		env  Env
		err  error
		next []view // Views to open over that of the profiles.
	}
	openProfileMsg struct {
		p   Profile
		err error
	}
)

type confirmState struct {
	prompt string
	run    cmd
}

// App is the root model: header, stack of views, command line, messages and
// confirmations.
type App struct {
	env    *Env
	opts   Options
	stack  []view
	width  int
	height int

	cmdMode bool
	input   textinput.Model

	flash    string
	flashErr bool
	flashID  int

	connectID  int
	connecting string

	confirm *confirmState
	help    bool
}

// New creates the UI.
func New(env *Env, opts Options) *App {
	in := textinput.New()
	in.Prompt = ":"
	in.Placeholder = "profiles, guests, workspaces, executions [workspace|running], help, quit"
	in.ShowSuggestions = true
	suggestions := []string{"help", "quit"}
	for _, r := range resources {
		suggestions = append(append(suggestions, r.Name), r.Aliases...)
	}
	slices.Sort(suggestions)
	in.SetSuggestions(suggestions)
	return &App{env: env, opts: opts, input: in, width: 120, height: 40}
}

// Close closes the connections, after the end of the program.
func (a *App) Close() {
	for _, v := range a.stack {
		v.close()
	}
	a.env.Close()
}

// Init opens the list of the profiles.
func (a *App) Init() tea.Cmd {
	first := a.push(newListView(findResource("profiles"), ""))
	if a.opts.Profile != "" {
		first = tea.Batch(first, a.findProfile(a.opts.Profile))
	}
	return tea.Batch(first, a.scheduleRefresh())
}

func (a *App) scheduleRefresh() cmd {
	if a.opts.Refresh <= 0 {
		return nil
	}
	return tea.Tick(a.opts.Refresh, func(time.Time) tea.Msg { return refreshMsg{} })
}

func (a *App) top() view {
	if len(a.stack) == 0 {
		return nil
	}
	return a.stack[len(a.stack)-1]
}

func (a *App) push(v view) cmd {
	a.stack = append(a.stack, v)
	return v.init(a.env)
}

// pop closes the current view, never the first.
func (a *App) pop() cmd {
	// Return is also how to give up on a connection.
	a.connectID++
	a.connecting = ""
	if len(a.stack) < 2 {
		return nil
	}
	a.top().close()
	a.stack = a.stack[:len(a.stack)-1]
	return a.top().refresh(a.env)
}

// base closes the views over that of the profiles.
func (a *App) base() {
	for len(a.stack) > 1 {
		a.top().close()
		a.stack = a.stack[:len(a.stack)-1]
	}
}

// message shows a text in the footer for some seconds.
func (a *App) message(text string, isErr bool) cmd {
	a.flashID++
	a.flash, a.flashErr = cleanLine(text), isErr
	id := a.flashID
	return tea.Tick(6*time.Second, func(time.Time) tea.Msg { return flashClearMsg{id} })
}

func (a *App) findProfile(name string) cmd {
	backend := a.env.Backend
	return func() tea.Msg {
		l, err := backend.Profiles()
		if err != nil {
			return openProfileMsg{err: err}
		}
		for _, p := range l {
			if p.Name == name {
				return openProfileMsg{p: p}
			}
		}
		return openProfileMsg{err: fmt.Errorf("profile %q not found", name)}
	}
}

func (a *App) connect(p Profile, guest string, next ...view) cmd {
	a.connectID++
	id, env := a.connectID, *a.env
	a.connecting = p.Name
	if guest != "" {
		a.connecting = guest
	}
	return func() tea.Msg {
		n, err := env.connect(p, guest)
		return connectedMsg{id: id, from: env, env: n, err: err, next: next}
	}
}

// openProfile shows the guests of a host, otherwise the workspaces of the runtime.
func (a *App) openProfile(p Profile) cmd {
	if p.Host == "" {
		return a.connect(p, "", newListView(findResource("workspaces"), ""))
	}
	guests := newListView(findResource("guests"), "")
	guests.selected = p.Guest
	return a.connect(p, "", guests)
}

// openGuest shows the workspaces of a guest.
func (a *App) openGuest(id string) cmd {
	if a.env.Profile == nil {
		return a.message("select a profile first", true)
	}
	guests := newListView(findResource("guests"), "")
	guests.selected = id
	return a.connect(*a.env.Profile, id, guests, newListView(findResource("workspaces"), ""))
}

func (a *App) runAction(act Action, r Row) cmd {
	if act.Mutating && a.env.ReadOnly {
		return a.message("read-only mode: "+act.Name+" disabled", true)
	}
	if act.Allowed != nil && !act.Allowed(r) {
		return a.message(act.Name+" isn't available for "+r.ID, true)
	}
	if act.Command != nil {
		c, err := act.Command(a.env, r)
		if err != nil {
			return a.message(err.Error(), true)
		}
		return tea.ExecProcess(c, func(err error) tea.Msg {
			if err != nil { // Also the exit code of the shell.
				err = fmt.Errorf("%s: %w", act.Name, err)
			}
			return actionDoneMsg{text: act.Name + " finished", err: err}
		})
	}
	env := *a.env
	run := func() tea.Msg {
		text, err := act.Run(&env, r)
		return actionDoneMsg{text, err}
	}
	if act.Confirm {
		a.confirm = &confirmState{prompt: act.Name + " " + r.ID + "?", run: run}
		return nil
	}
	return run
}

// exec executes a line of the command mode.
func (a *App) exec(line string) cmd {
	f := strings.Fields(line)
	if len(f) == 0 {
		return nil
	}
	name, arg := strings.ToLower(f[0]), strings.Join(f[1:], " ")
	switch name {
	case "q", "q!", "quit", "exit":
		return tea.Quit
	case "h", "help", "?":
		a.help = true
		return nil
	}
	r := findResource(name)
	if r == nil {
		return a.message("unknown command: "+line, true)
	}
	if arg != "" && r.Arg == "" {
		return a.message(r.Name+" has no arguments", true)
	}
	if r.Name == "profiles" {
		a.base()
		if arg != "" {
			return a.findProfile(arg)
		}
		return a.top().refresh(a.env)
	}
	// Before closing the views.
	var err error
	if r.Name == "guests" {
		_, err = a.env.host()
	} else {
		_, err = a.env.runtime()
	}
	if err != nil {
		return a.message(err.Error(), true)
	}
	a.base()
	var cmds []cmd
	if r.Name != "guests" && a.env.Guest != "" {
		guests := newListView(findResource("guests"), "")
		guests.selected = a.env.Guest
		cmds = append(cmds, a.push(guests))
	}
	return tea.Batch(append(cmds, a.push(newListView(r, arg)))...)
}

// Update handles the messages.
func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.width, a.height = msg.Width, msg.Height
		return a, nil
	case refreshMsg:
		var c cmd
		if t := a.top(); t != nil && a.confirm == nil {
			c = t.refresh(a.env)
		}
		return a, tea.Batch(c, a.scheduleRefresh())
	case flashClearMsg:
		if msg.id == a.flashID {
			a.flash = ""
		}
		return a, nil
	case actionDoneMsg:
		c := a.message(msg.text, false)
		if msg.err != nil {
			c = a.message(msg.err.Error(), true)
		}
		return a, tea.Batch(c, a.top().refresh(a.env))
	case openProfileMsg:
		if msg.err != nil {
			return a, a.message(msg.err.Error(), true)
		}
		return a, a.openProfile(msg.p)
	case connectedMsg:
		return a, a.connected(msg)
	case tea.KeyPressMsg:
		return a, a.key(msg)
	case tea.PasteMsg:
		if a.cmdMode {
			var c cmd
			a.input, c = a.input.Update(msg)
			return a, c
		}
	}
	// The messages of the views contain the id of their view, that could be also
	// under another.
	var cmds []cmd
	for _, v := range slices.Clone(a.stack) {
		cmds = append(cmds, v.update(msg, a))
	}
	return a, tea.Batch(cmds...)
}

func (a *App) connected(msg connectedMsg) cmd {
	if msg.id != a.connectID {
		if msg.err == nil { // Not useful anymore.
			msg.env.release(&msg.from)
		}
		return nil
	}
	a.connecting = ""
	if msg.err != nil {
		return a.message(msg.err.Error(), true)
	}
	a.base()
	a.env.release(&msg.env)
	*a.env = msg.env
	var cmds []cmd
	for _, v := range msg.next {
		cmds = append(cmds, a.push(v))
	}
	return tea.Batch(cmds...)
}

func (a *App) key(msg tea.KeyPressMsg) cmd {
	k := msg.String()
	if k == "ctrl+c" {
		return tea.Quit
	}
	if a.confirm != nil {
		c := a.confirm
		a.confirm = nil
		if k == "y" || k == "Y" {
			return c.run
		}
		return a.message("cancelled", false)
	}
	if a.help {
		a.help = false
		return nil
	}
	if a.cmdMode {
		switch k {
		case "enter", "esc":
			line := a.input.Value()
			a.cmdMode = false
			a.input.SetValue("")
			a.input.Blur()
			if k == "enter" {
				return a.exec(line)
			}
			return nil
		}
		var c cmd
		a.input, c = a.input.Update(msg)
		return c
	}
	t := a.top()
	if t == nil {
		return nil
	}
	if !t.capturing() {
		switch k {
		case ":":
			a.cmdMode = true
			return a.input.Focus()
		case "?":
			a.help = true
			return nil
		case "ctrl+r":
			return tea.Batch(a.message("refreshing…", false), t.refresh(a.env))
		case "q":
			if len(a.stack) < 2 {
				return tea.Quit
			}
			return a.pop()
		}
	}
	return t.update(msg, a)
}

// View renders the UI.
func (a *App) View() tea.View {
	header, footer := a.renderHeader(), a.renderFooter()
	h := max(a.height-lipgloss.Height(header)-lipgloss.Height(footer), 1)
	body := ""
	switch {
	case a.help:
		body = a.renderHelp(h)
	case a.top() != nil:
		body = a.top().render(a.width, h)
	}
	// The footer remains at the bottom.
	body = lipgloss.NewStyle().Height(h).MaxHeight(h).Render(body)
	v := tea.NewView(lipgloss.JoinVertical(lipgloss.Left, header, body, footer))
	v.AltScreen = true
	v.WindowTitle = "pawaanpuctl"
	return v
}

func (a *App) renderHeader() string {
	label := mutedStyle.Render
	profile, address, guest := "-", "-", "-"
	if p := a.env.Profile; p != nil {
		profile = cleanLine(p.Name)
		if address = p.Host; address == "" {
			address = p.Endpoint
		}
	}
	if a.env.Guest != "" {
		guest = infoStyle.Render(cleanLine(a.env.Guest))
	}
	if a.env.ReadOnly {
		profile += " " + warnStyle.Render("[read-only]")
	}
	info := strings.Join([]string{label("Profile: ") + profile, label("Address: ") + cleanLine(address),
		label("Guest:   ") + guest, label("Version: ") + a.opts.Version}, "\n")
	infoWidth := min(lipgloss.Width(info)+4, a.width)

	hints := [][2]string{{":", "command"}, {"?", "help"}, {"esc", "back"}, {"q", "quit"}}
	if t := a.top(); t != nil {
		hints = append(t.hints(), hints...)
	}
	var cols []string
	for c := range slices.Chunk(hints, headerHeight-1) {
		var lines []string
		for _, h := range c {
			lines = append(lines, keyStyle.Render("<"+h[0]+">")+" "+label(h[1]))
		}
		cols = append(cols, lipgloss.NewStyle().PaddingRight(3).Render(strings.Join(lines, "\n")))
	}
	block := lipgloss.JoinHorizontal(lipgloss.Top, cols...)
	parts := []string{lipgloss.NewStyle().Width(infoWidth).MaxHeight(headerHeight - 1).Render(info)}
	if lipgloss.Width(block) <= a.width-infoWidth {
		parts = append(parts, block)
	}
	return lipgloss.NewStyle().Height(headerHeight - 1).Render(lipgloss.JoinHorizontal(lipgloss.Top, parts...))
}

func (a *App) renderFooter() string {
	var lines []string
	if a.cmdMode {
		lines = append(lines, lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorAccent).
			Width(a.width).Render(a.input.View()))
	}
	if a.confirm != nil {
		lines = append(lines, lipgloss.NewStyle().Background(colorError).Foreground(colorWhite).Bold(true).
			Padding(0, 1).Render(truncate(cleanLine(a.confirm.prompt)+" (y/N)", a.width-2)))
	}
	crumb := lipgloss.NewStyle().Background(colorAccent).Foreground(colorWhite).Padding(0, 1)
	last := lipgloss.NewStyle().Background(colorAccent2).Foreground(lipgloss.Color("#000000")).Padding(0, 1)
	var crumbs []string
	for i, v := range a.stack {
		s := crumb
		if i == len(a.stack)-1 {
			s = last
		}
		crumbs = append(crumbs, s.Render("<"+cleanLine(v.name())+">"))
	}
	line := strings.Join(crumbs, " ")
	switch {
	case a.flash != "" && a.flashErr:
		// An error is important: it has its line.
		lines = append(lines, errorStyle.Render(truncate(a.flash, a.width)))
	case a.connecting != "":
		line += "  " + mutedStyle.Render("connecting to "+cleanLine(a.connecting)+"…")
	case a.flash != "":
		line += "  " + okStyle.Render(a.flash)
	}
	return strings.Join(append(lines, truncate(line, a.width)), "\n")
}

func (a *App) renderHelp(height int) string {
	key := keyStyle.Width(13).Render
	left := []string{titleStyle.Render("Views") + mutedStyle.Render("  (:<name> [argument])")}
	for _, r := range resources {
		left = append(left, key(r.Name)+mutedStyle.Render(r.Short+" "+r.Arg), key("")+strings.Join(r.Aliases, ", "))
	}
	right := []string{titleStyle.Render("Keys")}
	for _, h := range [][2]string{{"enter", "open"}, {"esc", "clear the filter, back"}, {"d / y", "describe (YAML)"},
		{"/", "filter (regular expression)"}, {"< >  !", "sort by column, reverse"}, {"ctrl+r", "refresh"},
		{"l", "logs of an execution"}, {"s", "shell on a guest or a workspace"}, {"a", "attach to an execution"},
		{"x", "cancel an execution"}, {"ctrl+d", "destroy or remove"}, {"ctrl-]", "leave a shell running"},
		{"q / ctrl+c", "back / quit"}} {
		right = append(right, key(h[0])+mutedStyle.Render(h[1]))
	}
	return centerTitle(" help ", a.width) + "\n" + lipgloss.NewStyle().Padding(1, 2).MaxHeight(max(height-1, 1)).Render(
		lipgloss.JoinHorizontal(lipgloss.Top, lipgloss.NewStyle().PaddingRight(4).Render(strings.Join(left, "\n")),
			strings.Join(right, "\n")))
}
