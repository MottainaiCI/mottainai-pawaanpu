/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package tui

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"gopkg.in/yaml.v3"
)

// view is a screen of the stack.
type view interface {
	// name is the label of the breadcrumbs.
	name() string
	init(e *Env) cmd
	update(msg tea.Msg, a *App) cmd
	render(width, height int) string
	// hints are the keys shown in the header.
	hints() [][2]string
	// capturing is true when the view reads all the keys.
	capturing() bool
	refresh(e *Env) cmd
	close()
}

var lastViewID int

func nextViewID() int { lastViewID++; return lastViewID }

type rowsMsg struct {
	view int
	rows []Row
	err  error
}

// listView is the table of a resource.
type listView struct {
	id     int
	res    *Resource
	arg    string
	rows   []Row
	shown  []Row
	cursor int
	offset int
	page   int
	err    error
	// selected is the object to select after the load.
	selected string

	loading bool
	updated time.Time

	sortCol  int
	sortDesc bool

	filter    string
	filtering bool
	input     textinput.Model
}

func newListView(res *Resource, arg string) *listView {
	in := textinput.New()
	in.Prompt = "/"
	in.Placeholder = "regular expression"
	return &listView{id: nextViewID(), res: res, arg: arg, input: in, sortCol: -1, page: 10}
}

func (v *listView) name() string {
	if v.arg != "" {
		return v.res.Name + "(" + v.arg + ")"
	}
	return v.res.Name
}

func (v *listView) refresh(e *Env) cmd {
	if v.loading { // A slow answer: the requests must not accumulate.
		return nil
	}
	v.loading = true
	id, res, arg, env := v.id, v.res, v.arg, *e
	return func() tea.Msg {
		r, err := res.List(&env, arg)
		for i := range r {
			for c, s := range r[i].Cells {
				r[i].Cells[c] = cleanLine(s)
			}
		}
		return rowsMsg{id, r, err}
	}
}

func (v *listView) init(e *Env) cmd { return v.refresh(e) }
func (v *listView) capturing() bool { return v.filtering }
func (v *listView) close()          {}

func (v *listView) hints() [][2]string {
	h := [][2]string{{"enter", "open"}, {"d", "describe"}, {"/", "filter"}}
	if v.res.Name == "executions" {
		h[0][1] = "logs"
	}
	r, ok := v.current()
	for _, a := range v.res.Actions {
		if ok && (a.Allowed == nil || a.Allowed(r)) {
			h = append(h, [2]string{a.Key, a.Name})
		}
	}
	return h
}

func (v *listView) current() (Row, bool) {
	if v.cursor < 0 || v.cursor >= len(v.shown) {
		return Row{}, false
	}
	return v.shown[v.cursor], true
}

// apply filters and sorts the rows. The selection remains on the same object.
func (v *listView) apply() {
	if r, ok := v.current(); ok && v.selected == "" {
		v.selected = r.ID
	}
	match := func(string) bool { return true }
	if v.filter != "" {
		if re, err := regexp.Compile("(?i)" + v.filter); err == nil {
			match = re.MatchString
		} else { // Not complete yet.
			f := strings.ToLower(v.filter)
			match = func(s string) bool { return strings.Contains(strings.ToLower(s), f) }
		}
	}
	v.shown = nil
	for _, r := range v.rows {
		if match(strings.Join(r.Cells, " ")) {
			v.shown = append(v.shown, r)
		}
	}
	if c := v.sortCol; c >= 0 {
		slices.SortStableFunc(v.shown, func(a, b Row) int {
			if v.sortDesc {
				a, b = b, a
			}
			return strings.Compare(a.Cells[c], b.Cells[c])
		})
	}
	if i := slices.IndexFunc(v.shown, func(r Row) bool { return r.ID == v.selected }); i >= 0 {
		v.cursor = i
	}
	v.selected = ""
	v.limit()
}

func (v *listView) limit() { v.cursor = max(min(v.cursor, len(v.shown)-1), 0) }

func (v *listView) update(msg tea.Msg, a *App) cmd {
	switch msg := msg.(type) {
	case rowsMsg:
		if msg.view != v.id {
			return nil
		}
		v.loading, v.err = false, msg.err
		if msg.err == nil {
			v.rows, v.updated = msg.rows, time.Now()
			v.apply()
		}
		return nil
	case tea.PasteMsg:
		if v.filtering {
			return v.edit(msg)
		}
	case tea.KeyPressMsg:
		if !v.filtering {
			return v.key(msg.String(), a)
		}
		switch msg.String() {
		case "enter":
			v.filtering = false
			v.input.Blur()
			return nil
		case "esc":
			v.filtering, v.filter = false, ""
			v.input.Blur()
			v.apply()
			return nil
		}
		return v.edit(msg)
	}
	return nil
}

func (v *listView) edit(msg tea.Msg) (c cmd) {
	v.input, c = v.input.Update(msg)
	v.filter = v.input.Value()
	v.apply()
	return c
}

func (v *listView) key(k string, a *App) cmd {
	defer v.limit()
	switch k {
	case "up", "k":
		v.cursor--
	case "down", "j":
		v.cursor++
	case "pgup", "ctrl+b":
		v.cursor -= v.page
	case "pgdown", "ctrl+f", "space":
		v.cursor += v.page
	case "home", "g":
		v.cursor = 0
	case "end", "G":
		v.cursor = len(v.shown) - 1
	case "/":
		v.filtering = true
		v.input.SetValue(v.filter)
		return v.input.Focus()
	case "esc":
		if v.filter == "" {
			return a.pop()
		}
		v.filter = ""
		v.apply()
	case ">", "<":
		n := len(v.res.Columns) + 1 // Also without order.
		step := 1
		if k == "<" {
			step = n - 1
		}
		v.sortCol = (v.sortCol+1+step)%n - 1
		v.apply()
	case "!":
		v.sortDesc = !v.sortDesc
		v.apply()
	default:
		r, ok := v.current()
		if !ok {
			return nil
		}
		switch {
		case k == "d" || k == "y" || k == "enter" && v.res.Open == nil:
			return a.push(newDescribeView(v.res, r))
		case k == "enter" || k == "l" && v.res.Name == "executions":
			return v.res.Open(a, r)
		}
		for _, act := range v.res.Actions {
			if act.Key == k {
				return a.runAction(act, r)
			}
		}
	}
	return nil
}

func (v *listView) render(width, height int) string {
	count := fmt.Sprint(len(v.shown))
	if len(v.shown) != len(v.rows) {
		count += fmt.Sprintf("/%d", len(v.rows))
	}
	title := " " + cleanLine(v.name()) + "[" + count + "] "
	if v.filter != "" && !v.filtering {
		title += "</" + cleanLine(v.filter) + "> "
	}
	if v.updated.IsZero() && v.err == nil {
		title += "loading… "
	}
	lines := []string{centerTitle(title, width)}
	if v.filtering {
		lines = append(lines, v.input.View())
	}
	if v.err != nil {
		lines = append(lines, errorStyle.Render(truncate(" error: "+cleanLine(v.err.Error()), width)))
	}

	widths := make([]int, len(v.res.Columns))
	for i, c := range v.res.Columns {
		widths[i] = lipgloss.Width(c) + 1
		for _, r := range v.shown {
			widths[i] = max(widths[i], lipgloss.Width(r.Cells[i]))
		}
	}
	widths = omitColumns(widths, v.res.Optional, width-2)
	fitWidths(widths, width-2)
	head := make([]string, len(widths))
	for i, c := range v.res.Columns[:len(widths)] {
		if i == v.sortCol {
			if v.sortDesc {
				c += "↓"
			} else {
				c += "↑"
			}
		}
		head[i] = pad(truncate(c, widths[i]), widths[i])
	}
	lines = append(lines, " "+titleStyle.Render(strings.Join(head, " ")))

	v.page = max(height-len(lines), 1)
	v.offset = max(min(v.offset, v.cursor), v.cursor-v.page+1)
	for i := v.offset; i < min(len(v.shown), v.offset+v.page); i++ {
		cells := make([]string, len(widths))
		for c, s := range v.shown[i].Cells[:len(widths)] {
			cells[c] = pad(truncate(s, widths[c]), widths[c])
			if st, ok := statusStyle(s); ok && i != v.cursor {
				cells[c] = st.Render(cells[c])
			}
		}
		line := strings.Join(cells, " ")
		if i == v.cursor {
			line = selectedStyle.Render(line)
		}
		lines = append(lines, " "+line)
	}
	if len(v.shown) == 0 && v.err == nil && !v.updated.IsZero() {
		text := "nothing found"
		if v.res.Name == "profiles" && len(v.rows) == 0 {
			text = "no profiles: create one with pawaanpuctl profile create"
		}
		lines = append(lines, mutedStyle.Render(" "+text))
	}
	return strings.Join(lines, "\n")
}

// scroll handles the keys common to the views with a text.
func scroll(vp *viewport.Model, msg tea.KeyPressMsg, a *App) (c cmd) {
	switch msg.String() {
	case "esc":
		return a.pop()
	case "g", "home":
		vp.GotoTop()
	case "G", "end":
		vp.GotoBottom()
	default:
		*vp, c = vp.Update(msg)
	}
	return c
}

type textMsg struct {
	view int
	text string
	err  error
}

// describeView shows an object in YAML.
type describeView struct {
	id  int
	res *Resource
	row Row
	vp  viewport.Model
	err error
}

func newDescribeView(res *Resource, r Row) *describeView {
	return &describeView{id: nextViewID(), res: res, row: r, vp: viewport.New()}
}

func (v *describeView) name() string { return "describe(" + v.row.ID + ")" }

func (v *describeView) init(e *Env) cmd {
	id, res, row, env := v.id, v.res, v.row, *e
	return func() tea.Msg {
		obj, err := row.Raw, error(nil)
		if res.Describe != nil {
			if obj, err = res.Describe(&env, row); err != nil {
				return textMsg{view: id, err: err}
			}
		}
		doc, err := document(obj)
		if err != nil {
			return textMsg{view: id, err: err}
		}
		data, err := yaml.Marshal(doc)
		return textMsg{id, highlight(clean(string(data))), err}
	}
}

func (v *describeView) refresh(*Env) cmd { return nil }
func (v *describeView) capturing() bool  { return false }
func (v *describeView) close()           {}
func (v *describeView) hints() [][2]string {
	return [][2]string{{"↑↓", "scroll"}, {"g/G", "top/bottom"}}
}

func (v *describeView) update(msg tea.Msg, a *App) cmd {
	switch msg := msg.(type) {
	case textMsg:
		if msg.view == v.id {
			v.err = msg.err
			v.vp.SetContent(msg.text)
		}
	case tea.KeyPressMsg:
		return scroll(&v.vp, msg, a)
	}
	return nil
}

func (v *describeView) render(width, height int) string {
	v.vp.SetWidth(width)
	v.vp.SetHeight(max(height-1, 1))
	title := centerTitle(" "+cleanLine(v.name())+" ", width)
	if v.err != nil {
		return title + "\n" + errorStyle.Render(truncate(" error: "+cleanLine(v.err.Error()), width))
	}
	return title + "\n" + v.vp.View()
}

var yamlKey = regexp.MustCompile(`(?m)^(\s*(?:- )*)([\w./-]+):`)

func highlight(s string) string {
	return yamlKey.ReplaceAllStringFunc(s, func(m string) string {
		p := yamlKey.FindStringSubmatch(m)
		return p[1] + keyStyle.Render(p[2]) + ":"
	})
}
