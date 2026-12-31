/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"

	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
)

const (
	// The view starts from the last part of a long output and keeps its last lines.
	logTail     = 512 << 10
	logMaxLines = 5000
	// logMaxLine divides the lines without an end.
	logMaxLine = 16 << 10
	// logInterval is the min time between two updates of the screen.
	logInterval = 100 * time.Millisecond
)

type logMsg struct {
	view int
	data string
	err  error
}

// logBuffer divides an output in lines without control characters.
type logBuffer struct {
	lines   []string
	partial string // Raw: an escape sequence could be not complete.
}

func (b *logBuffer) write(s string) {
	l := strings.Split(b.partial+s, "\n")
	b.partial = l[len(l)-1]
	for _, x := range l[:len(l)-1] {
		b.lines = append(b.lines, logLine(x))
	}
	if len(b.partial) > logMaxLine {
		b.lines = append(b.lines, logLine(b.partial))
		b.partial = ""
	}
	if n := len(b.lines) - logMaxLines; n > 0 {
		b.lines = append([]string(nil), b.lines[n:]...)
	}
}

func (b *logBuffer) text() string {
	if b.partial == "" {
		return strings.Join(b.lines, "\n")
	}
	return strings.Join(append(b.lines[:len(b.lines):len(b.lines)], logLine(b.partial)), "\n")
}

// logLine shows a line as a terminal: a carriage return replaces its text.
func logLine(s string) string {
	s = strings.TrimRight(s, "\r")
	if i := strings.LastIndexByte(s, '\r'); i >= 0 {
		s = s[i+1:]
	}
	return cleanLine(strings.ReplaceAll(s, "\t", "    "))
}

// logView follows the output of an execution.
type logView struct {
	id        int
	execution string
	vp        viewport.Model
	buf       logBuffer
	data      chan logMsg
	cancel    context.CancelFunc
	follow    bool
	ended     bool
	err       error
}

func newLogView(execution string) *logView {
	vp := viewport.New()
	vp.SoftWrap = true
	return &logView{id: nextViewID(), execution: execution, vp: vp, follow: true, data: make(chan logMsg)}
}

func (v *logView) name() string { return "logs(" + v.execution + ")" }

func (v *logView) init(e *Env) cmd {
	c, err := e.runtime()
	if err != nil {
		v.err, v.ended = err, true
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	v.cancel = cancel
	go readLogs(ctx, c, v.id, v.execution, v.data)
	return v.next()
}

func (v *logView) next() cmd {
	data := v.data
	return func() tea.Msg {
		m, ok := <-data
		if !ok {
			return nil
		}
		return m
	}
}

// readLogs sends the output until its end, grouping what arrives in a short time.
func readLogs(ctx context.Context, c *pawaanpu.Client, id int, execution string, dst chan<- logMsg) {
	defer close(dst)
	send := func(data string, err error) bool {
		select {
		case dst <- logMsg{id, data, err}:
			return true
		case <-ctx.Done():
			return false
		}
	}
	var opts pawaanpu.LogOptions
	mctx, cancel := context.WithTimeout(ctx, callTimeout)
	if m, err := c.Execution.Metadata(mctx, execution); err == nil && m.LogSize > logTail {
		opts.Offset = m.LogSize - logTail
	}
	cancel()
	s, err := c.Logs.StreamWithOptions(ctx, execution, opts)
	if err != nil {
		send("", err)
		return
	}
	defer s.Close()
	chunks := make(chan string, 64)
	var end error
	go func() {
		defer close(chunks)
		for {
			m, err := s.Recv()
			if err != nil {
				end = err
				return
			}
			text := string(m.GetChunk().GetData())
			if g := m.GetGap(); g != nil {
				text = "\n[part of the output isn't available]\n"
			}
			if text == "" {
				continue
			}
			select {
			case chunks <- text:
			case <-ctx.Done():
				return
			}
		}
	}()
	for text := range chunks {
		wait := time.After(logInterval)
	group:
		for len(text) < logTail {
			select {
			case more, ok := <-chunks:
				if !ok {
					break group
				}
				text += more
			case <-wait:
				break group
			}
		}
		if !send(text, nil) {
			return
		}
	}
	if end == nil {
		end = ctx.Err()
	}
	send("", end)
}

func (v *logView) refresh(*Env) cmd { return nil }
func (v *logView) capturing() bool  { return false }
func (v *logView) close() {
	if v.cancel != nil {
		v.cancel()
	}
}

func (v *logView) hints() [][2]string {
	return [][2]string{{"f", "follow"}, {"w", "wrap"}, {"g/G", "top/bottom"}, {"↑↓", "scroll"}}
}

func (v *logView) update(msg tea.Msg, a *App) cmd {
	switch msg := msg.(type) {
	case logMsg:
		if msg.view != v.id {
			return nil
		}
		if msg.err != nil {
			v.ended = true
			if !errors.Is(msg.err, io.EOF) {
				v.err = msg.err
			}
			return nil
		}
		v.buf.write(msg.data)
		v.vp.SetContent(v.buf.text())
		return v.next()
	case tea.KeyPressMsg:
		switch msg.String() {
		case "f":
			v.follow = !v.follow
			return nil
		case "w":
			v.vp.SoftWrap = !v.vp.SoftWrap
			return nil
		case "G", "end":
			v.follow = true
			return nil
		case "l": // The key that opened the view.
			return nil
		}
		c := scroll(&v.vp, msg, a)
		v.follow = v.follow && v.vp.AtBottom()
		return c
	}
	return nil
}

func (v *logView) render(width, height int) string {
	state := "follow"
	switch {
	case v.ended:
		state = "end"
	case !v.follow:
		state = "paused"
	}
	title := centerTitle(fmt.Sprintf(" %s[%s] ", cleanLine(v.name()), state), width)
	height--
	if v.err != nil {
		title += "\n" + errorStyle.Render(truncate(" error: "+cleanLine(v.err.Error()), width))
		height--
	}
	v.vp.SetWidth(width)
	v.vp.SetHeight(max(height, 1))
	if v.follow {
		v.vp.GotoBottom()
	}
	return title + "\n" + v.vp.View()
}
