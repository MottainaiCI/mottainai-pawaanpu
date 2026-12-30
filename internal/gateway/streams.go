/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"
)

const (
	keepalive           = 15 * time.Second
	maxLogPage          = 1 << 20
	terminalSubprotocol = "pawaanpu.terminal.v1"
	maxInput            = 64 << 10
)

func (r *request) accepts(mediaType string) bool {
	for _, a := range strings.Split(r.Header.Get("Accept"), ",") {
		if t, _, _ := mime.ParseMediaType(strings.TrimSpace(a)); t == mediaType {
			return true
		}
	}
	return false
}

// sse writes the messages of a stream until its end. A slow client blocks only
// its stream: the runtime reports the data lost with a gap.
func sse[T proto.Message](r *request, recv func() (T, error), describe func(T) (id, event string, last bool)) error {
	type result struct {
		m   T
		err error
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	ch := make(chan result)
	go func() {
		for {
			m, err := recv()
			select {
			case ch <- result{m, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	out := r.output("text/event-stream")
	r.w.Header().Set("X-Accel-Buffering", "no")
	t := time.NewTicker(keepalive)
	defer t.Stop()
	started := false
	write := func(s string) error {
		started = true
		if _, err := io.WriteString(out, s); err != nil {
			return err
		}
		return out.c.Flush()
	}
	// The errors of the first request must have their status.
	first := time.After(500 * time.Millisecond)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-first:
			if !started {
				if err := write(": connected\n\n"); err != nil {
					return nil
				}
			}
		case <-t.C:
			if err := write(": keepalive\n\n"); err != nil {
				return nil
			}
		case a := <-ch:
			if errors.Is(a.err, io.EOF) {
				if !started {
					out.headers()
				}
				return nil
			}
			if a.err != nil {
				if !started || ctx.Err() != nil {
					return a.err
				}
				e, expected := integration.AsHTTPError(a.err)
				if !expected {
					r.s.log.Error("stream interrupted", "runtime", r.runtime, "error", a.err)
				}
				data, _ := json.Marshal(e)
				_ = write(fmt.Sprintf("event: error\ndata: %s\n\n", data))
				return nil
			}
			data, err := marshal.Marshal(a.m)
			if err != nil {
				return err
			}
			id, event, last := describe(a.m)
			if err := write(fmt.Sprintf("id: %s\nevent: %s\ndata: %s\n\n", id, event, data)); err != nil || last {
				return nil
			}
		}
	}
}

// cursor returns the position of a stream, that a client sends again after a
// reconnection.
func (r *request) cursor() string {
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		return v
	}
	return r.query("after")
}

func events(r *request) error {
	q := r.URL.Query()
	f := &eventspb.EventFilter{SessionId: q.Get("session_id"), WorkspaceId: q.Get("workspace_id"),
		ExecutionId: q.Get("execution_id"), TransferId: q.Get("transfer_id"), Types: q["type"]}
	if s := q.Get("min_severity"); s != "" {
		v, ok := eventspb.Severity_value["SEVERITY_"+strings.ToUpper(s)]
		if !ok {
			return integration.BadRequest("invalid parameter min_severity")
		}
		f.MinSeverity = eventspb.Severity(v)
	}
	var after *eventspb.Cursor
	if c := r.cursor(); c != "" {
		instance, sequence, _ := strings.Cut(c, ":")
		n, err := strconv.ParseUint(sequence, 10, 64)
		if err != nil || instance == "" {
			return integration.BadRequest("invalid cursor")
		}
		after = &eventspb.Cursor{InstanceId: instance, Sequence: n}
	}
	s, err := r.client.Events.Subscribe(r.Context(), f, after)
	if err != nil {
		return err
	}
	defer s.Close()
	return sse(r, s.Recv, func(m *eventspb.EventMessage) (string, string, bool) {
		event := "event"
		if m.GetGap() != nil {
			event = "gap"
		}
		return fmt.Sprintf("%s:%d", m.Cursor.GetInstanceId(), m.Cursor.GetSequence()), event, false
	})
}

// logs returns a page of the output (JSON), the stream of its messages (SSE)
// or only the output (text/plain).
func logs(r *request) error {
	offset, err := r.number("offset", 0, 64)
	if err != nil {
		return err
	}
	follow, err := r.flag("follow")
	if err != nil {
		return err
	}
	stream, text := r.accepts("text/event-stream"), r.accepts("text/plain")
	if !stream && !text {
		size, err := r.number("max_bytes", 64<<10, 32)
		if err != nil {
			return err
		}
		p, err := r.client.Logs.Get(r.Context(), r.PathValue("id"), offset, uint32(min(size, maxLogPage)))
		return answer(r, http.StatusOK, p, err)
	}
	if c := r.cursor(); stream && c != "" {
		if offset, err = strconv.ParseUint(c, 10, 64); err != nil {
			return integration.BadRequest("invalid cursor")
		}
	}
	s, err := r.client.Logs.StreamWithOptions(r.Context(), r.PathValue("id"), pawaanpu.LogOptions{Offset: offset, NoFollow: !follow && !stream})
	if err != nil {
		return err
	}
	defer s.Close()
	if stream {
		return sse(r, s.Recv, func(m *eventspb.LogMessage) (string, string, bool) {
			event := "chunk"
			switch {
			case m.GetGap() != nil:
				event = "gap"
			case m.GetEnd() != nil:
				event = "end"
			}
			return strconv.FormatUint(m.NextOffset, 10), event, event == "end"
		})
	}
	out := r.output("text/plain; charset=utf-8")
	for {
		m, err := s.Recv()
		if errors.Is(err, io.EOF) {
			out.headers()
			return nil
		}
		if err != nil {
			return err
		}
		if g := m.GetGap(); g != nil {
			_, err = fmt.Fprintf(out, "\n[%d bytes of the output are not available]\n", g.ToOffset-g.FromOffset)
		} else if c := m.GetChunk(); c != nil {
			_, err = out.Write(c.Data)
		}
		if err != nil {
			return nil // Client disconnected.
		}
		if follow {
			_ = out.c.Flush()
		}
	}
}

// terminalMessage is a text message of the WebSocket.
type terminalMessage struct {
	Type       string `json:"type"` // Client: resize, eof, detach. Server: gap, end, error, detached.
	Rows       uint32 `json:"rows,omitempty"`
	Cols       uint32 `json:"cols,omitempty"`
	ExitCode   *int32 `json:"exit_code,omitempty"`
	NextOffset uint64 `json:"next_offset,omitempty"`
	Message    string `json:"message,omitempty"`
}

// terminal connects a WebSocket to an execution. The binary messages of the
// client are the input; those of the server are the output, after a byte with
// the stream (1 stdout, 2 stderr, 3 terminal). The commands are JSON texts.
func terminal(r *request) error {
	offset, err := r.number("offset", 0, 64)
	if err != nil {
		return err
	}
	tail, err := r.flag("tail")
	if err != nil {
		return err
	}
	cancelOnDisconnect, err := r.flag("cancel_on_disconnect")
	if err != nil {
		return err
	}
	x, err := r.client.Execution.Status(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	// Accept verifies the Origin: the handshake isn't subject to the CORS.
	ws, err := websocket.Accept(r.w, r.Request, &websocket.AcceptOptions{Subprotocols: []string{terminalSubprotocol}})
	if err != nil {
		return nil // The answer was already sent.
	}
	defer ws.CloseNow()
	ws.SetReadLimit(maxInput)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	t, err := r.client.Terminal.Attach(ctx, x.ID, pawaanpu.AttachOptions{TTY: x.Tty, Offset: offset, Tail: tail,
		CancelOnDisconnect: cancelOnDisconnect})
	if err != nil {
		return closeTerminal(ctx, ws, err)
	}
	defer t.Close()

	go func() { // Input.
		for {
			kind, data, err := ws.Read(ctx)
			if err != nil {
				cancel()
				return
			}
			if kind == websocket.MessageBinary {
				_, err = t.Write(data)
			} else {
				var m terminalMessage
				if json.Unmarshal(data, &m) != nil {
					ws.Close(websocket.StatusUnsupportedData, "invalid message")
					cancel()
					return
				}
				switch m.Type {
				case "resize":
					err = t.Resize(m.Rows, m.Cols)
				case "eof":
					err = t.CloseStdin()
				case "detach":
					err = t.RequestDetach()
				}
			}
			if err != nil {
				return // The reason is returned by Recv.
			}
		}
	}()
	go func() { // A client that disappeared must be detected.
		tick := time.NewTicker(2 * keepalive)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			pctx, stop := context.WithTimeout(ctx, keepalive)
			err := ws.Ping(pctx)
			stop()
			if err != nil {
				cancel()
				return
			}
		}
	}()
	for {
		m, err := t.Recv()
		if err != nil {
			return closeTerminal(ctx, ws, err)
		}
		wctx, stop := context.WithTimeout(ctx, r.s.cfg.Limits.IdleTimeout)
		switch {
		case m.GetChunk() != nil:
			c := m.GetChunk()
			err = ws.Write(wctx, websocket.MessageBinary, append([]byte{byte(c.Stream)}, c.Data...))
		case m.GetGap() != nil:
			err = writeTerminal(wctx, ws, terminalMessage{Type: "gap", NextOffset: m.NextOffset})
		case m.GetEnd() != nil:
			err = writeTerminal(wctx, ws, terminalMessage{Type: "end", ExitCode: &m.GetEnd().ExitCode, NextOffset: m.NextOffset})
			if err == nil {
				err = ws.Close(websocket.StatusNormalClosure, "")
			}
			stop()
			return nil
		}
		stop()
		if err != nil {
			return nil
		}
	}
}

func writeTerminal(ctx context.Context, ws *websocket.Conn, m terminalMessage) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return ws.Write(ctx, websocket.MessageText, data)
}

func closeTerminal(ctx context.Context, ws *websocket.Conn, err error) error {
	if errors.Is(err, io.EOF) {
		_ = writeTerminal(ctx, ws, terminalMessage{Type: "detached"})
		ws.Close(websocket.StatusNormalClosure, "")
		return nil
	}
	e, _ := integration.AsHTTPError(err)
	_ = writeTerminal(ctx, ws, terminalMessage{Type: "error", Message: e.Message})
	ws.Close(websocket.StatusInternalError, "")
	return nil
}
