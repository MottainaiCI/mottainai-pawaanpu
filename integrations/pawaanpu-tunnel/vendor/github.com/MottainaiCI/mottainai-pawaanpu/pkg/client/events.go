/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package pawaanpu

import (
	"context"
	"errors"
	"io"

	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"google.golang.org/grpc"
)

// LogsClient reads the output of the executions.
type LogsClient struct {
	c   *Client
	rpc eventspb.LogServiceClient
}

// LogOptions selects the output to read.
type LogOptions struct {
	// Offset is the next offset of a previous read.
	Offset uint64
	// Tail skips the output already available.
	Tail bool
	// NoFollow ends when the output available is finished.
	NoFollow bool
	Streams  []eventspb.LogStream
}

// LogStream is the output of an execution. It isn't safe for concurrent use.
type LogStream struct {
	c      *Client
	ctx    context.Context
	cancel context.CancelFunc
	open   func(context.Context, *eventspb.StreamExecutionLogsRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[eventspb.LogMessage], error)
	req    *eventspb.StreamExecutionLogsRequest
	stream grpc.ServerStreamingClient[eventspb.LogMessage]
	retry  retry
	end    *eventspb.LogEnd
}

// Stream returns the output of an execution from the beginning until its end.
func (l *LogsClient) Stream(ctx context.Context, executionID string) (*LogStream, error) {
	return l.StreamWithOptions(ctx, executionID, LogOptions{})
}

func (l *LogsClient) StreamWithOptions(ctx context.Context, executionID string, o LogOptions) (*LogStream, error) {
	s := &LogStream{c: l.c, open: l.rpc.StreamExecutionLogs, retry: retry{c: l.c},
		req: &eventspb.StreamExecutionLogsRequest{ExecutionId: executionID, Offset: o.Offset,
			Follow: !o.NoFollow, Streams: o.Streams, Tail: o.Tail}}
	s.ctx, s.cancel = context.WithCancel(ctx)
	return s, nil
}

// Recv returns the next message: a chunk, a gap or, the last one, the end. If
// the connection is interrupted it continues from the last offset. It returns
// io.EOF after the last message.
func (s *LogStream) Recv() (*eventspb.LogMessage, error) {
	for {
		if s.end != nil {
			return nil, io.EOF
		}
		var err error
		if s.stream == nil {
			s.stream, err = s.open(s.ctx, s.req)
		}
		if err == nil {
			var m *eventspb.LogMessage
			if m, err = s.stream.Recv(); err == nil {
				s.retry.ok()
				s.req.Offset, s.req.Tail = m.NextOffset, false
				s.end = m.GetEnd()
				return m, nil
			}
		}
		s.stream = nil
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		if !s.retry.again(s.ctx, err) {
			return nil, wrapError(err)
		}
	}
}

// Offset returns the offset of the next message.
func (s *LogStream) Offset() uint64 { return s.req.Offset }

// Close interrupts the stream. The execution isn't modified.
func (s *LogStream) Close() { s.cancel() }

// Copy writes the output until the end of the execution. onGap, optional, is
// called for the output lost.
func (l *LogsClient) Copy(ctx context.Context, executionID string, stdout, stderr io.Writer,
	onGap func(*eventspb.LogGap)) (*eventspb.LogEnd, error) {
	s, err := l.Stream(ctx, executionID)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	for {
		m, err := s.Recv()
		if err != nil {
			return nil, err
		}
		if g := m.GetGap(); g != nil && onGap != nil {
			onGap(g)
		}
		if e := m.GetEnd(); e != nil {
			return e, nil
		}
		if c := m.GetChunk(); c != nil {
			w := stdout
			if c.Stream == eventspb.LogStream_LOG_STREAM_STDERR {
				w = stderr
			}
			if _, err := w.Write(c.Data); err != nil {
				return nil, err
			}
		}
	}
}

// Get returns a page of the output, of about maxBytes.
func (l *LogsClient) Get(ctx context.Context, executionID string, offset uint64, maxBytes uint32) (*eventspb.GetExecutionLogsResponse, error) {
	return call(l.c, ctx, l.rpc.GetExecutionLogs, &eventspb.GetExecutionLogsRequest{
		ExecutionId: executionID, Offset: offset, MaxBytes: maxBytes})
}

// Runtime calls f for every line of the log of the daemon. It's available
// only for the administrators.
func (l *LogsClient) Runtime(ctx context.Context, follow bool, f func(line string) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s, err := l.rpc.StreamRuntimeLogs(ctx, &eventspb.StreamRuntimeLogsRequest{Follow: follow})
	if err != nil {
		return wrapError(err)
	}
	for {
		m, err := s.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return wrapError(err)
		}
		if err := f(m.Line); err != nil {
			return err
		}
	}
}

// EventsClient receives the events of the runtime.
type EventsClient struct {
	c   *Client
	rpc eventspb.EventServiceClient
}

// EventStream is a subscription. It isn't safe for concurrent use.
type EventStream struct {
	c      *Client
	ctx    context.Context
	cancel context.CancelFunc
	open   func(context.Context, *eventspb.SubscribeEventsRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[eventspb.EventMessage], error)
	req    *eventspb.SubscribeEventsRequest
	stream grpc.ServerStreamingClient[eventspb.EventMessage]
	retry  retry
}

// Subscribe receives the events selected by the filter, after the cursor or,
// if nil, only the new ones.
func (e *EventsClient) Subscribe(ctx context.Context, filter *eventspb.EventFilter, after *eventspb.Cursor) (*EventStream, error) {
	return e.stream(ctx, e.rpc.SubscribeEvents, &eventspb.SubscribeEventsRequest{Filter: filter, After: after})
}

// Replay returns the events still available after the cursor, or all of them,
// and ends with io.EOF.
func (e *EventsClient) Replay(ctx context.Context, filter *eventspb.EventFilter, after *eventspb.Cursor) (*EventStream, error) {
	return e.stream(ctx, e.rpc.ReplayEvents, &eventspb.SubscribeEventsRequest{Filter: filter, After: after, FromBeginning: after == nil})
}

func (e *EventsClient) stream(ctx context.Context,
	open func(context.Context, *eventspb.SubscribeEventsRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[eventspb.EventMessage], error),
	req *eventspb.SubscribeEventsRequest) (*EventStream, error) {
	s := &EventStream{c: e.c, open: open, req: req, retry: retry{c: e.c}}
	s.ctx, s.cancel = context.WithCancel(ctx)
	// The first message is the position: from here no event is lost.
	var err error
	if s.stream, err = open(s.ctx, req); err == nil {
		var m *eventspb.EventMessage
		if m, err = s.stream.Recv(); err == nil {
			if m.GetHeartbeat() != nil {
				req.After, req.FromBeginning = m.Cursor, false
				return s, nil
			}
			// A gap: it will be received again by Recv.
			s.stream = nil
			return s, nil
		}
	}
	s.cancel()
	return nil, wrapError(err)
}

// Recv returns the next event or gap. If the connection is interrupted it
// continues from the last event received, without duplicates.
func (s *EventStream) Recv() (*eventspb.EventMessage, error) {
	for {
		var err error
		if s.stream == nil {
			s.stream, err = s.open(s.ctx, s.req)
		}
		if err == nil {
			var m *eventspb.EventMessage
			if m, err = s.stream.Recv(); err == nil {
				s.retry.ok()
				last := s.req.After
				duplicate := m.GetEvent() != nil && last != nil &&
					last.InstanceId == m.Cursor.InstanceId && m.Cursor.Sequence <= last.Sequence
				if !duplicate {
					s.req.After, s.req.FromBeginning = m.Cursor, false
				}
				if duplicate || m.GetHeartbeat() != nil {
					continue
				}
				return m, nil
			}
		}
		s.stream = nil
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		if !s.retry.again(s.ctx, err) {
			return nil, wrapError(err)
		}
	}
}

// Cursor returns the position, to continue later with Subscribe.
func (s *EventStream) Cursor() *eventspb.Cursor { return s.req.After }

// Close ends the subscription.
func (s *EventStream) Close() { s.cancel() }

// TerminalClient attaches to the running executions.
type TerminalClient struct {
	c   *Client
	rpc eventspb.TerminalServiceClient
}

// AttachOptions of a terminal.
type AttachOptions struct {
	// TTY must be the same of the execution.
	TTY    bool
	Offset uint64
	// Tail skips the output already available.
	Tail bool
	// CancelOnDisconnect stops the execution if the client is disconnected
	// without a Detach.
	CancelOnDisconnect bool
}

// Terminal is a client attached to an execution. If the connection is
// interrupted it's not restored automatically, because the runtime could have
// received only a part of the input: attach again from Offset.
type Terminal struct {
	stream grpc.BidiStreamingClient[eventspb.TerminalInput, eventspb.LogMessage]
	cancel context.CancelFunc
	offset uint64
}

func (t *TerminalClient) Attach(ctx context.Context, executionID string, o AttachOptions) (*Terminal, error) {
	ctx, cancel := context.WithCancel(ctx)
	open := t.rpc.AttachProcess
	if o.TTY {
		open = t.rpc.AttachTerminal
	}
	s, err := open(ctx)
	if err == nil {
		err = s.Send(&eventspb.TerminalInput{Input: &eventspb.TerminalInput_Attach{Attach: &eventspb.AttachRequest{
			ExecutionId: executionID, Offset: o.Offset, Tail: o.Tail, CancelOnDisconnect: o.CancelOnDisconnect}}})
	}
	if err != nil {
		cancel()
		return nil, wrapError(err)
	}
	return &Terminal{stream: s, cancel: cancel, offset: o.Offset}, nil
}

// Recv returns the output, like LogStream.Recv.
func (t *Terminal) Recv() (*eventspb.LogMessage, error) {
	m, err := t.stream.Recv()
	if errors.Is(err, io.EOF) {
		return nil, io.EOF
	}
	if err != nil {
		return nil, wrapError(err)
	}
	t.offset = m.NextOffset
	return m, nil
}

// Offset returns the offset of the next message.
func (t *Terminal) Offset() uint64 { return t.offset }

// Write sends the input. The methods that send can't be used by more
// goroutines at the same time.
func (t *Terminal) Write(p []byte) (int, error) {
	const size = 32 << 10
	for n := 0; n < len(p); n += size {
		data := append([]byte(nil), p[n:min(n+size, len(p))]...)
		if err := t.stream.Send(&eventspb.TerminalInput{Input: &eventspb.TerminalInput_Stdin{Stdin: data}}); err != nil {
			return n, wrapError(err)
		}
	}
	return len(p), nil
}

// CloseStdin closes the stdin of an execution without a TTY.
func (t *Terminal) CloseStdin() error {
	return wrapError(t.stream.Send(&eventspb.TerminalInput{Input: &eventspb.TerminalInput_StdinEof{StdinEof: true}}))
}

func (t *Terminal) Resize(rows, cols uint32) error {
	return wrapError(t.stream.Send(&eventspb.TerminalInput{Input: &eventspb.TerminalInput_Resize{
		Resize: &eventspb.Resize{Rows: rows, Cols: cols}}}))
}

// RequestDetach asks to leave the execution running, without waiting: Recv
// returns io.EOF when it's done. It's for the clients with a goroutine on Recv.
func (t *Terminal) RequestDetach() error {
	return wrapError(t.stream.Send(&eventspb.TerminalInput{Input: &eventspb.TerminalInput_Detach{Detach: true}}))
}

// Detach leaves the execution running. It must not be used with a concurrent
// Recv.
func (t *Terminal) Detach() error {
	defer t.cancel()
	if err := t.RequestDetach(); err != nil {
		return err
	}
	for {
		if _, err := t.stream.Recv(); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return wrapError(err)
		}
	}
}

// Close disconnects the client.
func (t *Terminal) Close() { t.cancel() }
