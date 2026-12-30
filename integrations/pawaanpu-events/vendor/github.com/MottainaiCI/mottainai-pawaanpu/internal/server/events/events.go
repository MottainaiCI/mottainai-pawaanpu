/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package events implements the services of the events and logs plane.
package events

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/core"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/execution"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/server/auth"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	batchSize   = 128
	readSize    = 64 << 10
	maxPageSize = 1 << 20
)

// Register adds all the services of the events plane.
func Register(c *core.Runtime) func(grpc.ServiceRegistrar) {
	bw := resources.NewBandwidth(uint64(c.Config.Planes.Events.LogBandwidthLimit))
	return func(r grpc.ServiceRegistrar) {
		eventspb.RegisterEventServiceServer(r, &eventService{core: c})
		eventspb.RegisterLogServiceServer(r, &logService{core: c, bandwidth: bw})
		eventspb.RegisterTerminalServiceServer(r, &terminalService{core: c, bandwidth: bw})
	}
}

type eventService struct {
	eventspb.UnimplementedEventServiceServer
	core *core.Runtime
}

type eventStream = grpc.ServerStreamingServer[eventspb.EventMessage]

func (s *eventService) SubscribeEvents(req *eventspb.SubscribeEventsRequest, stream eventStream) error {
	return s.subscribe(req, stream, true)
}

func (s *eventService) ReplayEvents(req *eventspb.SubscribeEventsRequest, stream eventStream) error {
	if !s.core.Config.Planes.Events.ReplayEnabled {
		return errs.Precondition("the replay of the events is disabled")
	}
	if req.After == nil {
		req.FromBeginning = true
	}
	return s.subscribe(req, stream, false)
}

func (s *eventService) WatchExecution(req *eventspb.WatchRequest, stream eventStream) error {
	if _, err := s.core.Executions.Get(auth.From(stream.Context()).Identity, req.ResourceId); err != nil {
		return err
	}
	return s.watch(&eventspb.EventFilter{ExecutionId: req.ResourceId}, req.After, stream)
}

func (s *eventService) WatchWorkspace(req *eventspb.WatchRequest, stream eventStream) error {
	if _, err := s.core.Workspaces.Get(auth.From(stream.Context()).Identity, req.ResourceId); err != nil {
		return err
	}
	return s.watch(&eventspb.EventFilter{WorkspaceId: req.ResourceId}, req.After, stream)
}

func (s *eventService) WatchTransfer(req *eventspb.WatchRequest, stream eventStream) error {
	if _, err := s.core.Transfers.Get(auth.From(stream.Context()).Identity, req.ResourceId); err != nil {
		return err
	}
	return s.watch(&eventspb.EventFilter{TransferId: req.ResourceId}, req.After, stream)
}

func (s *eventService) WatchRuntime(req *eventspb.WatchRuntimeRequest, stream eventStream) error {
	return s.watch(&eventspb.EventFilter{Types: []string{"runtime.*"}}, req.After, stream)
}

func (s *eventService) watch(f *eventspb.EventFilter, after *eventspb.Cursor, stream eventStream) error {
	return s.subscribe(&eventspb.SubscribeEventsRequest{Filter: f, After: after}, stream, true)
}

// subscribe sends the events from the ring. A slow client can only lose
// events, reported with a gap.
func (s *eventService) subscribe(req *eventspb.SubscribeEventsRequest, stream eventStream, follow bool) error {
	if !s.core.Subscribers.TryAcquire() {
		return errs.Exhausted("too many subscribers")
	}
	defer s.core.Subscribers.Release()
	ctx := stream.Context()
	id := auth.From(ctx).Identity
	cfg, em := s.core.Config.Planes.Events, s.core.Events

	cursor := func(seq uint64) *eventspb.Cursor {
		return &eventspb.Cursor{InstanceId: em.InstanceID(), Sequence: seq}
	}
	gap := func(r eventspb.Gap_Reason, from, to uint64) error {
		return stream.Send(&eventspb.EventMessage{Cursor: cursor(to), Message: &eventspb.EventMessage_Gap{
			Gap: &eventspb.Gap{Reason: r, FromSequence: from, ToSequence: to}}})
	}

	pos, end := em.Last(), em.Last()
	reason := eventspb.Gap_REASON_RETENTION
	switch a := req.After; {
	case a != nil && a.InstanceId != em.InstanceID():
		// The events of the previous instance are lost.
		pos = 0
		if !cfg.ReplayEnabled {
			pos = end
		}
		if err := gap(eventspb.Gap_REASON_INSTANCE_CHANGED, 0, pos); err != nil {
			return err
		}
	case a != nil && a.Sequence > end:
		return errs.Invalid("cursor not valid")
	case a != nil && !cfg.ReplayEnabled:
		if a.Sequence < end {
			if err := gap(reason, a.Sequence+1, end); err != nil {
				return err
			}
		}
	case a != nil:
		pos = a.Sequence
	case req.FromBeginning && cfg.ReplayEnabled:
		pos = 0
	}
	// Tell the position to the client, also without events.
	if err := stream.Send(&eventspb.EventMessage{Cursor: cursor(pos),
		Message: &eventspb.EventMessage_Heartbeat{Heartbeat: &eventspb.Heartbeat{}}}); err != nil {
		return err
	}

	heartbeat := time.NewTicker(cfg.HeartbeatInterval)
	defer heartbeat.Stop()
	for {
		b := em.Read(pos, batchSize)
		if b.Oldest > pos+1 {
			if reason == eventspb.Gap_REASON_SLOW_CONSUMER && cfg.SlowConsumer == "disconnect" {
				return errs.Exhausted("the client is too slow")
			}
			s.core.Metrics.Dropped(b.Oldest - 1 - pos)
			if err := gap(reason, pos+1, b.Oldest-1); err != nil {
				return err
			}
			pos = b.Oldest - 1
		}
		for _, e := range b.Entries {
			pos = e.Event.Sequence
			if !follow && pos > end {
				return nil
			}
			if (e.Owner != "" && !id.CanAccess(e.Owner)) || !events.Match(req.Filter, e.Event) {
				continue
			}
			if err := stream.Send(&eventspb.EventMessage{Cursor: cursor(pos),
				Message: &eventspb.EventMessage_Event{Event: e.Event}}); err != nil {
				return err
			}
			if pos > end { // Not a replay.
				s.core.Metrics.Delivered(e.Event)
			}
		}
		if len(b.Entries) > 0 {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			continue
		}
		if !follow {
			return nil
		}
		// From now on the events are lost only if the client is slow.
		reason = eventspb.Gap_REASON_SLOW_CONSUMER
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-b.Notify:
		case <-heartbeat.C:
			if err := stream.Send(&eventspb.EventMessage{Cursor: cursor(pos),
				Message: &eventspb.EventMessage_Heartbeat{Heartbeat: &eventspb.Heartbeat{}}}); err != nil {
				return err
			}
		}
	}
}

type logService struct {
	eventspb.UnimplementedLogServiceServer
	core      *core.Runtime
	bandwidth *resources.Bandwidth
}

func (s *logService) StreamExecutionLogs(req *eventspb.StreamExecutionLogsRequest,
	stream grpc.ServerStreamingServer[eventspb.LogMessage]) error {
	e, err := s.core.Executions.Get(auth.From(stream.Context()).Identity, req.ExecutionId)
	if err != nil {
		return err
	}
	if !s.core.Subscribers.TryAcquire() {
		return errs.Exhausted("too many subscribers")
	}
	defer s.core.Subscribers.Release()
	return streamLog(stream.Context(), e, s.bandwidth, req, stream.Send)
}

func logError(err error, id string) error {
	if errors.Is(err, os.ErrNotExist) {
		return errs.NotFound("log of the execution", id)
	}
	return errs.FromOS(err)
}

func chunk(r *logRecord) *eventspb.LogMessage {
	return &eventspb.LogMessage{NextOffset: r.next, Message: &eventspb.LogMessage_Chunk{Chunk: &eventspb.LogChunk{
		Stream: r.Stream, Data: r.Data, Timestamp: timestamppb.New(r.Time), Offset: r.Offset}}}
}

func logGap(from, to uint64) *eventspb.LogMessage {
	return &eventspb.LogMessage{NextOffset: to, Message: &eventspb.LogMessage_Gap{
		Gap: &eventspb.LogGap{FromOffset: from, ToOffset: to}}}
}

// streamLog sends the log of an execution from its spool.
func streamLog(ctx context.Context, e *execution.Execution, bw *resources.Bandwidth,
	req *eventspb.StreamExecutionLogsRequest, send func(*eventspb.LogMessage) error) error {
	streams := map[eventspb.LogStream]bool{}
	for _, s := range req.Streams {
		streams[s] = true
	}
	l := e.Log()
	pos, err := l.Align(req.Offset)
	if err != nil {
		return errs.Invalid("%s", err)
	}
	if req.Tail {
		pos = l.End()
	}
	for {
		p, err := l.Read(pos, readSize)
		if err != nil {
			return logError(err, e.ID)
		}
		if p.GapTo > p.GapFrom {
			if err := send(logGap(p.GapFrom, p.GapTo)); err != nil {
				return err
			}
		}
		for i := range p.Records {
			r := newRecord(&p.Records[i])
			if len(streams) > 0 && !streams[r.Stream] {
				continue
			}
			if err := bw.Wait(ctx, len(r.Data)); err != nil {
				return err
			}
			if err := send(chunk(r)); err != nil {
				return err
			}
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if p.EOF {
			select {
			case <-e.Done(): // The exit code is defined just after the log.
			case <-ctx.Done():
				return context.Cause(ctx)
			}
			return send(&eventspb.LogMessage{NextOffset: p.Next, Message: &eventspb.LogMessage_End{
				End: &eventspb.LogEnd{ExitCode: e.Proto().ExitCode, DroppedBytes: p.Dropped}}})
		}
		if len(p.Records) == 0 && p.Next == pos {
			if !req.Follow {
				return nil
			}
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case <-p.Notify:
			}
		}
		pos = p.Next
	}
}

func (s *logService) GetExecutionLogs(ctx context.Context, req *eventspb.GetExecutionLogsRequest) (*eventspb.GetExecutionLogsResponse, error) {
	e, err := s.core.Executions.Get(auth.From(ctx).Identity, req.ExecutionId)
	if err != nil {
		return nil, err
	}
	size := int(min(req.MaxBytes, maxPageSize))
	if size == 0 {
		size = readSize
	}
	pos, err := e.Log().Align(req.Offset)
	if err != nil {
		return nil, errs.Invalid("%s", err)
	}
	p, err := e.Log().Read(pos, size)
	if err != nil {
		return nil, logError(err, e.ID)
	}
	ans := &eventspb.GetExecutionLogsResponse{NextOffset: p.Next, Eof: p.EOF}
	if p.GapTo > p.GapFrom {
		ans.Messages = append(ans.Messages, logGap(p.GapFrom, p.GapTo))
	}
	for i := range p.Records {
		ans.Messages = append(ans.Messages, chunk(newRecord(&p.Records[i])))
	}
	return ans, nil
}

func (s *logService) StreamRuntimeLogs(req *eventspb.StreamRuntimeLogsRequest,
	stream grpc.ServerStreamingServer[eventspb.RuntimeLogMessage]) error {
	ctx := stream.Context()
	if !auth.From(ctx).Identity.RuntimeAdmin() {
		return status.Error(codes.PermissionDenied, "only for the administrators")
	}
	if !s.core.Subscribers.TryAcquire() {
		return errs.Exhausted("too many subscribers")
	}
	defer s.core.Subscribers.Release()
	for pos := uint64(0); ; {
		lines, last, dropped, notify := s.core.RuntimeLog.Read(pos)
		for _, l := range lines {
			if err := stream.Send(&eventspb.RuntimeLogMessage{Line: l, Dropped: dropped}); err != nil {
				return err
			}
			dropped = 0
		}
		pos = last
		if !req.Follow {
			return nil
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-notify:
		}
	}
}

type terminalService struct {
	eventspb.UnimplementedTerminalServiceServer
	core      *core.Runtime
	bandwidth *resources.Bandwidth
}

type terminalStream = grpc.BidiStreamingServer[eventspb.TerminalInput, eventspb.LogMessage]

func (s *terminalService) AttachTerminal(stream terminalStream) error { return s.attach(stream, true) }

func (s *terminalService) AttachProcess(stream terminalStream) error { return s.attach(stream, false) }

var errDetached = errors.New("detached")

// attach connects a client to an execution. The output is read from the log:
// the execution doesn't depend on the client.
func (s *terminalService) attach(stream terminalStream, tty bool) error {
	if !s.core.Terminals.TryAcquire() {
		return errs.Exhausted("too many terminal sessions")
	}
	defer s.core.Terminals.Release()
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	req := first.GetAttach()
	if req == nil {
		return errs.Invalid("the first message must be the attach request")
	}
	id := auth.From(stream.Context()).Identity
	e, err := s.core.Executions.Get(id, req.ExecutionId)
	if err != nil {
		return err
	}
	if e.TTY() != tty {
		return errs.Precondition("use AttachTerminal for the executions with a terminal, AttachProcess for the others")
	}

	ctx, cancel := context.WithCancelCause(stream.Context())
	defer cancel(nil)
	go func() { cancel(s.input(ctx, stream, e)) }()
	err = streamLog(ctx, e, s.bandwidth, &eventspb.StreamExecutionLogsRequest{
		Offset: req.Offset, Tail: req.Tail, Follow: true}, stream.Send)
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, errDetached):
		return nil
	case cause != nil:
		err = cause
	}
	if err != nil && req.CancelOnDisconnect {
		_, _ = s.core.Executions.Cancel(id, e.ID, nil)
	}
	return err
}

// input processes the messages of the client. It returns nil only when the
// client closes its side, to continue to send the output.
func (s *terminalService) input(ctx context.Context, stream terminalStream, e *execution.Execution) error {
	for {
		m, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			<-ctx.Done()
			return context.Cause(ctx)
		}
		if err != nil {
			return err
		}
		switch i := m.Input.(type) {
		case *eventspb.TerminalInput_Stdin:
			err = e.WriteStdin(ctx, i.Stdin)
		case *eventspb.TerminalInput_StdinEof:
			err = e.CloseStdin(ctx)
		case *eventspb.TerminalInput_Resize:
			err = e.Resize(i.Resize.Rows, i.Resize.Cols)
		case *eventspb.TerminalInput_Detach:
			return errDetached
		default:
			err = errs.Invalid("unexpected message")
		}
		if errors.Is(err, execution.ErrStdinClosed) {
			continue // The output is still available, like with a shell pipe.
		}
		if err != nil {
			select {
			case <-e.Done(): // The output and the exit code are more important.
				<-ctx.Done()
				return context.Cause(ctx)
			default:
			}
			return err
		}
	}
}
