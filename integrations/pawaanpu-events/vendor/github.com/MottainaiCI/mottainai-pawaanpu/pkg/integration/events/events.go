/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package events forwards the events of a runtime to external systems. The
// Events Plane remains the source: the position of what was delivered is stored
// here, and after a failure the events are requested again from it. The delivery
// is at-least-once: a duplicate has the same id.
package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"time"

	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"google.golang.org/protobuf/encoding/protojson"
)

// TypePrefix is the prefix of the types of the messages.
const TypePrefix = "io.mottainai.pawaanpu."

// Message is an event in the JSON format of CloudEvents 1.0.
type Message struct {
	SpecVersion     string          `json:"specversion"`
	ID              string          `json:"id"`     // <instance>:<sequence>, the same for the duplicates.
	Source          string          `json:"source"` // pawaanpu://runtimes/<id> or pawaanpu://hosts/<name>
	Type            string          `json:"type"`
	Subject         string          `json:"subject,omitempty"`
	Time            time.Time       `json:"time"`
	DataContentType string          `json:"datacontenttype"`
	Data            json.RawMessage `json:"data"`

	Runtime  string            `json:"-"`
	Event    *eventspb.Event   `json:"-"` // nil for a gap.
	Severity eventspb.Severity `json:"-"`
	cursor   *eventspb.Cursor
}

// Sink is an external system. Send can be called again with the same message.
type Sink interface {
	Send(ctx context.Context, m *Message) error
	Close() error
}

type permanent struct{ error }

func (p permanent) Unwrap() error { return p.error }

// Permanent marks an error that can't be solved by a new attempt: the message
// is discarded.
func Permanent(err error) error { return permanent{err} }

type retryAfter struct {
	error
	d time.Duration
}

func (r retryAfter) Unwrap() error { return r.error }

// Stream is a subscription of the SDK.
type Stream interface {
	Recv() (*eventspb.EventMessage, error)
	Close()
}

// Open creates a subscription after the cursor, nil for the first time.
type Open func(ctx context.Context, after *eventspb.Cursor) (Stream, error)

// Options of a forwarder.
type Options struct {
	Runtime string // Or the name of the host.
	// Source of the messages, default pawaanpu://runtimes/<Runtime>.
	Source string
	// Cursor is the file with the position. Empty: only in memory.
	Cursor string
	// Queue is the number of events in memory: if it's full the forwarder
	// stops reading and the events remain on the runtime.
	Queue int
	// MaxAttempts before the event is discarded. 0: no limit.
	MaxAttempts int
	MinBackoff  time.Duration
	MaxBackoff  time.Duration
	SendTimeout time.Duration
	Log         *slog.Logger
}

// Stats is the state of the delivery.
type Stats struct {
	Connected     bool      `json:"connected"`
	Queued        int       `json:"queued"`
	Delivered     uint64    `json:"delivered"`
	Retries       uint64    `json:"retries"`
	Discarded     uint64    `json:"discarded"`
	Gaps          uint64    `json:"gaps"`
	LastError     string    `json:"last_error,omitempty"`
	LastDelivered time.Time `json:"last_delivered"`
	Cursor        string    `json:"cursor,omitempty"`
}

// Forwarder sends the events of a runtime to a sink, in order.
type Forwarder struct {
	open Open
	sink Sink
	o    Options

	mu     sync.Mutex
	stats  Stats
	cursor *eventspb.Cursor // Of the last message delivered or discarded.
	saved  *eventspb.Cursor
	queue  chan *Message
}

// NewForwarder creates a forwarder and loads its position.
func NewForwarder(open Open, sink Sink, o Options) (*Forwarder, error) {
	if o.Queue <= 0 {
		o.Queue = 256
	}
	if o.MinBackoff <= 0 {
		o.MinBackoff = time.Second
	}
	if o.MaxBackoff < o.MinBackoff {
		o.MaxBackoff = max(time.Minute, o.MinBackoff)
	}
	if o.SendTimeout <= 0 {
		o.SendTimeout = 15 * time.Second
	}
	if o.Source == "" {
		o.Source = "pawaanpu://runtimes/" + o.Runtime
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	f := &Forwarder{open: open, sink: sink, o: o, queue: make(chan *Message, o.Queue)}
	if o.Cursor != "" {
		data, err := os.ReadFile(o.Cursor)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if err == nil {
			f.cursor = &eventspb.Cursor{}
			if err := protojson.Unmarshal(data, f.cursor); err != nil {
				return nil, fmt.Errorf("invalid position on %s: %w", o.Cursor, err)
			}
			f.saved = f.cursor
		}
	}
	return f, nil
}

// Stats returns the state of the delivery.
func (f *Forwarder) Stats() Stats {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.stats
	s.Queued = len(f.queue)
	if f.cursor != nil {
		s.Cursor = fmt.Sprintf("%s:%d", f.cursor.InstanceId, f.cursor.Sequence)
	}
	return s
}

func (f *Forwarder) update(u func(*Stats)) { f.mu.Lock(); defer f.mu.Unlock(); u(&f.stats) }

// save writes the position. After a crash the last events are sent again.
func (f *Forwarder) save() {
	f.mu.Lock()
	c := f.cursor
	f.mu.Unlock()
	if f.o.Cursor == "" || c == nil || c == f.saved {
		return
	}
	data, err := protojson.Marshal(c)
	if err == nil {
		tmp := f.o.Cursor + ".tmp"
		if err = os.MkdirAll(filepath.Dir(tmp), 0700); err == nil {
			if err = os.WriteFile(tmp, data, 0600); err == nil {
				err = os.Rename(tmp, f.o.Cursor)
			}
		}
	}
	if err != nil {
		f.o.Log.Error("error on save the position", "error", err)
		return
	}
	f.saved = c
}

func (f *Forwarder) backoff(n int) time.Duration {
	d := f.o.MaxBackoff
	if n < 16 {
		d = min(f.o.MinBackoff<<n, f.o.MaxBackoff)
	}
	return d/2 + rand.N(d/2+1)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Run forwards the events until the end of the context.
func (f *Forwarder) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	defer f.save()
	wg.Add(1)
	go func() { defer wg.Done(); f.read(ctx) }()
	save := time.NewTicker(time.Second)
	defer save.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-save.C:
			f.save()
		case m := <-f.queue:
			if !f.deliver(ctx, m) {
				return
			}
			f.mu.Lock()
			f.cursor = m.cursor
			f.mu.Unlock()
		}
	}
}

func (f *Forwarder) read(ctx context.Context) {
	f.mu.Lock()
	after := f.cursor
	f.mu.Unlock()
	for n := 0; ctx.Err() == nil; n++ {
		s, err := f.open(ctx, after)
		if err == nil {
			f.update(func(s *Stats) { s.Connected = true })
			for {
				var m *eventspb.EventMessage
				if m, err = s.Recv(); err != nil {
					break
				}
				n = 0
				msg, cerr := f.message(m)
				if cerr != nil {
					f.o.Log.Error("event not valid", "error", cerr)
					continue
				}
				if msg == nil {
					continue
				}
				select {
				case f.queue <- msg:
					after = m.Cursor
				case <-ctx.Done():
				}
				if ctx.Err() != nil {
					break
				}
			}
			s.Close()
			if errors.Is(err, io.EOF) {
				err = nil
			}
		}
		f.update(func(s *Stats) {
			if s.Connected = false; err != nil && ctx.Err() == nil {
				s.LastError = err.Error()
			}
		})
		if ctx.Err() == nil {
			f.o.Log.Warn("events interrupted", "runtime", f.o.Runtime, "error", err)
			sleep(ctx, f.backoff(n))
		}
	}
}

func (f *Forwarder) message(m *eventspb.EventMessage) (*Message, error) {
	ans := &Message{SpecVersion: "1.0", Source: f.o.Source, DataContentType: "application/json",
		ID: fmt.Sprintf("%s:%d", m.Cursor.GetInstanceId(), m.Cursor.GetSequence()), Runtime: f.o.Runtime, cursor: m.Cursor}
	var err error
	o := protojson.MarshalOptions{UseProtoNames: true}
	switch {
	case m.GetEvent() != nil:
		e := m.GetEvent()
		ans.Type, ans.Subject, ans.Time, ans.Event, ans.Severity = TypePrefix+e.Type, e.ResourceId, e.Timestamp.AsTime(), e, e.Severity
		ans.Data, err = o.Marshal(e)
	case m.GetGap() != nil:
		// The external system must know that some events were lost.
		f.update(func(s *Stats) { s.Gaps++ })
		ans.Type, ans.Time, ans.Severity = TypePrefix+"gap", time.Now().UTC(), eventspb.Severity_SEVERITY_WARNING
		ans.ID += ":gap"
		ans.Data, err = o.Marshal(m.GetGap())
	default:
		return nil, nil
	}
	return ans, err
}

// deliver returns false only if the context is ended.
func (f *Forwarder) deliver(ctx context.Context, m *Message) bool {
	for n := 1; ; n++ {
		sctx, cancel := context.WithTimeout(ctx, f.o.SendTimeout)
		err := f.sink.Send(sctx, m)
		cancel()
		if err == nil {
			f.update(func(s *Stats) { s.Delivered++; s.LastDelivered = time.Now().UTC() })
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		var p permanent
		if errors.As(err, &p) || f.o.MaxAttempts > 0 && n >= f.o.MaxAttempts {
			f.update(func(s *Stats) { s.Discarded++; s.LastError = err.Error() })
			f.o.Log.Error("event discarded", "runtime", f.o.Runtime, "id", m.ID, "attempts", n, "error", err)
			return true
		}
		f.update(func(s *Stats) { s.Retries++; s.LastError = err.Error() })
		d := f.backoff(n - 1)
		var r retryAfter
		if errors.As(err, &r) {
			d = max(d, min(r.d, 10*f.o.MaxBackoff))
		}
		f.o.Log.Warn("event not delivered", "runtime", f.o.Runtime, "id", m.ID, "attempt", n, "error", err)
		if !sleep(ctx, d) {
			return false
		}
	}
}
