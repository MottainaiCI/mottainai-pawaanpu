/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"google.golang.org/protobuf/types/known/timestamppb"
)

// source is a runtime with the events 1..n.
type source struct {
	mu   sync.Mutex
	n    uint64
	read uint64
}

type stream struct {
	s    *source
	ctx  context.Context
	next uint64
}

func (s *source) open(ctx context.Context, after *eventspb.Cursor) (Stream, error) {
	return &stream{s, ctx, after.GetSequence() + 1}, nil
}

func (s *source) add(n uint64)    { s.mu.Lock(); defer s.mu.Unlock(); s.n += n }
func (s *source) highest() uint64 { s.mu.Lock(); defer s.mu.Unlock(); return s.read }

func (s *stream) Recv() (*eventspb.EventMessage, error) {
	for {
		s.s.mu.Lock()
		ok := s.next <= s.s.n
		if ok {
			s.s.read = max(s.s.read, s.next)
		}
		s.s.mu.Unlock()
		if ok {
			break
		}
		select {
		case <-s.ctx.Done():
			return nil, s.ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
	n := s.next
	s.next++
	return &eventspb.EventMessage{Cursor: &eventspb.Cursor{InstanceId: "i", Sequence: n}, Message: &eventspb.EventMessage_Event{
		Event: &eventspb.Event{Type: "execution.started", Sequence: n, Timestamp: timestamppb.Now(), ResourceId: "exec-1", ExecutionId: "exec-1"}}}, nil
}

func (s *stream) Close() {}

type sink struct {
	mu  sync.Mutex
	ids []string
	err func(n int, m *Message) error
	n   int
}

func (s *sink) Send(ctx context.Context, m *Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	if s.err != nil {
		if err := s.err(s.n, m); err != nil {
			return err
		}
	}
	s.ids = append(s.ids, m.ID)
	return nil
}

func (s *sink) Close() error   { return nil }
func (s *sink) list() []string { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.ids) }

func start(t *testing.T, src *source, s Sink, o Options) (*Forwarder, func()) {
	o.Runtime = "vm1"
	if o.MinBackoff == 0 {
		o.MinBackoff, o.MaxBackoff = time.Millisecond, 5*time.Millisecond
	}
	f, err := NewForwarder(src.open, s, o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	stop := sync.OnceFunc(func() { cancel(); <-done })
	t.Cleanup(stop)
	return f, stop
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 1000; i++ {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

func expected(from, to int) (ans []string) {
	for i := from; i <= to; i++ {
		ans = append(ans, fmt.Sprintf("i:%d", i))
	}
	return
}

// The failures of the sink are retried in order and the position survives to a
// restart.
func TestDelivery(t *testing.T) {
	src := &source{n: 20}
	cursor := filepath.Join(t.TempDir(), "vm1", "s.json")
	s := &sink{err: func(n int, _ *Message) error {
		if n%3 == 0 {
			return errors.New("not available")
		}
		return nil
	}}
	f, stop := start(t, src, s, Options{Cursor: cursor})
	eventually(t, "events", func() bool { return f.Stats().Delivered == 20 })
	if !slices.Equal(s.list(), expected(1, 20)) || f.Stats().Retries == 0 || f.Stats().Discarded != 0 {
		t.Errorf("unexpected delivery %v %+v", s.list(), f.Stats())
	}
	stop()
	src.add(5)
	s = &sink{}
	f, _ = start(t, src, s, Options{Cursor: cursor})
	eventually(t, "events after the restart", func() bool { return f.Stats().Delivered == 5 })
	if !slices.Equal(s.list(), expected(21, 25)) {
		t.Errorf("unexpected events %v", s.list())
	}
}

// With a sink not available the memory is bounded and nothing is lost.
func TestBackpressure(t *testing.T) {
	src := &source{n: 1000}
	block := make(chan struct{})
	s := &sink{err: func(int, *Message) error {
		select {
		case <-block:
			return nil
		default:
			return errors.New("down")
		}
	}}
	f, _ := start(t, src, s, Options{Queue: 10})
	eventually(t, "queue full", func() bool { return f.Stats().Queued == 10 })
	time.Sleep(50 * time.Millisecond)
	if n := src.highest(); n > 13 {
		t.Errorf("%d events read with a queue of 10", n)
	}
	close(block)
	eventually(t, "events", func() bool { return f.Stats().Delivered == 1000 })
	if !slices.Equal(s.list(), expected(1, 1000)) {
		t.Error("events lost or not in order")
	}
}

func TestDiscarded(t *testing.T) {
	src := &source{n: 3}
	s := &sink{err: func(_ int, m *Message) error {
		switch m.ID {
		case "i:1":
			return Permanent(errors.New("invalid"))
		case "i:2":
			return errors.New("always")
		}
		return nil
	}}
	f, _ := start(t, src, s, Options{MaxAttempts: 4})
	eventually(t, "event", func() bool { return f.Stats().Delivered == 1 })
	if st := f.Stats(); st.Discarded != 2 || st.Retries != 3 {
		t.Errorf("unexpected stats %+v", st)
	}
}

func TestWebhook(t *testing.T) {
	secret := []byte(strings.Repeat("k", 32))
	var mu sync.Mutex
	var got []Message
	status := []int{500, 429, 200}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		if err := Verify(secret, r.Header, body, 0); err != nil {
			t.Error(err)
		}
		if Verify([]byte(strings.Repeat("x", 32)), r.Header, body, 0) == nil || Verify(secret, r.Header, append(body, ' '), 0) == nil {
			t.Error("invalid signature accepted")
		}
		old := r.Header.Clone()
		old.Set(HeaderTimestamp, "1000")
		old.Set(HeaderSignature, sign(secret, old.Get(HeaderID), "1000", body))
		if Verify(secret, old, body, 0) == nil {
			t.Error("replay accepted")
		}
		c := status[0]
		if len(status) > 1 {
			status = status[1:]
		}
		if c == 200 {
			var m Message
			if err := json.Unmarshal(body, &m); err != nil {
				t.Error(err)
			}
			got = append(got, m)
		}
		w.WriteHeader(c)
	}))
	defer srv.Close()
	s, err := NewWebhook(HTTPOptions{URL: srv.URL, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := start(t, &source{n: 2}, s, Options{})
	eventually(t, "webhooks", func() bool { return f.Stats().Delivered == 2 })
	mu.Lock()
	defer mu.Unlock()
	if m := got[0]; m.Type != TypePrefix+"execution.started" || m.ID != "i:1" || m.Subject != "exec-1" || m.Source != "pawaanpu://runtimes/vm1" {
		t.Errorf("unexpected message %+v", m)
	}
	for _, o := range []HTTPOptions{{URL: "http://example.com", Secret: secret}, {URL: srv.URL, Secret: []byte("short")}} {
		if _, err := NewWebhook(o); err == nil {
			t.Errorf("%s accepted", o.URL)
		}
	}
}

func TestOTLP(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	defer srv.Close()
	s, err := NewOTLP(HTTPOptions{URL: srv.URL + "/v1/logs"})
	if err != nil {
		t.Fatal(err)
	}
	start(t, &source{n: 1}, s, Options{})
	if b := <-got; !json.Valid([]byte(b)) || !strings.Contains(b, `"resourceLogs"`) || !strings.Contains(b, "exec-1") {
		t.Errorf("unexpected body %s", b)
	}
}
