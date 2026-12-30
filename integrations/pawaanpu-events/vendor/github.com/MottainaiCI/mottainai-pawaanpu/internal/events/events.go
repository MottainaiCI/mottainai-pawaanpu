/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package events implements the bounded queue of the runtime events.
package events

import (
	"fmt"
	"strings"
	"sync"
	"time"

	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Types of the resources.
const (
	ResourceRuntime   = "runtime"
	ResourceSession   = "session"
	ResourceWorkspace = "workspace"
	ResourceExecution = "execution"
	ResourceTransfer  = "transfer"
	ResourceSecret    = "secret"
	ResourceIsolation = "isolation" // A profile.
)

// Event is an event to publish.
type Event struct {
	Type         string
	ResourceType string
	ResourceID   string
	Severity     eventspb.Severity // Default: info.
	// Owner of the resource. The events of the runtime have no owner and
	// are visible to all the clients.
	Owner string

	SessionID, WorkspaceID, ExecutionID, TransferID string

	Payload map[string]interface{}
}

// Entry is an event published.
type Entry struct {
	Owner string
	Event *eventspb.Event
}

// Manager stores the last events on a ring. The publishers never wait for the
// subscribers: every subscriber reads the ring at its own pace and detects
// the events lost through the sequence numbers.
type Manager struct {
	instance string

	mu     sync.Mutex
	ring   []Entry
	last   uint64 // Sequence of the last event, the first is 1.
	notify chan struct{}
}

func NewManager(instanceID string, size int) *Manager {
	return &Manager{instance: instanceID, ring: make([]Entry, size), notify: make(chan struct{})}
}

func (m *Manager) InstanceID() string { return m.instance }

// Publish adds an event to the ring.
func (m *Manager) Publish(e Event) {
	if e.Severity == eventspb.Severity_SEVERITY_UNSPECIFIED {
		e.Severity = eventspb.Severity_SEVERITY_INFO
	}
	pe := &eventspb.Event{
		Type: e.Type, Timestamp: timestamppb.New(time.Now()),
		ResourceId: e.ResourceID, ResourceType: e.ResourceType, Severity: e.Severity,
		SessionId: e.SessionID, WorkspaceId: e.WorkspaceID,
		ExecutionId: e.ExecutionID, TransferId: e.TransferID,
	}
	if len(e.Payload) > 0 {
		if s, err := structpb.NewStruct(e.Payload); err == nil {
			pe.Payload = s
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.last++
	pe.Sequence = m.last
	pe.Id = fmt.Sprintf("%s-%d", m.instance, m.last)
	m.ring[(m.last-1)%uint64(len(m.ring))] = Entry{Owner: e.Owner, Event: pe}
	close(m.notify)
	m.notify = make(chan struct{})
}

// Batch is the result of a read.
type Batch struct {
	Entries []Entry
	// Oldest event available and last event published.
	Oldest, Last uint64
	// Notify is closed when a new event is published.
	Notify <-chan struct{}
}

// Read returns max events after the sequence. If Oldest is greater than
// after+1 the events between them are lost.
func (m *Manager) Read(after uint64, max int) Batch {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := Batch{Oldest: 1, Last: m.last, Notify: m.notify}
	size := uint64(len(m.ring))
	if m.last > size {
		b.Oldest = m.last - size + 1
	}
	from := after + 1
	if from < b.Oldest {
		from = b.Oldest
	}
	for s := from; s <= m.last && len(b.Entries) < max; s++ {
		b.Entries = append(b.Entries, m.ring[(s-1)%size])
	}
	return b
}

// Last returns the sequence of the last event published.
func (m *Manager) Last() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last
}

// Match returns true if the event is selected by the filter.
func Match(f *eventspb.EventFilter, e *eventspb.Event) bool {
	if f == nil {
		return true
	}
	for _, c := range [][2]string{
		{f.SessionId, e.SessionId}, {f.WorkspaceId, e.WorkspaceId},
		{f.ExecutionId, e.ExecutionId}, {f.TransferId, e.TransferId},
	} {
		if c[0] != "" && c[0] != c[1] {
			return false
		}
	}
	if e.Severity < f.MinSeverity {
		return false
	}
	if len(f.Types) == 0 {
		return true
	}
	for _, t := range f.Types {
		if t == e.Type || (strings.HasSuffix(t, "*") && strings.HasPrefix(e.Type, strings.TrimSuffix(t, "*"))) {
			return true
		}
	}
	return false
}
