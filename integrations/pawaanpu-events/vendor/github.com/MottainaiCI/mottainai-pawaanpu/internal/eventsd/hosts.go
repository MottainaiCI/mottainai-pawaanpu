/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package eventsd

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/events"
	integration "github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Host is a pawaanpu-hostd.
type Host struct {
	Name    string `yaml:"name"`
	Address string `yaml:"address"` // <name>:<port> of the management.
	CA      string `yaml:"ca"`      // Default runtime_ca.
}

func (h *Host) client(cfg *Config) (*host.Client, error) {
	if !registry.ValidID(h.Name) {
		return nil, errors.New("invalid name")
	}
	ca := h.CA
	if ca == "" {
		ca = cfg.RuntimeCA
	}
	c, err := pki.ClientTLS(cfg.Cert, cfg.Key, ca, "")
	if err != nil {
		return nil, err
	}
	return host.New(h.Address, c)
}

func hostEvents(c *host.Client) func(*eventspb.EventFilter) integration.Open {
	return func(f *eventspb.EventFilter) integration.Open {
		return func(ctx context.Context, after *eventspb.Cursor) (integration.Stream, error) {
			s := &hostStream{client: c, filter: f}
			s.ctx, s.cancel = context.WithCancel(ctx)
			// Without a position it starts from the oldest event: for the audit a
			// duplicate is better than a loss.
			if after != nil {
				s.after = after.InstanceId + ":" + strconv.FormatUint(after.Sequence, 10)
			}
			// Now, for an error of the connection.
			if err := s.read(false); err != nil {
				s.cancel()
				return nil, err
			}
			return s, nil
		}
	}
}

// hostStream converts the events of a host to those of a runtime.
type hostStream struct {
	client *host.Client
	filter *eventspb.EventFilter
	ctx    context.Context
	cancel context.CancelFunc
	after  string
	queue  []*eventspb.EventMessage
}

func (s *hostStream) Close() { s.cancel() }

func (s *hostStream) Recv() (*eventspb.EventMessage, error) {
	for len(s.queue) == 0 {
		if err := s.read(true); err != nil {
			return nil, err
		}
	}
	m := s.queue[0]
	s.queue = s.queue[1:]
	return m, nil
}

func (s *hostStream) read(wait bool) error {
	d := host.MaxWait
	if !wait {
		d = 0
	}
	l, err := s.client.Events(s.ctx, s.after, d)
	if err != nil {
		return err
	}
	instance, n, _ := strings.Cut(l.Cursor, ":")
	last, err := strconv.ParseUint(n, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid cursor %q of the host", l.Cursor)
	}
	s.after = l.Cursor
	if l.Gap != nil {
		g := &eventspb.Gap{Reason: eventspb.Gap_REASON_RETENTION, FromSequence: l.Gap.From, ToSequence: l.Gap.To}
		before := l.Gap.To
		if l.Gap.Reason == "instance_changed" {
			if g.Reason, before = eventspb.Gap_REASON_INSTANCE_CHANGED, last; len(l.Events) > 0 {
				before = l.Events[0].Sequence - 1
			}
		}
		s.queue = append(s.queue, &eventspb.EventMessage{Message: &eventspb.EventMessage_Gap{Gap: g},
			Cursor: &eventspb.Cursor{InstanceId: instance, Sequence: before}})
	}
	for i := range l.Events {
		e, err := convert(instance, &l.Events[i])
		if err != nil {
			return err
		}
		if events.Match(s.filter, e) {
			s.queue = append(s.queue, &eventspb.EventMessage{Message: &eventspb.EventMessage_Event{Event: e},
				Cursor: &eventspb.Cursor{InstanceId: instance, Sequence: e.Sequence}})
		}
	}
	return nil
}

func convert(instance string, e *host.Event) (*eventspb.Event, error) {
	payload := map[string]any{}
	for k, v := range map[string]string{"flavor": e.Flavor, "owner": e.Owner, "actor": e.Actor, "action": e.Action, "member": e.Member,
		"state": e.State, "reason": e.Reason} {
		if v != "" {
			payload[k] = v
		}
	}
	if e.Flavor != "" {
		payload["persistent"] = e.Persistent
	}
	p, err := structpb.NewStruct(payload)
	if err != nil {
		return nil, err
	}
	ans := &eventspb.Event{Id: fmt.Sprintf("%s-%d", instance, e.Sequence), Type: e.Type, Timestamp: timestamppb.New(e.Time),
		ResourceId: e.Guest, ResourceType: "guest", Sequence: e.Sequence, Severity: eventspb.Severity_SEVERITY_INFO, Payload: p}
	switch e.Type {
	case host.VMFailed:
		ans.Severity = eventspb.Severity_SEVERITY_ERROR
	case host.VMDenied, host.VMExpiring, host.GuestLost:
		ans.Severity = eventspb.Severity_SEVERITY_WARNING
	case host.VMUnshared:
		if e.State == host.RevocationPending {
			ans.Severity = eventspb.Severity_SEVERITY_WARNING
		}
	}
	return ans, nil
}
