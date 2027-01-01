/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package session implements the sessions shared by the three planes.
package session

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"

	"google.golang.org/grpc/codes"
)

// Plane is a communication plane.
type Plane string

const (
	ControlPlane Plane = "control"
	DataPlane    Plane = "data"
	EventsPlane  Plane = "events"
)

// Planes contains all the planes.
var Planes = []Plane{ControlPlane, DataPlane, EventsPlane}

// Proto returns the plane of the protocol.
func (p Plane) Proto() commonpb.Plane {
	switch p {
	case ControlPlane:
		return commonpb.Plane_PLANE_CONTROL
	case DataPlane:
		return commonpb.Plane_PLANE_DATA
	}
	return commonpb.Plane_PLANE_EVENTS
}

// Old tokens still valid after a renewal, for every plane.
const maxTokens = 4

// ErrEnded is the cause of the cancellation of the streams of a session.
var ErrEnded = errs.New(codes.Unauthenticated, commonpb.ErrorReason_ERROR_REASON_SESSION_INVALID,
	"session closed or expired")

type planeToken struct {
	security.Token
	expires time.Time
}

// Session is the context of an authenticated client.
type Session struct {
	ID         string
	Identity   security.Identity
	ClientName string
	Created    time.Time

	ctx    context.Context
	cancel context.CancelCauseFunc
	ttl    time.Duration
	renew  security.Token

	// Protected by the mutex of the manager.
	expires time.Time
	tokens  map[Plane][]planeToken
	timer   *time.Timer
}

// Context is cancelled when the session ends.
func (s *Session) Context() context.Context { return s.ctx }

// Info is a copy of the state of a session.
type Info struct {
	ID, ClientName   string
	Identity         security.Identity
	Created, Expires time.Time
}

// PlaneToken is a token released to the client.
type PlaneToken struct {
	Plane   Plane
	Value   string
	Expires time.Time
}

// Manager contains the sessions.
type Manager struct {
	events           *events.Manager
	ttl, tokenTTL    time.Duration
	max              int
	onEnd            []func(sessionID string)
	mu               sync.Mutex
	sessions         map[string]*Session
	instanceTokenTag string
}

func NewManager(ev *events.Manager, ttl, tokenTTL time.Duration, max int) *Manager {
	return &Manager{events: ev, ttl: ttl, tokenTTL: tokenTTL, max: max,
		sessions: map[string]*Session{}, instanceTokenTag: "pwt." + ev.InstanceID()}
}

// OnEnd registers a function called at the end of the sessions.
func (m *Manager) OnEnd(f func(sessionID string)) { m.onEnd = append(m.onEnd, f) }

// Open creates a session for the identity.
func (m *Manager) Open(id security.Identity, clientName string, ttl time.Duration) (*Info, string, []PlaneToken, error) {
	if ttl <= 0 || ttl > m.ttl {
		ttl = m.ttl
	}
	s := &Session{ID: security.NewID("ses"), Identity: id, ClientName: clientName,
		Created: time.Now(), ttl: ttl, tokens: map[Plane][]planeToken{}}
	var renew string
	renew, s.renew = security.NewToken("pwr." + m.events.InstanceID())
	s.ctx, s.cancel = context.WithCancelCause(context.Background())

	m.mu.Lock()
	if len(m.sessions) >= m.max {
		m.mu.Unlock()
		s.cancel(nil)
		return nil, "", nil, errs.Exhausted("too many sessions")
	}
	if max := id.Limits.MaxSessions; max > 0 {
		n := 0
		for _, o := range m.sessions {
			if o.Identity.Name == id.Name {
				n++
			}
		}
		if n >= max {
			m.mu.Unlock()
			s.cancel(nil)
			return nil, "", nil, errs.Identity("max_sessions", max)
		}
	}
	m.sessions[s.ID] = s
	s.expires = s.end(ttl)
	s.timer = time.AfterFunc(security.CheckAfter(s.expires), func() { m.expire(s) })
	tokens := m.newTokens(s)
	info := s.info()
	m.mu.Unlock()
	m.publish("session.opened", s)
	return info, renew, tokens, nil
}

// end returns when the session ends if it's renewed now, never after the
// certificate of the client.
func (s *Session) end(ttl time.Duration) time.Time {
	t := time.Now().Add(ttl)
	if e := s.Identity.Expires; !e.IsZero() && e.Before(t) {
		return e
	}
	return t
}

func (s *Session) info() *Info {
	return &Info{ID: s.ID, ClientName: s.ClientName, Identity: s.Identity, Created: s.Created, Expires: s.expires}
}

func (m *Manager) publish(event string, s *Session) {
	m.events.Publish(events.Event{Type: event, ResourceType: events.ResourceSession,
		ResourceID: s.ID, SessionID: s.ID, Owner: s.Identity.Name})
}

func (m *Manager) newTokens(s *Session) []PlaneToken {
	now := time.Now()
	expires := now.Add(m.tokenTTL)
	if s.expires.Before(expires) {
		expires = s.expires
	}
	ans := []PlaneToken{}
	for _, p := range Planes {
		value, t := security.NewToken(m.instanceTokenTag + "." + string(p))
		valid := []planeToken{}
		for _, old := range s.tokens[p] {
			if old.expires.After(now) {
				valid = append(valid, old)
			}
		}
		if len(valid) >= maxTokens {
			valid = valid[1:]
		}
		s.tokens[p] = append(valid, planeToken{Token: t, expires: expires})
		ans = append(ans, PlaneToken{Plane: p, Value: value, Expires: expires})
	}
	return ans
}

// find returns the session if it's bound to the credential of the client.
func (m *Manager) find(id *security.Identity, sessionID string) *Session {
	s := m.sessions[sessionID]
	if s == nil || s.Identity.Key != id.Key || !time.Now().Before(s.expires) {
		return nil
	}
	return s
}

// Authorize validates the session and the token of a request.
func (m *Manager) Authorize(id *security.Identity, plane Plane, sessionID, token string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.find(id, sessionID)
	if s == nil {
		return nil, errs.New(codes.Unauthenticated,
			commonpb.ErrorReason_ERROR_REASON_SESSION_INVALID, "session not valid")
	}
	now := time.Now()
	for _, t := range s.tokens[plane] {
		if t.expires.After(now) && t.Verify(token) {
			return s, nil
		}
	}
	if strings.HasPrefix(token, m.instanceTokenTag+".") &&
		!strings.HasPrefix(token, m.instanceTokenTag+"."+string(plane)+".") {
		return nil, errs.New(codes.Unauthenticated,
			commonpb.ErrorReason_ERROR_REASON_TOKEN_WRONG_PLANE, "token of another plane")
	}
	return nil, errs.New(codes.Unauthenticated,
		commonpb.ErrorReason_ERROR_REASON_TOKEN_INVALID, "token not valid or expired")
}

// Renew extends the session and releases new tokens.
func (m *Manager) Renew(id *security.Identity, sessionID, token string) (*Info, []PlaneToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.find(id, sessionID)
	if s == nil || !s.renew.Verify(token) {
		return nil, nil, errs.New(codes.Unauthenticated,
			commonpb.ErrorReason_ERROR_REASON_SESSION_INVALID, "session not valid")
	}
	s.expires = s.end(s.ttl)
	s.timer.Reset(security.CheckAfter(s.expires))
	return s.info(), m.newTokens(s), nil
}

func (m *Manager) expire(s *Session) {
	m.mu.Lock()
	// It isn't the end yet, or the session was renewed in the meantime.
	if time.Until(s.expires) > 0 {
		s.timer.Reset(security.CheckAfter(s.expires))
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	m.end(s, "session.expired")
}

func (m *Manager) end(s *Session, event string) {
	m.mu.Lock()
	if m.sessions[s.ID] != s {
		m.mu.Unlock()
		return
	}
	delete(m.sessions, s.ID)
	s.timer.Stop()
	m.mu.Unlock()
	// The event is published before the end of the streams.
	m.publish(event, s)
	s.cancel(ErrEnded)
	for _, f := range m.onEnd {
		f(s.ID)
	}
}

// Close revokes a session. Only an administrator can close the sessions of
// the other clients.
func (m *Manager) Close(id *security.Identity, sessionID string) error {
	m.mu.Lock()
	s := m.sessions[sessionID]
	m.mu.Unlock()
	if s == nil || !id.CanAccess(s.Identity.Name) {
		return errs.NotFound("session", sessionID)
	}
	m.end(s, "session.closed")
	return nil
}

// Get returns the state of a session.
func (m *Manager) Get(id *security.Identity, sessionID string) (*Info, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[sessionID]
	if s == nil || !id.CanAccess(s.Identity.Name) {
		return nil, errs.NotFound("session", sessionID)
	}
	return s.info(), nil
}

// List returns the sessions visible by the identity, sorted by id.
func (m *Manager) List(id *security.Identity) []*Info {
	m.mu.Lock()
	defer m.mu.Unlock()
	ans := []*Info{}
	for _, s := range m.sessions {
		if id.CanAccess(s.Identity.Name) {
			ans = append(ans, s.info())
		}
	}
	sort.Slice(ans, func(i, j int) bool { return ans[i].ID < ans[j].ID })
	return ans
}

// EndAll ends the sessions selected by f, i.e. those of a revoked certificate.
func (m *Manager) EndAll(f func(*security.Identity) bool) int {
	l := []*Session{}
	m.mu.Lock()
	for _, s := range m.sessions {
		if f(&s.Identity) {
			l = append(l, s)
		}
	}
	m.mu.Unlock()
	for _, s := range l {
		m.end(s, "session.closed")
	}
	return len(l)
}

func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// Shutdown ends all the sessions.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	all := []*Session{}
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		m.end(s, "session.closed")
	}
}

// IsEnded returns true if the error is the end of the session.
func IsEnded(err error) bool { return errors.Is(err, ErrEnded) }
