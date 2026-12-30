/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package session keeps the session of the client open and its tokens valid.
package session

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
)

// ProtocolVersion is the version of the API used by the client.
const ProtocolVersion = "1.0"

const callTimeout = 20 * time.Second

// ErrClosed is returned after the close of the client.
var ErrClosed = errors.New("client closed")

// Options of the session.
type Options struct {
	ClientName string
	TTL        time.Duration
	Logger     *slog.Logger
	// OnOpen is called for every session opened, also when the previous one
	// is lost (i.e. for a restart of the runtime).
	OnOpen func(*controlpb.OpenSessionResponse)
}

// Keeper renews the session in background.
type Keeper struct {
	client controlpb.SessionServiceClient
	opts   Options
	stop   context.CancelFunc
	ctx    context.Context
	done   chan struct{}

	refreshing sync.Mutex // Serializes the renewals.

	mu         sync.RWMutex
	session    *controlpb.OpenSessionResponse
	tokens     map[commonpb.Plane]string
	expires    time.Time // Of the tokens.
	generation uint64
}

// Open opens a session and starts its renewal.
func Open(ctx context.Context, conn grpc.ClientConnInterface, o Options) (*Keeper, error) {
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	k := &Keeper{client: controlpb.NewSessionServiceClient(conn), opts: o, done: make(chan struct{})}
	k.ctx, k.stop = context.WithCancel(context.Background())
	if err := k.open(ctx); err != nil {
		k.stop()
		return nil, err
	}
	go k.loop()
	return k, nil
}

func (k *Keeper) open(ctx context.Context) error {
	req := &controlpb.OpenSessionRequest{ClientName: k.opts.ClientName, ProtocolVersion: ProtocolVersion}
	if k.opts.TTL > 0 {
		req.Ttl = durationpb.New(k.opts.TTL)
	}
	resp, err := k.client.OpenSession(ctx, req)
	if err != nil {
		return err
	}
	k.mu.Lock()
	k.session = resp
	k.setTokens(resp.Tokens)
	k.mu.Unlock()
	if k.opts.OnOpen != nil {
		k.opts.OnOpen(resp)
	}
	return nil
}

func (k *Keeper) setTokens(tokens []*controlpb.PlaneToken) {
	k.tokens = map[commonpb.Plane]string{}
	k.generation++
	for i, t := range tokens {
		k.tokens[t.Plane] = t.Token
		if e := t.ExpiresAt.AsTime(); i == 0 || e.Before(k.expires) {
			k.expires = e
		}
	}
}

// Current returns the session in use.
func (k *Keeper) Current() *controlpb.OpenSessionResponse {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.session
}

// Context adds the credentials of a plane to a request. The generation
// identifies the tokens used, for Refresh.
func (k *Keeper) Context(ctx context.Context, plane commonpb.Plane) (context.Context, uint64) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return metadata.AppendToOutgoingContext(ctx, protocol.MetadataSession, k.session.Session.Id,
		protocol.MetadataToken, k.tokens[plane]), k.generation
}

// Refresh replaces the tokens refused by the runtime. If the session doesn't
// exist anymore it opens a new one.
func (k *Keeper) Refresh(ctx context.Context, generation uint64) error {
	k.refreshing.Lock()
	defer k.refreshing.Unlock()
	if k.ctx.Err() != nil {
		return ErrClosed
	}
	k.mu.RLock()
	s, current := k.session, k.generation
	k.mu.RUnlock()
	if current != generation {
		return nil // Already done by another request.
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	resp, err := k.client.RenewSession(ctx, &controlpb.RenewSessionRequest{
		SessionId: s.Session.Id, RenewToken: s.RenewToken}, grpc.WaitForReady(true))
	if status.Code(err) == codes.Unauthenticated {
		k.opts.Logger.Warn("session lost, opening a new one", "session", s.Session.Id)
		return k.open(ctx)
	}
	if err != nil {
		return err
	}
	k.mu.Lock()
	k.setTokens(resp.Tokens)
	k.mu.Unlock()
	return nil
}

// loop renews the tokens at the half of their life.
func (k *Keeper) loop() {
	defer close(k.done)
	retry := time.Duration(0)
	for {
		k.mu.RLock()
		generation, wait := k.generation, time.Until(k.expires)/2
		k.mu.RUnlock()
		if retry > 0 {
			wait = retry
		}
		t := time.NewTimer(max(wait, 100*time.Millisecond))
		select {
		case <-k.ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		if err := k.Refresh(k.ctx, generation); err != nil && k.ctx.Err() == nil {
			k.opts.Logger.Warn("error on renew session", "error", err)
			retry = min(max(retry*2, time.Second), 15*time.Second)
			continue
		}
		retry = 0
	}
}

// Close stops the renewal and revokes the session.
func (k *Keeper) Close(ctx context.Context) error {
	k.stop()
	<-k.done
	// Wait a refresh started by a request.
	k.refreshing.Lock()
	defer k.refreshing.Unlock()
	ctx, _ = k.Context(ctx, commonpb.Plane_PLANE_CONTROL)
	_, err := k.client.CloseSession(ctx, &controlpb.CloseSessionRequest{})
	if status.Code(err) == codes.Unauthenticated {
		return nil // Already ended.
	}
	return err
}
