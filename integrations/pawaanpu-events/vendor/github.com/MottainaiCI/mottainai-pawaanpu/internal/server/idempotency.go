/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package server

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"google.golang.org/protobuf/proto"
)

const (
	idempotencyTTL     = time.Hour
	maxIdempotencyKeys = 4096
	maxIdempotencyKey  = 128
)

// idempotent contains the methods that create a resource. The transfers are
// excluded: their authorization can be used only once.
var idempotent = map[string]bool{
	controlpb.ExecutionService_Start_FullMethodName:           true,
	controlpb.WorkspaceService_CreateWorkspace_FullMethodName: true,
	controlpb.SecretService_InjectSecret_FullMethodName:       true,
	controlpb.IsolationService_CreateProfile_FullMethodName:   true,
}

type idempotencyEntry struct {
	hash    [sha256.Size]byte
	done    chan struct{}
	resp    interface{}
	expires time.Time // Zero while the request is in progress.
}

// idempotency remembers the answers of the requests with a key. It lives as
// the resources created: a restart of the runtime loses the executions too.
type idempotency struct {
	mu      sync.Mutex
	entries map[string]*idempotencyEntry
}

func newIdempotency() *idempotency { return &idempotency{entries: map[string]*idempotencyEntry{}} }

func (c *idempotency) clean() {
	now := time.Now()
	var oldest string
	for k, e := range c.entries {
		if e.expires.IsZero() {
			continue
		}
		if e.expires.Before(now) {
			delete(c.entries, k)
		} else if oldest == "" || e.expires.Before(c.entries[oldest].expires) {
			oldest = k
		}
	}
	if len(c.entries) >= maxIdempotencyKeys && oldest != "" {
		delete(c.entries, oldest)
	}
}

// do executes the request only once for every key of a client. The requests
// failed aren't remembered: they didn't create anything.
func (c *idempotency) do(ctx context.Context, client, method, key string, req interface{},
	f func() (interface{}, error)) (interface{}, error) {
	if len(key) > maxIdempotencyKey {
		return nil, errs.Invalid("idempotency key too long")
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(req.(proto.Message))
	if err != nil {
		return nil, errs.Invalid("invalid request")
	}
	hash := sha256.Sum256(data)
	clear(data) // It could contain a secret.
	id := client + "\x00" + method + "\x00" + key
	for {
		c.mu.Lock()
		e := c.entries[id]
		if e != nil && !e.expires.IsZero() && e.expires.Before(time.Now()) {
			e = nil
		}
		if e == nil {
			if len(c.entries) >= maxIdempotencyKeys {
				c.clean()
			}
			e = &idempotencyEntry{hash: hash, done: make(chan struct{})}
			c.entries[id] = e
			c.mu.Unlock()
			finished := false
			defer func() { // Also after a panic.
				if !finished {
					c.mu.Lock()
					delete(c.entries, id)
					c.mu.Unlock()
				}
				close(e.done)
			}()
			resp, err := f()
			if err != nil {
				return nil, err
			}
			c.mu.Lock()
			e.resp, e.expires, finished = resp, time.Now().Add(idempotencyTTL), true
			c.mu.Unlock()
			return resp, nil
		}
		c.mu.Unlock()
		if e.hash != hash {
			return nil, errs.Precondition("idempotency key already used by a different request")
		}
		select {
		case <-e.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if e.resp != nil {
			return e.resp, nil
		}
		// The first request failed: this one is executed.
	}
}
