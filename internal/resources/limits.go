/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package resources contains the limits, the cgroups and the information of
// the system.
package resources

import (
	"context"

	"golang.org/x/time/rate"
)

// Semaphore limits the concurrent operations without waiting: a client over
// the limit receives an error immediately.
type Semaphore chan struct{}

func NewSemaphore(n int) Semaphore { return make(Semaphore, n) }

func (s Semaphore) TryAcquire() bool {
	select {
	case s <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s Semaphore) Release() { <-s }

func (s Semaphore) InUse() int { return len(s) }

// Bandwidth is a limit shared by more streams.
type Bandwidth struct{ l *rate.Limiter }

// NewBandwidth creates a limit in bytes per second, 0 is unlimited.
func NewBandwidth(bytes uint64) *Bandwidth {
	if bytes == 0 {
		return &Bandwidth{}
	}
	// A tenth of a second of burst.
	return &Bandwidth{l: rate.NewLimiter(rate.Limit(bytes), int(max(bytes/10, 1)))}
}

// Wait blocks until n bytes can be transferred.
func (b *Bandwidth) Wait(ctx context.Context, n int) error {
	if b.l == nil {
		return ctx.Err()
	}
	for n > 0 {
		c := min(n, b.l.Burst())
		if err := b.l.WaitN(ctx, c); err != nil {
			return err
		}
		n -= c
	}
	return nil
}
