/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	maxBody = 64 << 10
	// maxIdle is how many users without requests are remembered.
	maxIdle = 256
	// The refusals of a user are written on the log at most one time for interval.
	refusedInterval = time.Minute
)

// ManageLimits are the limits of every user of the management. The operations don't
// have a max duration: a hook or a shutdown can be long.
type ManageLimits struct {
	// BodyTimeout is the max time for receiving the body of a request. Default 10s.
	BodyTimeout time.Duration `yaml:"body_timeout"`
	// MaxRequests are those at the same time, without those that wait. Default 32.
	MaxRequests int `yaml:"max_requests"`
	// MaxWaiting are the requests at the same time with wait_seconds: who waits for
	// a machine or for the events. Default 64.
	MaxWaiting int `yaml:"max_waiting"`
	// Rate is the number of requests for second, on average, and Burst those
	// accepted together. Default 50 and 100.
	Rate  float64 `yaml:"rate"`
	Burst int     `yaml:"burst"`
}

func (l *ManageLimits) validate() error {
	if l.BodyTimeout < 0 || l.MaxRequests < 0 || l.MaxWaiting < 0 || !(l.Rate >= 0) || l.Burst < 0 {
		return errors.New("manage.limits: the values can't be negative")
	}
	if l.BodyTimeout == 0 {
		l.BodyTimeout = 10 * time.Second
	}
	if l.MaxRequests == 0 {
		l.MaxRequests = 32
	}
	if l.MaxWaiting == 0 {
		l.MaxWaiting = 64
	}
	if l.Rate == 0 {
		l.Rate = 50
	}
	if l.Burst == 0 {
		l.Burst = 100
	}
	return nil
}

// usage contains the requests in progress of a user.
type usage struct {
	requests, waiting int
	rate              *rate.Limiter
	logged            time.Time
}

// limiter applies the limits to the users. Their names are certified by the CA.
type limiter struct {
	ManageLimits
	mu    sync.Mutex
	users map[string]*usage
}

func newLimiter(l ManageLimits) *limiter {
	return &limiter{ManageLimits: l, users: map[string]*usage{}}
}

// acquire admits a request: release ends it. With an error, report is true if it
// must be written on the log.
func (l *limiter) acquire(user string, wait bool) (release func(), report bool, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	u := l.users[user]
	if u == nil {
		if len(l.users) >= maxIdle {
			l.clean()
		}
		u = &usage{rate: rate.NewLimiter(rate.Limit(l.Rate), l.Burst)}
		l.users[user] = u
	}
	active, limit, what := &u.requests, l.MaxRequests, "requests"
	if wait {
		active, limit, what = &u.waiting, l.MaxWaiting, "requests that wait"
	}
	msg := ""
	switch {
	case !u.rate.Allow():
		msg = "too many requests: retry later"
	case *active >= limit:
		msg = fmt.Sprintf("limit of %d %s in progress of the user reached", limit, what)
	default:
		*active++
		return func() { l.mu.Lock(); *active--; l.mu.Unlock() }, false, nil
	}
	if report = time.Since(u.logged) >= refusedInterval; report {
		u.logged = time.Now()
	}
	return nil, report, &apiError{http.StatusTooManyRequests, "RESOURCE_EXHAUSTED", msg}
}

// clean forgets the users without requests. It must be called with the mutex.
func (l *limiter) clean() {
	for n, u := range l.users {
		if u.requests+u.waiting == 0 && u.rate.Tokens() >= float64(l.Burst) {
			delete(l.users, n)
		}
	}
}

// waits returns true if a request could wait for an event or for a machine.
func waits(r *http.Request) bool {
	n, _ := strconv.Atoi(r.URL.Query().Get("wait_seconds"))
	return r.Method == http.MethodGet && n > 0
}

// discard refuses the body of a request without operation: the server would wait for it
// before the answer.
func discard(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil && r.Body != http.NoBody {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
		w.Header().Set("Connection", "close")
	}
}

// receive reads the whole body before the operation: only this part has a deadline.
// It applies also to the operations without a body, otherwise the server would wait for it
// at their end.
func (l *limiter) receive(w http.ResponseWriter, r *http.Request) error {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	c := http.NewResponseController(w)
	if err := c.SetReadDeadline(time.Now().Add(l.BodyTimeout)); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err == nil && len(data) <= maxBody {
		r.Body = io.NopCloser(bytes.NewReader(data))
		return c.SetReadDeadline(time.Time{})
	}
	// The deadline remains for what wasn't read, and the connection isn't used again.
	w.Header().Set("Connection", "close")
	if err != nil {
		return &apiError{http.StatusRequestTimeout, "DEADLINE_EXCEEDED", "the body of the request wasn't received"}
	}
	return &apiError{http.StatusRequestEntityTooLarge, "INVALID_ARGUMENT", fmt.Sprintf("the body of the request is larger than %d KiB", maxBody>>10)}
}
