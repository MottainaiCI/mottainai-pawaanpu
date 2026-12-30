/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package logs

import "sync"

// Runtime keeps the last lines of the log of the daemon for the
// administrators. It's a writer of the logger.
type Runtime struct {
	mu     sync.Mutex
	lines  []string
	last   uint64
	notify chan struct{}
}

func NewRuntime(size int) *Runtime {
	return &Runtime{lines: make([]string, size), notify: make(chan struct{})}
}

func (r *Runtime) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines[r.last%uint64(len(r.lines))] = string(p)
	r.last++
	close(r.notify)
	r.notify = make(chan struct{})
	return len(p), nil
}

// Read returns the lines after the sequence, the new sequence and the number
// of the lines lost.
func (r *Runtime) Read(after uint64) (lines []string, last, dropped uint64, notify <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if size := uint64(len(r.lines)); r.last > size && after < r.last-size {
		dropped = r.last - size - after
		after = r.last - size
	}
	for ; after < r.last; after++ {
		lines = append(lines, r.lines[after%uint64(len(r.lines))])
	}
	return lines, r.last, dropped, r.notify
}
