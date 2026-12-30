/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package logs implements the spool of the output of the executions.
//
// The output is always written on the spool, also without clients connected.
// The clients read the spool through an offset, so a slow client never blocks
// a process.
package logs

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"
)

// Policy defines what to do when a log reaches the max size.
type Policy int

const (
	DropOldest Policy = iota
	DropNewest
	Terminate
)

const (
	headerSize = 13        // stream (1), timestamp (8), length (4)
	maxRecord  = 32 * 1024 // Max data of a record.
	segments   = 8         // Segments of a log: the oldest is removed first.
)

// Record is a chunk of output.
type Record struct {
	Stream eventspb.LogStream
	Time   time.Time
	Offset uint64
	Data   []byte
}

// Next returns the offset of the next record.
func (r *Record) Next() uint64 { return r.Offset + headerSize + uint64(len(r.Data)) }

type segment struct {
	path       string
	start, end uint64
}

// Log is the output of an execution. The offsets are the positions of the
// records and they never change, also when the oldest are removed.
type Log struct {
	dir     string
	max     uint64
	policy  Policy
	onLimit func()
	total   *atomic.Int64 // Of the manager.

	mu       sync.Mutex
	segs     []*segment
	file     *os.File
	dropped  uint64
	limited  bool
	finished time.Time
	removed  bool
	notify   chan struct{}
}

func (l *Log) size() uint64 {
	if len(l.segs) == 0 {
		return 0
	}
	return l.segs[len(l.segs)-1].end - l.segs[0].start
}

// Write appends the data. It never fails: the data that can't be stored are
// counted as dropped, because the process must not be blocked.
func (l *Log) Write(stream eventspb.LogStream, data []byte) {
	hit := false
	l.mu.Lock()
	for len(data) > 0 && !l.removed {
		n := min(len(data), maxRecord)
		if l.policy != DropOldest && (l.limited || l.size()+headerSize+uint64(n) > l.max) {
			hit = hit || !l.limited
			l.limited = true
			l.dropped += uint64(len(data))
			break
		}
		if err := l.append(stream, data[:n]); err != nil {
			l.dropped += uint64(n)
		}
		data = data[n:]
		for l.size() > l.max && len(l.segs) > 1 {
			hit = hit || !l.limited
			l.limited = true
			s := l.segs[0]
			os.Remove(s.path)
			l.total.Add(-int64(s.end - s.start))
			l.segs = l.segs[1:]
		}
	}
	close(l.notify)
	l.notify = make(chan struct{})
	l.mu.Unlock()
	if hit && l.onLimit != nil {
		l.onLimit()
	}
}

func (l *Log) append(stream eventspb.LogStream, data []byte) error {
	var cur *segment
	if len(l.segs) > 0 {
		cur = l.segs[len(l.segs)-1]
	}
	if l.file == nil || cur.end-cur.start >= l.max/segments {
		start := uint64(0)
		if cur != nil {
			start = cur.end
		}
		s := &segment{path: filepath.Join(l.dir, fmt.Sprintf("%020d.log", start)), start: start, end: start}
		f, err := os.OpenFile(s.path, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		if l.file != nil {
			l.file.Close()
			if cur.start == cur.end { // Replaced by the same file.
				l.segs = l.segs[:len(l.segs)-1]
			}
		}
		l.file, cur = f, s
		l.segs = append(l.segs, s)
	}
	rec := make([]byte, headerSize+len(data))
	rec[0] = byte(stream)
	binary.BigEndian.PutUint64(rec[1:], uint64(time.Now().UnixNano()))
	binary.BigEndian.PutUint32(rec[9:], uint32(len(data)))
	copy(rec[headerSize:], data)
	// A partial write is overwritten by the next record.
	if _, err := l.file.WriteAt(rec, int64(cur.end-cur.start)); err != nil {
		return err
	}
	cur.end += uint64(len(rec))
	l.total.Add(int64(len(rec)))
	return nil
}

// Finish marks the log as completed.
func (l *Log) Finish() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.finished.IsZero() {
		return
	}
	l.finished = time.Now()
	if l.file != nil {
		l.file.Close()
		l.file = nil
	}
	close(l.notify)
	l.notify = make(chan struct{})
}

// Page is the result of a read.
type Page struct {
	// GapTo is greater than GapFrom if the data between them are lost.
	GapFrom, GapTo uint64
	Records        []Record
	Next           uint64
	EOF            bool // Log finished and completely read.
	Dropped        uint64
	Notify         <-chan struct{}
}

// End returns the offset of the end of the log.
func (l *Log) End() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.segs) == 0 {
		return 0
	}
	return l.segs[len(l.segs)-1].end
}

// Size returns the bytes stored.
func (l *Log) Size() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.size()
}

// Read returns the records from the offset, up to about maxBytes. The offset
// must be the end of a previous record (see Align).
func (l *Log) Read(offset uint64, maxBytes int) (*Page, error) {
	for {
		l.mu.Lock()
		p := &Page{Next: offset, Dropped: l.dropped, Notify: l.notify}
		if l.removed {
			l.mu.Unlock()
			return nil, os.ErrNotExist
		}
		var seg segment
		oldest, end := uint64(0), uint64(0)
		if len(l.segs) > 0 {
			oldest, end = l.segs[0].start, l.segs[len(l.segs)-1].end
		}
		if offset > end {
			l.mu.Unlock()
			return nil, fmt.Errorf("offset %d after the end of the log (%d)", offset, end)
		}
		if offset < oldest {
			p.GapFrom, p.GapTo, p.Next = offset, oldest, oldest
		}
		if p.Next == end {
			p.EOF = !l.finished.IsZero()
			l.mu.Unlock()
			return p, nil
		}
		for _, s := range l.segs {
			if p.Next < s.end {
				seg = *s
				break
			}
		}
		l.mu.Unlock()

		err := readSegment(&seg, p, maxBytes)
		if errors.Is(err, os.ErrNotExist) {
			continue // Removed by the retention after the unlock.
		}
		return p, err
	}
}

func readSegment(s *segment, p *Page, maxBytes int) error {
	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(io.NewSectionReader(f, int64(p.Next-s.start), int64(s.end-p.Next)), 64*1024)
	for size := 0; p.Next < s.end && size < maxBytes; {
		rec, err := readHeader(r, p.Next, s.end)
		if err != nil {
			return err
		}
		if _, err := io.ReadFull(r, rec.Data); err != nil {
			return err
		}
		p.Records = append(p.Records, *rec)
		p.Next = rec.Next()
		size += len(rec.Data)
	}
	return nil
}

func readHeader(r io.Reader, offset, end uint64) (*Record, error) {
	var h [headerSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[9:])
	if n > maxRecord || offset+headerSize+uint64(n) > end {
		return nil, fmt.Errorf("invalid record at the offset %d", offset)
	}
	return &Record{
		Stream: eventspb.LogStream(h[0]), Offset: offset, Data: make([]byte, n),
		Time: time.Unix(0, int64(binary.BigEndian.Uint64(h[1:]))),
	}, nil
}

// Align returns the first record boundary from an offset received from a
// client.
func (l *Log) Align(offset uint64) (uint64, error) {
	l.mu.Lock()
	var seg *segment
	end := uint64(0)
	for _, s := range l.segs {
		if offset > s.start && offset < s.end {
			c := *s
			seg = &c
		}
		end = s.end
	}
	l.mu.Unlock()
	if offset > end {
		return 0, fmt.Errorf("offset %d after the end of the log (%d)", offset, end)
	}
	if seg == nil {
		return offset, nil
	}
	f, err := os.Open(seg.path)
	if errors.Is(err, os.ErrNotExist) {
		return seg.end, nil // Just removed.
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64*1024)
	for pos := seg.start; pos < seg.end; {
		if pos >= offset {
			return pos, nil
		}
		rec, err := readHeader(r, pos, seg.end)
		if err != nil {
			return 0, err
		}
		if _, err := r.Discard(len(rec.Data)); err != nil {
			return 0, err
		}
		pos = rec.Next()
	}
	return seg.end, nil
}

func (l *Log) remove() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.removed {
		return
	}
	l.removed = true
	if l.file != nil {
		l.file.Close()
		l.file = nil
	}
	l.total.Add(-int64(l.size()))
	l.segs = nil
	os.RemoveAll(l.dir)
	close(l.notify)
	l.notify = make(chan struct{})
}

// Manager contains the logs of the executions.
type Manager struct {
	dir       string
	max       uint64
	maxTotal  uint64
	retention time.Duration
	total     atomic.Int64

	mu   sync.Mutex
	logs map[string]*Log
}

// NewManager creates the spool directory. The logs of a previous instance are
// removed: their executions don't exist anymore.
func NewManager(dir string, maxPerExecution, maxTotal uint64, retention time.Duration) (*Manager, error) {
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return &Manager{dir: dir, max: maxPerExecution, maxTotal: maxTotal,
		retention: retention, logs: map[string]*Log{}}, nil
}

// Create creates the log of an execution. onLimit is called once when the
// max size is reached.
func (m *Manager) Create(id string, policy Policy, onLimit func()) (*Log, error) {
	l := &Log{dir: filepath.Join(m.dir, id), max: m.max, policy: policy,
		onLimit: onLimit, total: &m.total, notify: make(chan struct{})}
	if err := os.Mkdir(l.dir, 0700); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.logs[id] = l
	m.mu.Unlock()
	return l, nil
}

// Size returns the bytes used by all the logs.
func (m *Manager) Size() uint64 { return uint64(max(m.total.Load(), 0)) }

// Remove deletes a log.
func (m *Manager) Remove(id string) {
	m.mu.Lock()
	l := m.logs[id]
	delete(m.logs, id)
	m.mu.Unlock()
	if l != nil {
		l.remove()
	}
}

// Expired returns the finished logs to remove: older than the retention or,
// from the oldest, that exceed the max total size.
func (m *Manager) Expired() []string {
	type item struct {
		id   string
		at   time.Time
		size uint64
	}
	var items []item
	m.mu.Lock()
	for id, l := range m.logs {
		l.mu.Lock()
		if !l.finished.IsZero() {
			items = append(items, item{id, l.finished, l.size()})
		}
		l.mu.Unlock()
	}
	m.mu.Unlock()
	sort.Slice(items, func(i, j int) bool { return items[i].at.Before(items[j].at) })
	total := m.Size()
	ids := []string{}
	for _, i := range items {
		if time.Since(i.at) > m.retention || total > m.maxTotal {
			ids = append(ids, i.id)
			total -= min(i.size, total)
		}
	}
	return ids
}
