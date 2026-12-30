/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
)

const (
	maxEvents       = 500 // For every answer.
	defaultJournal  = 8 << 20
	minJournal      = 64 << 10
	maxDeniedMinute = 100 // Different requests refused, for every minute.
)

// Events is the configuration of the journal.
type Events struct {
	// MaxSize of the files, in bytes. The oldest events are removed.
	MaxSize int64 `yaml:"max_size"`
}

// journalHeader is the first line of every file. The sequences are valid only
// for an instance.
type journalHeader struct {
	Instance string `json:"instance"`
}

// journal stores the events. The content of the two files is also in memory. A
// journal without a directory is only in memory.
type journal struct {
	log  *slog.Logger
	path string
	half int64 // Max size of a file.

	mu          sync.Mutex
	file        *os.File
	size        int64
	instance    string
	last        uint64
	old, recent []host.Event // Of the two files.
	notify      chan struct{}
	broken      bool

	denied map[string]bool // Of the last minute.
	minute time.Time
}

func openJournal(dir string, max int64, log *slog.Logger) (*journal, error) {
	if max == 0 {
		max = defaultJournal
	}
	if max < minJournal {
		return nil, fmt.Errorf("events.max_size must be at least %d", minJournal)
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	j := &journal{log: log, half: max / 2, instance: hex.EncodeToString(b), notify: make(chan struct{})}
	if dir == "" {
		return j, nil
	}
	j.path = filepath.Join(dir, "events.jsonl")
	instance, recent, valid, err := loadEvents(j.path)
	if err != nil {
		return nil, err
	}
	other, old, _, err := loadEvents(j.path + ".1")
	if err != nil {
		return nil, err
	}
	switch {
	case instance == "" && other != "": // Stopped during a rotation.
		j.instance, j.old = other, old
	case instance != "":
		j.instance, j.recent = instance, recent
		if other == instance {
			j.old = old
		}
	}
	for _, l := range [][]host.Event{j.old, j.recent} {
		if len(l) > 0 {
			j.last = l[len(l)-1].Sequence
		}
	}
	if j.file, err = os.OpenFile(j.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600); err != nil {
		return nil, err
	}
	// The last line could be incomplete.
	if err = j.file.Truncate(valid); err == nil {
		if j.size = valid; valid == 0 {
			err = j.header()
		}
	}
	if err != nil {
		j.file.Close()
		return nil, err
	}
	return j, nil
}

// loadEvents reads a file up to the first line not valid. valid is the size of
// the content read.
func loadEvents(path string) (instance string, events []host.Event, valid int64, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, 0, nil
	}
	if err != nil {
		return "", nil, 0, err
	}
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			return
		}
		if valid == 0 {
			var h journalHeader
			if json.Unmarshal(data[:i], &h) != nil || h.Instance == "" {
				return
			}
			instance = h.Instance
		} else {
			var e host.Event
			if json.Unmarshal(data[:i], &e) != nil || e.Sequence == 0 {
				return
			}
			events = append(events, e)
		}
		valid += int64(i) + 1
		data = data[i+1:]
	}
}

func (j *journal) header() error { return j.write(journalHeader{j.instance}) }

func (j *journal) write(v any) error {
	data, err := json.Marshal(v)
	if err == nil {
		var n int
		n, err = j.file.Write(append(data, '\n'))
		j.size += int64(n)
	}
	return err
}

func (j *journal) rotate() error {
	if err := os.Rename(j.path, j.path+".1"); err != nil {
		return err
	}
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	j.file.Close()
	j.file, j.size = f, 0
	return j.header()
}

// add stores an event. An error on the disk doesn't stop the host: the event
// remains in memory and on the log.
func (j *journal) add(e host.Event) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.size >= j.half {
		var err error
		if j.file != nil {
			err = j.rotate()
		} else {
			j.size = 0
		}
		if err != nil {
			j.log.Error("error on rotate the events", "error", err)
		} else {
			j.old, j.recent = j.recent, nil
		}
	}
	j.last++
	e.Sequence, e.Time = j.last, time.Now().UTC()
	j.recent = append(j.recent, e)
	if j.file == nil {
		j.size += 256 // More or less.
	} else {
		err := j.write(&e)
		if err != nil && !j.broken {
			j.log.Error("error on store the events", "error", err)
		}
		j.broken = err != nil
	}
	close(j.notify)
	j.notify = make(chan struct{})
}

// repeated returns true if the same request was refused in the last minute, or
// if they are too many: a user must not remove the other events with them.
func (j *journal) repeated(key string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if time.Since(j.minute) > time.Minute {
		j.denied, j.minute = map[string]bool{}, time.Now()
	}
	if j.denied[key] || len(j.denied) >= maxDeniedMinute {
		return true
	}
	j.denied[key] = true
	return false
}

// read returns the events after a cursor that are visible. notify is closed
// with the next event.
func (j *journal) read(after string, visible func(*host.Event) bool) (*host.Events, <-chan struct{}, error) {
	instance, n, _ := strings.Cut(after, ":")
	seq, err := strconv.ParseUint(n, 10, 64)
	if after != "" && after != host.CursorNow && err != nil {
		return nil, nil, &apiError{http.StatusBadRequest, "INVALID_ARGUMENT", "invalid cursor"}
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	ans := &host.Events{Events: []host.Event{}}
	oldest := j.last + 1
	for _, l := range [][]host.Event{j.recent, j.old} {
		if len(l) > 0 {
			oldest = l[0].Sequence
		}
	}
	switch {
	case after == host.CursorNow:
		seq = j.last
	case after == "":
		seq = oldest - 1
	case instance != j.instance || seq > j.last:
		seq = oldest - 1
		ans.Gap = &host.Gap{Reason: "instance_changed"}
	case seq+1 < oldest:
		ans.Gap = &host.Gap{Reason: "retention", From: seq + 1, To: oldest - 1}
		seq = oldest - 1
	}
	for _, l := range [][]host.Event{j.old, j.recent} {
		for i := range l {
			if l[i].Sequence <= seq || len(ans.Events) == maxEvents {
				continue
			}
			seq = l[i].Sequence
			if visible(&l[i]) {
				ans.Events = append(ans.Events, l[i])
			}
		}
	}
	ans.Cursor = j.instance + ":" + strconv.FormatUint(seq, 10)
	return ans, j.notify, nil
}

func (j *journal) close() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file != nil {
		j.file.Close()
		j.file = nil
	}
}

// emit stores an event of a guest, that can be nil.
func (h *Host) emit(g *guest, e host.Event) {
	if g != nil {
		if e.Guest = g.ID; g.machine != nil {
			e.Flavor, e.Owner, e.Persistent = g.machine.flavor, g.machine.owner, g.machine.persistent
		}
	}
	h.events.add(e)
}

// refused stores a request of a user not permitted.
func (h *Host) refused(user, id, action string, e *apiError) {
	switch e.Code {
	case "NOT_FOUND", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED":
	default:
		return
	}
	if len(id) > 256 {
		id = id[:256]
	}
	if len(action) > 32 {
		action = action[:32]
	}
	if h.events.repeated(user + "\x00" + action + "\x00" + id + "\x00" + e.Message) {
		return
	}
	h.mu.Lock()
	g := h.guests[id]
	h.mu.Unlock()
	reason := e.Code + ": " + e.Message
	if len(reason) > 512 {
		reason = strings.ToValidUTF8(reason[:512], "")
	}
	h.emit(g, host.Event{Type: host.VMDenied, Guest: id, Actor: user, Action: action, Reason: reason})
}

// readEvents returns the events visible to a user: those of its machines, and of
// the guests on which it has the action events.
func (h *Host) readEvents(user, after string) (*host.Events, <-chan struct{}, error) {
	return h.events.read(after, func(e *host.Event) bool {
		return e.Owner != "" && e.Owner == user || e.Member != "" && e.Member == user || h.cfg.Manage.auditor(user, e.Guest)
	})
}
