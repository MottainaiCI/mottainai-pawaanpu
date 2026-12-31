/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

func kill(t *testing.T, pid string) {
	t.Helper()
	var n int
	_, err := fmt.Sscan(pid, &n)
	testutil.Must(t, err)
	testutil.Must(t, syscall.Kill(n, syscall.SIGKILL))
}

func TestJournal(t *testing.T) {
	dir := t.TempDir()
	open := func() *journal {
		t.Helper()
		j, err := openJournal(dir, minJournal, slog.New(slog.DiscardHandler))
		testutil.Must(t, err)
		return j
	}
	all := func(*host.Event) bool { return true }
	read := func(j *journal, after string) *host.Events {
		t.Helper()
		e, _, err := j.read(after, all)
		testutil.Must(t, err)
		return e
	}
	j := open()
	j.add(host.Event{Type: "a", Guest: "x"})
	j.add(host.Event{Type: "b", Guest: "y"})
	e := read(j, "")
	if len(e.Events) != 2 || e.Gap != nil || e.Events[1].Sequence != 2 {
		t.Fatalf("unexpected events %+v", e)
	}
	if n, _, _ := j.read("", func(e *host.Event) bool { return e.Guest == "x" }); len(n.Events) != 1 || n.Cursor != e.Cursor {
		t.Errorf("unexpected events %+v", n)
	}
	cursor := e.Cursor
	j.close()

	// An interrupted write doesn't damage the following ones.
	f, err := os.OpenFile(filepath.Join(dir, "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	testutil.Must(t, err)
	_, _ = f.WriteString(`{"sequence":3,"type`)
	f.Close()
	j = open()
	if e := read(j, cursor); len(e.Events) != 0 || e.Gap != nil {
		t.Errorf("unexpected events %+v", e)
	}
	j.add(host.Event{Type: "c"})
	j.close()
	j = open()
	if e := read(j, cursor); len(e.Events) != 1 || e.Events[0].Type != "c" || e.Events[0].Sequence != 3 {
		t.Errorf("unexpected events %+v", e)
	}

	// The oldest events are removed and the gap is reported.
	for i := 0; i < 1500; i++ {
		j.add(host.Event{Type: "d", Reason: strings.Repeat("x", 50)})
	}
	for range 2 {
		files, _ := filepath.Glob(filepath.Join(dir, "*"))
		size := int64(0)
		for _, f := range files {
			i, _ := os.Stat(f)
			size += i.Size()
		}
		if len(files) != 2 || size > minJournal+1024 {
			t.Errorf("unexpected files %v %d", files, size)
		}
		e, n := read(j, cursor), 0
		if e.Gap == nil || e.Gap.Reason != "retention" || e.Gap.From != 3 || e.Events[0].Sequence != e.Gap.To+1 || len(e.Events) > maxEvents {
			t.Fatalf("unexpected events %+v", e.Gap)
		}
		for next := e.Gap.To; ; e = read(j, e.Cursor) {
			for _, x := range e.Events {
				if next++; x.Sequence != next {
					t.Fatalf("unexpected sequence %d in place of %d", x.Sequence, next)
				}
				n++
			}
			if len(e.Events) == 0 {
				if next != 1503 {
					t.Errorf("unexpected last event %d", next)
				}
				break
			}
		}
		j.close()
		j = open()
	}
	if e := read(j, "other:5"); e.Gap == nil || e.Gap.Reason != "instance_changed" || len(e.Events) == 0 {
		t.Errorf("unexpected events %+v", e.Gap)
	}
	if e := read(j, "now"); len(e.Events) != 0 || !strings.HasSuffix(e.Cursor, ":1503") {
		t.Errorf("unexpected events %+v", e)
	}
	if _, _, err := j.read("x", all); err == nil {
		t.Error("invalid cursor accepted")
	}
	j.close()
}

// Everyone receives only the events of its machines, the auditor all of them.
func TestEvents(t *testing.T) {
	dir := testutil.FakeQEMU(t)
	l := newLab(t, persistentConfig(dir, filepath.Join(t.TempDir(), "vms")))
	l.close()
	found := filepath.Join(t.TempDir(), "guests")
	write := func(s string) { testutil.Must(t, os.WriteFile(found, []byte(s), 0600)) }
	write(`[{"id":"kvm1","endpoint":{"transport":"vsock","cid":9}}]`)
	l.cfg.Discovery = []Discovery{{Name: "cat", Command: []string{"cat", found}}}
	l.start()
	ctx := testutil.Context(t)
	alice, bob, audit, olga := l.client("alice"), l.client("bob"), l.client("audit"), l.client("olga")
	now, err := audit.Events(ctx, host.CursorNow, 0)
	testutil.Must(t, err)
	got := make(chan *host.Events, 1)
	go func() { e, _ := audit.Events(ctx, now.Cursor, 20*time.Second); got <- e }()
	g, err := alice.Create(ctx, host.Create{Flavor: "small"})
	testutil.Must(t, err)
	if e := <-got; len(e.Events) == 0 || e.Events[0].Type != host.VMCreated || e.Events[0].Actor != "alice" || e.Events[0].Flavor != "small" {
		t.Errorf("unexpected events %+v", e)
	}
	_, err = alice.Wait(ctx, g.ID)
	testutil.Must(t, err)
	_, err = alice.Renew(ctx, g.ID, 0)
	testutil.Must(t, err)
	for range 3 {
		l.fails(bob.Destroy(ctx, g.ID), "NOT_FOUND")
	}
	testutil.Must(t, alice.Share(ctx, g.ID, "bob"))
	testutil.Must(t, l.h.Discover(ctx))
	write(`[{"id":"kvm1","state":"stopped","endpoint":{"transport":"vsock","cid":9}}]`)
	testutil.Must(t, l.h.Discover(ctx))
	testutil.Must(t, olga.Action(ctx, "kvm1", "start"))
	write(`[]`)
	testutil.Must(t, l.h.Discover(ctx))
	testutil.Must(t, alice.Destroy(ctx, g.ID))

	own := "vm.created vm.ready vm.renewed vm.denied vm.shared vm.removed"
	if s := strings.Join(l.types(alice, ""), " "); s != own {
		t.Errorf("unexpected events of the owner %s", s)
	}
	if s := strings.Join(l.types(bob, ""), " "); s != "vm.shared" {
		t.Errorf("unexpected events of the member %s", s)
	}
	if s := l.types(olga, ""); len(s) != 0 { // Without the action events.
		t.Errorf("unexpected events of the operator %s", s)
	}
	want := "vm.created vm.ready vm.renewed vm.denied vm.shared guest.discovered guest.changed vm.started guest.lost vm.removed"
	if s := strings.Join(l.types(audit, ""), " "); s != want {
		t.Errorf("unexpected events of the auditor %s", s)
	}
	// Who waits doesn't delay the stop.
	go func() { _, _ = audit.Events(context.Background(), host.CursorNow, 50*time.Second) }()
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	l.stop()
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("slow stop: %s", d)
	}
}
