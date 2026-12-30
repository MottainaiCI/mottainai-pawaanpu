/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package logs

import (
	"bytes"
	"testing"
	"time"

	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"
)

const stdout = eventspb.LogStream_LOG_STREAM_STDOUT

func newLog(t *testing.T, max uint64, p Policy, onLimit func()) (*Manager, *Log) {
	t.Helper()
	m, err := NewManager(t.TempDir()+"/logs", max, 1<<30, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	l, err := m.Create("x", p, onLimit)
	if err != nil {
		t.Fatal(err)
	}
	return m, l
}

func readAll(t *testing.T, l *Log, offset uint64) (data []byte, gap uint64) {
	t.Helper()
	for {
		p, err := l.Read(offset, 10000)
		if err != nil {
			t.Fatal(err)
		}
		gap += p.GapTo - p.GapFrom
		for _, r := range p.Records {
			data = append(data, r.Data...)
		}
		if p.EOF {
			return data, gap
		}
		offset = p.Next
	}
}

func TestReadFromEveryOffset(t *testing.T) {
	_, l := newLog(t, 1<<20, DropOldest, nil)
	var want []byte
	for i := 0; i < 50; i++ {
		b := bytes.Repeat([]byte{byte(i)}, 100+i)
		want = append(want, b...)
		l.Write(stdout, b)
	}
	l.Finish()
	if got, gap := readAll(t, l, 0); gap != 0 || !bytes.Equal(got, want) {
		t.Fatalf("wrong content (gap %d)", gap)
	}
	// An offset in the middle of a record is moved to the next one.
	for off := uint64(0); off <= l.End(); off++ {
		a, err := l.Align(off)
		if err != nil || a < off {
			t.Fatalf("align %d: %d %v", off, a, err)
		}
		if got, _ := readAll(t, l, a); !bytes.HasSuffix(want, got) {
			t.Fatalf("wrong content from %d", off)
		}
	}
	if _, err := l.Align(l.End() + 1); err == nil {
		t.Fatal("offset after the end accepted")
	}
}

func TestDropOldestReportsGap(t *testing.T) {
	hits := 0
	m, l := newLog(t, 64<<10, DropOldest, func() { hits++ })
	var want []byte
	for i := 0; i < 300; i++ {
		b := bytes.Repeat([]byte{byte(i)}, 1000)
		want = append(want, b...)
		l.Write(stdout, b)
	}
	l.Finish()
	got, gap := readAll(t, l, 0)
	if gap == 0 || !bytes.HasSuffix(want, got) || len(got) < 32<<10 {
		t.Fatalf("gap %d, %d bytes", gap, len(got))
	}
	if hits != 1 {
		t.Errorf("onLimit called %d times", hits)
	}
	if m.Size() > 80<<10 || m.Size() != l.Size() {
		t.Errorf("size %d, log %d", m.Size(), l.Size())
	}
}

func TestDropNewest(t *testing.T) {
	_, l := newLog(t, 64<<10, DropNewest, nil)
	for i := 0; i < 100; i++ {
		l.Write(stdout, make([]byte, 1000))
	}
	l.Finish()
	got, gap := readAll(t, l, 0)
	p, _ := l.Read(l.End(), 1)
	if gap != 0 || uint64(len(got))+p.Dropped != 100000 || p.Dropped == 0 {
		t.Fatalf("gap %d, stored %d, dropped %d", gap, len(got), p.Dropped)
	}
}

func TestExpired(t *testing.T) {
	m, l := newLog(t, 1<<20, DropOldest, nil)
	l.Write(stdout, []byte("x"))
	m.maxTotal = 1
	if ids := m.Expired(); len(ids) != 0 {
		t.Fatal("running log expired")
	}
	l.Finish()
	if ids := m.Expired(); len(ids) != 1 {
		t.Fatal("log not expired")
	}
	m.Remove("x")
	if m.Size() != 0 {
		t.Errorf("size %d after the remove", m.Size())
	}
}
