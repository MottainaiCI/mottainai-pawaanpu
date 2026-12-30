/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package logfile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestRotation(t *testing.T) {
	// Without files the signal must not terminate the process.
	HandleHangup()
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)

	path := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(path, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	write := func(s string) {
		if _, err := f.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	write("a")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	write("b") // Not yet reopened.
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		if _, err := os.Stat(path); err == nil {
			break
		} else if i == 200 {
			t.Fatal("the file isn't created again")
		}
		time.Sleep(10 * time.Millisecond)
	}
	write("c")
	if old, cur := read(path+".1"), read(path); old != "ab" || cur != "c" {
		t.Errorf("unexpected content: %q %q", old, cur)
	}

	// The directory isn't available: the current file remains in use.
	dir := filepath.Dir(path)
	if err := os.Rename(dir, dir+"-moved"); err != nil {
		t.Fatal(err)
	}
	if ReopenAll() == nil {
		t.Error("error expected")
	}
	write("d")
	if cur := read(filepath.Join(dir+"-moved", "x.log")); cur != "cd" {
		t.Errorf("unexpected content %q", cur)
	}
}
