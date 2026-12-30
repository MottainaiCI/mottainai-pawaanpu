/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package logfile contains the log files of the daemons. After a rotation
// they are opened again when the process receives SIGHUP.
package logfile

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// File is a log file in append mode, so it can be rotated also with a copy
// and truncate.
type File struct {
	mu     sync.Mutex
	path   string
	mode   os.FileMode
	file   *os.File
	closed bool
}

var (
	mu    sync.Mutex
	files = map[*File]struct{}{}
)

// HandleHangup opens again the files on SIGHUP. Without files the signal does
// nothing: it never terminates the process.
var HandleHangup = sync.OnceFunc(func() {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := ReopenAll(); err != nil {
				fmt.Fprintln(os.Stderr, "error on reopen the log file:", err)
			}
		}
	}()
})

// Open opens the file.
func Open(path string, mode os.FileMode) (*File, error) {
	f := &File{path: path, mode: mode}
	if err := f.Reopen(); err != nil {
		return nil, err
	}
	mu.Lock()
	defer mu.Unlock()
	files[f] = struct{}{}
	return f, nil
}

// ReopenAll opens again all the files.
func ReopenAll() error {
	mu.Lock()
	defer mu.Unlock()
	var errs []error
	for f := range files {
		errs = append(errs, f.Reopen())
	}
	return errors.Join(errs...)
}

// Reopen opens the file by path. In case of error the previous one remains in
// use.
func (f *File) Reopen() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	n, err := os.OpenFile(f.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, f.mode)
	if err != nil {
		return err
	}
	if f.file != nil {
		f.file.Close()
	}
	f.file = n
	return nil
}

func (f *File) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.file.Write(p)
}

// Close closes the file.
func (f *File) Close() error {
	mu.Lock()
	delete(files, f)
	mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	return f.file.Close()
}
