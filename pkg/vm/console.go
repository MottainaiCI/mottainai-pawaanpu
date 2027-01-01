/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package vm

import (
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

const (
	// consoleFD is the descriptor of the serial console inside QEMU, after that of
	// the monitor.
	consoleFD   = "4"
	consoleFile = "console.log"

	defaultConsole = 4 // MiB
	maxConsole     = 1 << 20
	maxTail        = 2048 // Of a log, in an error.
)

// console receives the output of the serial console of a machine. The machine
// decides how much it writes: QEMU can't limit a file, so this process writes it.
type console struct {
	tailBuffer // The last output, for the errors.
	conn       net.Conn
	done       chan struct{} // Closed at the end of the output.
	once       sync.Once
}

// newConsole returns the console and the side of QEMU, that must be closed after
// its start. The size is in MiB.
func newConsole(path string, size int) (*console, *os.File, error) {
	w, err := newRotated(path, int64(size)<<20)
	if err != nil {
		return nil, nil, err
	}
	conn, qemu, err := socketPair("console")
	if err != nil {
		w.close()
		return nil, nil, err
	}
	c := &console{conn: conn, done: make(chan struct{})}
	go func() {
		defer close(c.done)
		defer w.close()
		// The writers never fail: without a reader the machine would stop.
		_, _ = io.Copy(io.MultiWriter(&c.tailBuffer, w), struct{ io.Reader }{conn})
	}()
	return c, qemu, nil
}

// close waits for the last output, after the end of QEMU. Another process could
// have the same descriptor.
func (c *console) close() {
	if c == nil {
		return
	}
	c.once.Do(func() {
		_ = c.conn.SetReadDeadline(time.Now().Add(time.Second))
		<-c.done
		c.conn.Close()
	})
}

// rotated is a file that is renamed, in place of the previous one, when it reaches
// half of the max size: on the disk there is always the last output.
type rotated struct {
	path       string
	file       *os.File
	size, half int64
}

func newRotated(path string, max int64) (*rotated, error) {
	// Those of the previous start.
	for _, f := range []string{path, path + ".1"} {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	w := &rotated{path: path, half: max / 2}
	return w, w.open()
}

func (w *rotated) open() (err error) {
	w.size = 0
	w.file, err = os.OpenFile(w.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	return
}

// Write never fails: what can't be written, i.e. because the disk is full, is lost.
func (w *rotated) Write(p []byte) (int, error) {
	for data := p; len(data) > 0; {
		if w.size >= w.half {
			w.close()
			_ = os.Rename(w.path, w.path+".1")
		}
		if w.file == nil && w.open() != nil {
			w.file = nil
			break
		}
		n, err := w.file.Write(data[:min(int64(len(data)), w.half-w.size)])
		w.size += int64(n)
		data = data[n:]
		if err != nil {
			break
		}
	}
	return len(p), nil
}

func (w *rotated) close() {
	if w.file != nil {
		w.file.Close()
		w.file = nil
	}
	w.size = 0
}

// readTail returns the end of a file, without reading all of it.
func readTail(path string, max int64) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if i, err := f.Stat(); err == nil && i.Size() > max {
		_, _ = f.Seek(-max, io.SeekEnd)
	}
	data, _ := io.ReadAll(io.LimitReader(f, max))
	return data
}

// socketPair returns a connection to QEMU and its side, that must be closed after
// its start.
func socketPair(name string) (net.Conn, *os.File, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	own, qemu := os.NewFile(uintptr(fds[0]), name), os.NewFile(uintptr(fds[1]), name)
	defer own.Close()
	c, err := net.FileConn(own)
	if err != nil {
		qemu.Close()
		return nil, nil, err
	}
	return c, qemu, nil
}
