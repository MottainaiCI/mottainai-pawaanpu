/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package vm

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// consoleSize returns the bytes on the disk.
func consoleSize(t *testing.T, path string) (n int64) {
	t.Helper()
	l, _ := filepath.Glob(path + "*")
	if len(l) > 2 {
		t.Errorf("unexpected files %v", l)
	}
	for _, f := range l {
		if i, err := os.Stat(f); err == nil {
			n += i.Size()
		}
	}
	return
}

func TestConsole(t *testing.T) {
	path := filepath.Join(t.TempDir(), consoleFile)
	must(t, os.WriteFile(path+".1", []byte("previous start"), 0600))
	c, qemu, err := newConsole(path, 1)
	must(t, err)
	if _, err := os.Stat(path + ".1"); err == nil {
		t.Error("output of the previous start not removed")
	}
	line := append(bytes.Repeat([]byte("x"), 1023), '\n')
	for range 5 << 10 {
		_, err := qemu.Write(line)
		must(t, err)
	}
	_, err = qemu.WriteString("the end")
	must(t, err)
	qemu.Close()
	c.close()
	c.close()
	if n := consoleSize(t, path); n > 1<<20 || n < 1<<19 {
		t.Errorf("unexpected size %d", n)
	}
	if b := readTail(path, maxTail); !strings.HasSuffix(string(b), "the end") || !strings.HasSuffix(c.String(), "the end") {
		t.Errorf("last output not found: %q", b)
	}
}

// If the files can't be written the machine continues: its output is read.
func TestConsoleNotWritable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dir", consoleFile)
	must(t, os.Mkdir(filepath.Dir(path), 0700))
	c, qemu, err := newConsole(path, 1)
	must(t, err)
	must(t, os.RemoveAll(filepath.Dir(path)))
	for range 3 {
		_, err := qemu.Write(make([]byte, 1<<20))
		must(t, err)
	}
	_, err = qemu.WriteString("the end")
	must(t, err)
	qemu.Close()
	c.close()
	if !strings.HasSuffix(c.String(), "the end") {
		t.Errorf("last output not found: %q", c.String())
	}
}

func TestReadTail(t *testing.T) {
	f := filepath.Join(t.TempDir(), "log")
	if b := readTail(f, 10); len(b) != 0 {
		t.Errorf("unexpected data %q", b)
	}
	must(t, os.WriteFile(f, []byte("0123456789abcdef"), 0600))
	for max, e := range map[int64]string{4: "cdef", 100: "0123456789abcdef"} {
		if b := readTail(f, max); string(b) != e {
			t.Errorf("%d: unexpected data %q", max, b)
		}
	}
}

func TestConsoleSize(t *testing.T) {
	for n, ok := range map[int]bool{0: true, 1: true, -1: false, maxConsole + 1: false} {
		q := QEMU{Image: Image{Path: "/x"}, Arch: "amd64", ConsoleSize: n}
		if err := q.Validate(); (err == nil) != ok {
			t.Errorf("%d: unexpected error %v", n, err)
		} else if n == 0 && q.ConsoleSize != defaultConsole {
			t.Errorf("unexpected default %d", q.ConsoleSize)
		}
	}
}

// With the real QEMU: a boot sector that writes forever on the serial port.
func TestConsoleFlood(t *testing.T) {
	boot := make([]byte, 1<<20)
	// mov dx, 0x3f8; mov al, 'A'; l: out dx, al; jmp l
	copy(boot, []byte{0xba, 0xf8, 0x03, 0xb0, 'A', 0xee, 0xeb, 0xfd})
	boot[510], boot[511] = 0x55, 0xaa
	base := t.TempDir()
	d := &Definition{QEMU: QEMU{Image: Image{Path: filepath.Join(base, "boot.img")}, Arch: "amd64", Format: "raw", Transport: "tcp", Accel: "tcg",
		Memory: 128, CPUs: 1, BootTimeout: 10 * time.Second, ConsoleSize: 1}}
	must(t, d.Validate())
	for _, p := range []string{d.Qemu, "qemu-img"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip(err)
		}
	}
	must(t, os.WriteFile(d.Image.Path, boot, 0600))
	for _, persistent := range []bool{false, true} {
		name := map[bool]string{false: "temporary", true: "persistent"}[persistent]
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, rotated := *d, false
			path := filepath.Join(base, name, consoleFile)
			_, err := Create(context.Background(), Options{Definition: &c, Dir: base, ID: name, Persistent: persistent,
				Ready: func(ctx context.Context, _ *Machine) error {
					if n := consoleSize(t, path); n > 1<<20 {
						t.Errorf("the console uses %d bytes", n)
					}
					if _, err := os.Stat(path + ".1"); err == nil {
						rotated = true
					}
					return context.DeadlineExceeded
				}})
			if err == nil || !strings.Contains(err.Error(), "console: AAAA") || len(err.Error()) > 2*maxTail {
				t.Errorf("unexpected error %v", err)
			}
			if !rotated {
				t.Error("the console wasn't rotated")
			}
		})
	}
}
