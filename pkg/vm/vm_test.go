/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package vm

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The files of the machines of a process killed are removed, those in use not.
func TestClean(t *testing.T) {
	base := t.TempDir()
	d := &Definition{Command: []string{"/bin/false"}}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	m := &Machine{o: Options{Report: func(string) {}, ServerName: "x"}, def: d, dir: filepath.Join(base, "vm-1")}
	os.Mkdir(m.dir, 0700)
	if err := m.start(context.Background(), true); err == nil {
		t.Fatal("create not failed")
	}
	os.Mkdir(filepath.Join(base, "vm-2"), 0700)
	os.WriteFile(filepath.Join(base, "vm-2", "lock"), nil, 0600)
	Clean(base)
	if d, _ := filepath.Glob(filepath.Join(base, "*")); len(d) != 1 || filepath.Base(d[0]) != "vm-1" {
		t.Errorf("unexpected directories %v", d)
	}
	m.Destroy()
	if d, _ := filepath.Glob(filepath.Join(base, "*")); len(d) != 0 {
		t.Errorf("unexpected directories %v", d)
	}
}

// The processes that survived, i.e. QEMU started by a script, are terminated
// before the removal of the files. Those of the others aren't touched.
func TestLeftover(t *testing.T) {
	base := t.TempDir()
	start := func(id, dir string) <-chan struct{} {
		os.MkdirAll(filepath.Join(base, id), 0700)
		os.WriteFile(filepath.Join(base, id, "lock"), nil, 0600)
		cmd := exec.Command("bash", "-c", "while sleep 0.2; do :; done", "qemu", "-name", "mottainai-"+id, "-drive", "if=none,file="+escape(dir)+"/disk.qcow2")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		t.Cleanup(func() { cmd.Process.Kill(); <-done })
		return done
	}
	left := start("a,1", filepath.Join(base, "a,1"))
	other := start("b", "/another/b") // The same id of another directory.
	Clean(base)
	select {
	case <-left:
	case <-time.After(5 * time.Second):
		t.Error("process not terminated")
	}
	select {
	case <-other:
		t.Error("process of another machine terminated")
	default:
	}
	if d, _ := filepath.Glob(filepath.Join(base, "*")); len(d) != 0 {
		t.Errorf("unexpected directories %v", d)
	}
}

// The real QEMU accepts the options. The disk is empty: the machine remains on
// the firmware until the timeout.
func TestQEMU(t *testing.T) {
	d := &Definition{QEMU: QEMU{Image: Image{Path: filepath.Join(t.TempDir(), "base,1.img")}, Format: "raw", Transport: "tcp", Accel: "tcg",
		Memory: 128, CPUs: 1, BootTimeout: 4 * time.Second, Args: []string{"-chardev", "socket,id=q,server=on,wait=off,path={dir}/q.sock"}}}
	if err := d.Validate(); err != nil {
		t.Skip(err)
	}
	if _, err := exec.LookPath(d.Qemu); err != nil {
		t.Skip(err)
	}
	if err := os.WriteFile(d.Image.Path, make([]byte, 1<<20), 0600); err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"none", "user"} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()
			c := *d
			c.Network = network
			_, err := Create(context.Background(), Options{Definition: &c, Dir: t.TempDir(), Report: func(s string) { t.Log(s) }})
			if err == nil || !strings.Contains(err.Error(), "isn't available after") {
				t.Errorf("unexpected error %v", err)
			}
		})
	}
	// The device exists also if the kernel module isn't available here.
	out, err := exec.Command(d.Qemu, "-machine", "none", "-device", "vhost-vsock-pci,help").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "guest-cid") {
		t.Errorf("unexpected device: %v %s", err, out)
	}
}
