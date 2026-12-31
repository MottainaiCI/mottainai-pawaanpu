/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package vm

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// name returns that of the machine of a directory.
func name(dir string) string { return "mottainai-" + filepath.Base(dir) }

// processes returns those of QEMU with the name and the disk of a machine. The
// arguments identify them also if they weren't started directly, i.e. by a
// script, and without the risk of a PID used again.
func processes(dir string) (pids []int) {
	files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	named, disk := []byte("\x00-name\x00"+name(dir)+"\x00"), []byte(escape(filepath.Join(dir, "disk.qcow2"))+"\x00")
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil || !bytes.Contains(data, named) || !bytes.Contains(data, disk) {
			continue
		}
		if pid, err := strconv.Atoi(filepath.Base(filepath.Dir(f))); err == nil && pid != os.Getpid() {
			pids = append(pids, pid)
		}
	}
	return
}

// terminate kills the processes of a machine that survived who started them:
// the kernel ends only the one started directly. It returns false if they are
// still running.
func terminate(dir string) bool {
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		pids := processes(dir)
		if len(pids) == 0 {
			return true
		}
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		if time.Now().After(end) {
			return false
		}
	}
}
