/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package hooks executes the scripts of the administrator: those of the start
// and of the stop of the daemon, and those of pawaanpu-hostd for the guests.
package hooks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	maxOutput = 4 * 1024 // The end of the output, for the log.
	searchDir = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// Check verifies that a script can be executed and that only the
// administrator can modify it.
func Check(path string) error {
	i, err := check(path)
	if err != nil {
		return err
	}
	if i.Mode()&0020 != 0 {
		return fmt.Errorf("%s can be modified by its group", path)
	}
	if s, ok := i.Sys().(*syscall.Stat_t); ok && s.Uid != 0 && int(s.Uid) != os.Geteuid() {
		return fmt.Errorf("the owner of %s must be root or the user of the daemon", path)
	}
	return nil
}

// CheckShared is like Check, but it admits another owner and its group.
func CheckShared(path string) error {
	_, err := check(path)
	return err
}

func check(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("the path must be absolute")
	}
	i, err := os.Stat(path)
	switch {
	case err != nil:
		return nil, err
	case !i.Mode().IsRegular() || i.Mode()&0111 == 0:
		return nil, fmt.Errorf("%s isn't an executable file", path)
	case i.Mode()&0002 != 0:
		return nil, fmt.Errorf("%s can be modified by all the users", path)
	}
	return i, nil
}

// Environment returns a minimal environment: that of the daemon could contain
// its options, also with secrets.
func Environment(vars ...string) []string {
	return append([]string{searchDir, "HOME=/", "LANG=C.UTF-8"}, vars...)
}

// Run executes a script and waits for its end, not for that of the processes
// that it leaves in background. On timeout, or at the end of ctx, all of them
// are killed. It returns the end of the output, also with an error.
func Run(ctx context.Context, timeout time.Duration, env []string, path string, args ...string) (string, error) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// A file and not a pipe: a process in background could keep it open.
	out, err := os.CreateTemp("", "pawaanpu-hook-")
	if err != nil {
		return "", err
	}
	defer out.Close()
	os.Remove(out.Name())
	cmd := exec.CommandContext(tctx, path, args...)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	err = cmd.Run()
	if err != nil && ctx.Err() != nil {
		err = context.Cause(ctx)
	} else if err != nil && tctx.Err() != nil {
		err = fmt.Errorf("timeout after %s", timeout)
	}
	size, _ := out.Seek(0, io.SeekEnd)
	text, _ := io.ReadAll(io.NewSectionReader(out, max(0, size-maxOutput), maxOutput))
	return strings.TrimSpace(strings.ToValidUTF8(string(text), "?")), err
}
