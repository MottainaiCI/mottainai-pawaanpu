/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package e2e

import (
	"bytes"
	"io"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"github.com/creack/pty"
)

// The TUI starts and ends on a real terminal. Its views are tested in its package.
func TestTUI(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "pawaanpuctl")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/pawaanpuctl").CombinedOutput(); err != nil {
		t.Fatalf("%s: %s", err, out)
	}
	e := &env{t: t, dir: dir, vars: []string{"TERM=xterm-256color", "PAWAANPU_PROFILES_FILE=" + filepath.Join(dir, "profiles.yml")}}
	if _, serr, code := e.ctl("", "tui"); code == 0 || !bytes.Contains([]byte(serr), []byte("requires a terminal")) {
		t.Errorf("unexpected result without a terminal: %d %s", code, serr)
	}
	e.ok("profile", "create", "build1", "unix")
	c := e.cmd("tui")
	f, err := pty.StartWithSize(c, &pty.Winsize{Rows: 24, Cols: 100})
	Must(t, err)
	defer f.Close()
	defer c.Process.Kill() //nolint:errcheck
	chunks := make(chan []byte)
	go func() {
		defer close(chunks)
		for {
			b := make([]byte, 4096)
			n, err := f.Read(b)
			if err != nil {
				return
			}
			chunks <- b[:n]
		}
	}()
	var out bytes.Buffer
	end := time.After(20 * time.Second)
	for quit := false; ; {
		if !quit && bytes.Contains(out.Bytes(), []byte("build1")) {
			_, err := io.WriteString(f, "q")
			Must(t, err)
			quit = true
		}
		select {
		case b, ok := <-chunks:
			if !ok {
				Must(t, c.Wait())
				// The screen is restored.
				if !quit || !bytes.Contains(out.Bytes(), []byte("\x1b[?1049l")) {
					t.Errorf("unexpected output %q", out.String())
				}
				return
			}
			out.Write(b)
		case <-end:
			t.Fatalf("timeout, output %q", out.String())
		}
	}
}
