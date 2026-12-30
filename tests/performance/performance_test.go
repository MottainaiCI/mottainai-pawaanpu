/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package performance measures the runtime. The measurements are executed only
// with PAWAANPU_PERFORMANCE=1 (make performance).
package performance

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

type random struct {
	data []byte
	left int64 // Negative: until the end of the context.
	ctx  context.Context
}

func (r *random) Read(p []byte) (int, error) {
	if r.left == 0 || r.ctx.Err() != nil {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	if r.left > 0 {
		n = int(min(int64(n), r.left))
		r.left -= int64(n)
	}
	return n, nil
}

func percentiles(t *testing.T, what string, n int, f func()) time.Duration {
	d := make([]time.Duration, n)
	for i := range d {
		start := time.Now()
		f()
		d[i] = time.Since(start)
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	t.Logf("%-42s p50 %-10s p95 %-10s p99 %-10s max %s", what, d[n/2].Round(time.Microsecond),
		d[n*95/100].Round(time.Microsecond), d[n*99/100].Round(time.Microsecond), d[n-1].Round(time.Microsecond))
	return d[n*99/100]
}

func TestPerformance(t *testing.T) {
	if os.Getenv("PAWAANPU_PERFORMANCE") == "" {
		t.Skip("PAWAANPU_PERFORMANCE not defined")
	}
	r := Start(t, func(c *config.Config) { c.Logging.Execution.MaxSizePerExecution = 1 << 30 })
	block := make([]byte, 1<<20)
	rand.Read(block)
	for _, transport := range []string{"tcp", "unix"} {
		t.Run(transport, func(t *testing.T) {
			e, o := r.TCP(), r.Options("alice")
			if transport == "unix" {
				e, o.TLS = r.Unix(), nil
			}
			o.DataConnections = 4
			c, ctx := r.Dial(e, o), Context(t)
			ws := Workspace(t, c)

			const size = 512 << 20
			none := pawaanpu.WithCompression(commonpb.Compression_COMPRESSION_NONE)
			rate := func(what string, bytes int64, f func() error) {
				start := time.Now()
				Must(t, f())
				t.Logf("%-42s %.0f MiB/s", what, float64(bytes)/(1<<20)/time.Since(start).Seconds())
			}
			rate("upload of a file", size, func() error {
				return c.Files.Write(ctx, ws, "big", &random{block, size, ctx}, none)
			})
			rate("fetch of a file", size, func() error { return c.Files.Read(ctx, ws, "big", io.Discard, none) })
			tree := t.TempDir()
			for i := 0; i < 4000; i++ {
				d := fmt.Sprintf("%s/%d", tree, i%40)
				Must(t, os.MkdirAll(d, 0755))
				Must(t, os.WriteFile(fmt.Sprintf("%s/%d", d, i), block[:8<<10], 0644))
			}
			start := time.Now()
			Must(t, c.Archives.Upload(ctx, ws, tree, "tree"))
			t.Logf("%-42s %.0f files/s", "upload of a tree (4000 files of 8KiB)", 4000/time.Since(start).Seconds())
			start = time.Now()
			Must(t, c.Archives.Fetch(ctx, ws, "tree", t.TempDir()+"/out"))
			t.Logf("%-42s %.0f files/s", "fetch of a tree", 4000/time.Since(start).Seconds())

			const logs = 256 << 20
			x := Shell(t, c, ws, fmt.Sprintf("head -c %d /dev/zero", logs))
			rate("log stream", logs, func() error {
				_, err := c.Logs.Copy(ctx, x.ID, io.Discard, io.Discard, nil)
				return err
			})

			tty, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, TTY: true, Command: []string{"cat"}})
			Must(t, err)
			term, err := c.Terminal.Attach(ctx, tty.ID, pawaanpu.AttachOptions{TTY: true})
			Must(t, err)
			status := func() { _, err := c.Execution.Status(ctx, tty.ID); Must(t, err) }
			key := func() { // One character and its echo.
				_, err := term.Write([]byte("x"))
				Must(t, err)
				_, err = term.Recv()
				Must(t, err)
			}
			cancel := func() {
				x := Shell(t, c, ws, "exec sleep 100")
				Must(t, c.Execution.Cancel(ctx, x.ID))
				_, err := c.Execution.Wait(ctx, x.ID)
				Must(t, err)
			}
			percentiles(t, "status, idle", 1000, status)
			percentiles(t, "terminal echo, idle", 500, key)
			percentiles(t, "start + cancel + wait, idle", 40, cancel)

			load, stop := context.WithCancel(ctx)
			done := make(chan error, 4)
			for i := 0; i < cap(done); i++ {
				go func() {
					done <- c.Files.Write(ctx, ws, fmt.Sprint("load", i), &random{block, -1, load}, none)
				}()
			}
			noise := Shell(t, c, ws, "cat /dev/zero")
			Eventually(t, "load", func() bool { m, err := c.Runtime.Metrics(ctx); return err == nil && m.ActiveTransfers == 4 })
			worst := max(percentiles(t, "status, 4 uploads + log flood", 500, status),
				percentiles(t, "terminal echo, 4 uploads + log flood", 200, key),
				percentiles(t, "start + cancel + wait, same load", 20, cancel))
			stop()
			Must(t, c.Execution.CancelWithGrace(ctx, noise.ID, 0))
			for i := 0; i < cap(done); i++ {
				Must(t, <-done)
			}
			Must(t, c.Execution.CancelWithGrace(ctx, tty.ID, 0))
			// A wide limit: it detects only a plane blocked by another one.
			if worst > time.Second {
				t.Errorf("control operations blocked by the data plane: p99 %s", worst)
			}
		})
	}
}
