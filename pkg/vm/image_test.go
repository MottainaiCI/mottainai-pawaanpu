/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package vm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestImageYAML(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	for in, e := range map[string]string{
		"image: /a.img": "",
		"image: {name: a, url: 'https://x/a', sha256: " + sum + "}": "",
		"image: a.img":                         "absolute path",
		"image: https://x/a":                   "needs the options name, url and sha256",
		"image: {name: a, url: 'https://x/a'}": "sha256 is mandatory",
		"image: {name: ../a, url: 'https://x/a', sha256: " + sum + "}":              "invalid image.name",
		"image: {name: a, url: 'file:///a', sha256: " + sum + "}":                   "invalid image.url",
		"image: {name: a, link: b}":                                                 "field link not found",
		"image: {}":                                                                 "empty",
		"{image: /a, setup: {}}":                                                    "setup.hooks is empty",
		"{image: /a, setup: {hooks: [{use: other}]}}":                               "unknown hook",
		"{image: /a, setup: {hooks: [{use: daemon, run: x}]}}":                      "use replaces",
		"{image: /a, setup: {hooks: [{use: daemon, services: x}]}}":                 "must be absolute",
		"{image: /a, setup: {hooks: [{services: /x, run: x}]}}":                     "need use: daemon",
		"{image: /a, setup: {hooks: [{name: a}]}}":                                  "run or files",
		"{image: /a, setup: {hooks: [{name: a, run: x}, {name: a, run: x}]}}":       "more than once",
		"{image: /a, setup: {hooks: [{name: 'a b', run: x}]}}":                      "invalid name",
		"{image: /a, setup: {hooks: [{files: [{source: a, path: /b}]}]}}":           "must be absolute",
		"{image: /a, setup: {hooks: [{files: [{source: /a, path: /b, mode: 9}]}]}}": "invalid mode",
	} {
		q := QEMU{}
		err := yaml.Unmarshal([]byte(in), &q)
		if err == nil {
			err = q.Validate()
		}
		if e == "" && err != nil || e != "" && (err == nil || !strings.Contains(err.Error(), e)) {
			t.Errorf("%s: unexpected error %v", in, err)
		}
		if e != "" {
			continue
		}
		data, err := yaml.Marshal(&q)
		must(t, err)
		again := QEMU{}
		must(t, yaml.Unmarshal(data, &again))
		if again.Image != q.Image {
			t.Errorf("%s: %+v", data, again.Image)
		}
	}
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func remoteQEMU(t *testing.T, name, url string, data []byte) QEMU {
	q := QEMU{Image: Image{Name: name, URL: url, SHA256: sum(data)}, Format: "raw", Accel: "tcg"}
	must(t, q.Validate())
	return q
}

func TestDownload(t *testing.T) {
	data := []byte(strings.Repeat("disk", 1000))
	requests := atomic.Int32{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		time.Sleep(100 * time.Millisecond)
		w.Write(data)
	}))
	defer s.Close()
	images := &Images{Dir: filepath.Join(t.TempDir(), "images")}
	q := remoteQEMU(t, "a", s.URL+"/a", data)
	wg := sync.WaitGroup{}
	for range 4 { // Only a download for all the machines.
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := images.Resolve(context.Background(), q)
			if err != nil {
				t.Error(err)
				return
			}
			if got, err := os.ReadFile(r.Image.Path); err != nil || string(got) != string(data) || r.Image.remote() {
				t.Errorf("%v %v", r.Image, err)
			}
		}()
	}
	wg.Wait()
	if n := requests.Load(); n != 1 {
		t.Errorf("%d requests", n)
	}

	bad := q
	bad.Image.Name, bad.Image.SHA256 = "bad", strings.Repeat("0", 64)
	missing := q
	missing.Image.Name, missing.Image.URL = "missing", s.URL+"/missing"
	for e, v := range map[string]QEMU{"wrong checksum": bad, "404": missing} {
		if _, err := images.Resolve(context.Background(), v); err == nil || !strings.Contains(err.Error(), e) {
			t.Errorf("unexpected error %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	stopped := q
	stopped.Image.Name = "stopped"
	if _, err := images.Resolve(ctx, stopped); err == nil {
		t.Error("the download must be interrupted")
	}
	if l, _ := filepath.Glob(filepath.Join(images.Dir, "*.img*")); len(l) != 5 { // One image and four locks.
		t.Errorf("unexpected files %v", l)
	}
	if err := images.Check(map[string]*QEMU{"a": &q, "b": &q}); err != nil {
		t.Error(err)
	}
	other := q
	other.Image.SHA256 = strings.Repeat("0", 64)
	if err := images.Check(map[string]*QEMU{"a": &q, "b": &other}); err == nil || !strings.Contains(err.Error(), "different checksums") {
		t.Errorf("unexpected error %v", err)
	}
	if _, err := Create(context.Background(), Options{Definition: &Definition{QEMU: q}, Dir: t.TempDir()}); err == nil {
		t.Error("the image must be downloaded before")
	}
}

func TestStandalone(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		out, err := exec.Command("qemu-img", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	base, over, data := filepath.Join(dir, "base"), filepath.Join(dir, "over"), filepath.Join(dir, "data")
	run("create", "-q", "-f", "qcow2", base, "1M")
	run("create", "-q", "-f", "qcow2", "-b", base, "-F", "qcow2", over)
	run("create", "-q", "-f", "qcow2", "-o", "data_file="+filepath.Join(dir, "raw"), data, "1M")
	ctx := context.Background()
	if err := standalone(ctx, base, "qcow2"); err != nil {
		t.Error(err)
	}
	for _, f := range []string{over, data} {
		if err := standalone(ctx, f, "qcow2"); err == nil || !strings.Contains(err.Error(), "depends on another file") {
			t.Errorf("%s: unexpected error %v", f, err)
		}
	}
	if err := standalone(ctx, filepath.Join(dir, "raw"), "qcow2"); err == nil {
		t.Error("it isn't a qcow2")
	}
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	images := &Images{Dir: dir}
	q := remoteQEMU(t, "a", "https://x/a", nil)
	used, _, err := images.files(&q)
	must(t, err)
	old := filepath.Join(dir, "old-"+strings.Repeat("0", 16)+".img")
	recent := filepath.Join(dir, "recent-"+strings.Repeat("0", 16)+".img")
	other := filepath.Join(dir, "of-the-user.img")
	for _, f := range []string{used, old, recent, other} {
		must(t, os.WriteFile(f, nil, 0600))
		if f != recent {
			must(t, os.Chtimes(f, time.Time{}, time.Now().Add(-2*keepUnused)))
		}
	}
	must(t, images.Prune(map[string]*QEMU{"a": &q}))
	for f, ok := range map[string]bool{used: true, old: false, recent: true, other: true} {
		if _, err := os.Stat(f); (err == nil) != ok {
			t.Errorf("%s: %v", f, err)
		}
	}
}

// setupQEMU executes the disk of cloud-init in place of a machine: the script
// is that of the image, with other directories.
const setupQEMU = `#!/bin/bash
for a in "$@"; do
  case "$a" in
  *label=CIDATA*) seed=${a#*dir=};;
  *id=result0*) result=${a#*file=};;
  esac
done
echo run >> %[1]s/runs
[ ! -e %[1]s/broken ] || exit 0
sed -e "s#^dir=.*#dir=$seed log=%[1]s/log#" -e 's#/sys/block/vd\*#%[1]s/block/vda#' -e "s#\"/dev/\${b.*#\"$result\"#" \
  -e 's#=/var/lib#=%[1]s/root/var/lib#; s#/etc/#%[1]s/root/etc/#g' "$seed/setup.sh" > %[1]s/script
sh %[1]s/script
`

func TestSetup(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "block/vda"), 0755))
	must(t, os.WriteFile(filepath.Join(dir, "block/vda/serial"), []byte("pawaanpu-result\n"), 0644))
	must(t, os.WriteFile(filepath.Join(dir, "qemu"), []byte(fmt.Sprintf(setupQEMU, dir)), 0755))
	source := filepath.Join(dir, "source")
	must(t, os.WriteFile(source, []byte("one"), 0644))
	base := filepath.Join(dir, "base,1.img")
	must(t, os.WriteFile(base, make([]byte, 1<<20), 0644))
	target := filepath.Join(dir, "root/a b'c/file")
	q := QEMU{Image: Image{Path: base}, Format: "raw", Accel: "tcg", Qemu: filepath.Join(dir, "qemu"), Setup: &Setup{Hooks: []Hook{
		{Name: "files", Files: []File{{Source: source, Path: target, Mode: "0640"}}, Run: "echo done > " + dir + "/first"},
		{Name: "skipped", Unless: "test -e " + dir + "/first", Run: "echo never > " + dir + "/never"},
		{Name: "last", Unless: "false", Run: "echo last > " + dir + "/last"},
	}}}
	must(t, q.Validate())
	logs := []string{}
	images := &Images{Dir: filepath.Join(dir, "images"), Log: func(s string) { logs = append(logs, s) }}
	resolve := func() (QEMU, error) { return images.Resolve(context.Background(), q) }
	runs := func() int { b, _ := os.ReadFile(filepath.Join(dir, "runs")); return strings.Count(string(b), "run") }

	first, err := resolve()
	must(t, err)
	if first.Setup != nil || first.Format != "qcow2" || first.Image.Path == base {
		t.Errorf("unexpected result %+v", first)
	}
	if i, err := os.Stat(target); err != nil || i.Mode().Perm() != 0640 {
		t.Errorf("%v %v", i, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "never")); err == nil {
		t.Error("the hook must be skipped")
	}
	if _, err := os.Stat(filepath.Join(dir, "last")); err != nil {
		t.Error(err)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "hook skipped not needed") {
		t.Errorf("unexpected log %q", logs)
	}
	again, err := resolve()
	if err != nil || again.Image != first.Image || runs() != 1 {
		t.Errorf("%v %v: %d executions", again.Image, err, runs())
	}
	// Another content of a file is another image.
	must(t, os.WriteFile(source, []byte("two"), 0644))
	again, err = resolve()
	if err != nil || again.Image == first.Image || runs() != 2 {
		t.Errorf("%v %v: %d executions", again.Image, err, runs())
	}
	q.Setup = &Setup{Hooks: []Hook{{Name: "wrong", Run: "echo reason\nfalse\necho " + "after"}}}
	must(t, q.Validate())
	if _, err = resolve(); err == nil || !strings.Contains(err.Error(), "the hook wrong failed: reason") || strings.Contains(err.Error(), "after") {
		t.Errorf("unexpected error %v", err)
	}
	must(t, os.WriteFile(filepath.Join(dir, "broken"), nil, 0644))
	if _, err = resolve(); err == nil || !strings.Contains(err.Error(), "without a result") {
		t.Errorf("unexpected error %v", err)
	}
	if l, _ := filepath.Glob(filepath.Join(images.Dir, "*.img")); len(l) != 2 {
		t.Errorf("unexpected images %v", l)
	}
	if l, _ := filepath.Glob(filepath.Join(images.Dir, "setup-*")); len(l) != 0 {
		t.Errorf("unexpected files %v", l)
	}
}

func TestHookDaemon(t *testing.T) {
	q := QEMU{Transport: "tcp"}
	dir := t.TempDir()
	h := Hook{Use: HookDaemon, Name: "daemon", Source: filepath.Join(dir, "daemon"), Services: dir}
	v := h.step(&q)
	if len(v.files) != 5 || !strings.Contains(v.run, "transport=tcp\n") || !strings.Contains(string(v.files[4].data), "tcp:\n    enabled: true") {
		t.Errorf("unexpected step %+v", v)
	}
	// The services are those of the host, and the image changes with them.
	setup := &Setup{Hooks: []Hook{h}}
	must(t, os.WriteFile(h.Source, []byte("daemon"), 0600))
	if _, err := setup.digest(&q); err == nil || !strings.Contains(err.Error(), "mottainai-pawaanpu.service") {
		t.Errorf("unexpected error without the services: %v", err)
	}
	for _, n := range daemonServices {
		must(t, os.WriteFile(filepath.Join(dir, n), []byte(n), 0600))
	}
	first, err := setup.digest(&q)
	must(t, err)
	seed := t.TempDir()
	must(t, setup.seed(&q, seed, "token"))
	for i, n := range daemonServices {
		if data, _ := os.ReadFile(filepath.Join(seed, fmt.Sprintf("h1.f%d", i+2))); string(data) != n {
			t.Errorf("unexpected file for %s: %q", n, data)
		}
	}
	must(t, os.WriteFile(filepath.Join(dir, daemonServices[0]), []byte("new"), 0600))
	if second, err := setup.digest(&q); err != nil || second == first {
		t.Errorf("the services don't change the image: %v", err)
	}
	h = Hook{Use: HookDaemon, Name: "daemon"}
	must(t, h.validate())
	if h.Services != "/usr/share/mottainai-pawaanpu/services" {
		t.Errorf("unexpected services %s", h.Services)
	}
	for _, s := range []string{v.run, setupScript} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(strings.Replace(s, "@CALLS@", "", 1))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v: %s", err, out)
		}
	}
}
