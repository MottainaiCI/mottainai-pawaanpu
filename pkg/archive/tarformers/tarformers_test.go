/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package tarformers

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type entry struct {
	tar.Header
	body string
}

func reg(name, body string) entry {
	return entry{tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0644}, body}
}

func link(t byte, name, target string) entry {
	return entry{tar.Header{Name: name, Linkname: target, Typeflag: t, Mode: 0777}, ""}
}

func build(t *testing.T, entries []entry) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		h := e.Header
		h.Size = int64(len(e.body))
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	return &b
}

func extract(t *testing.T, entries []entry, l Limits) (root, dst string, res *Result, err error) {
	t.Helper()
	root = t.TempDir()
	dst = filepath.Join(root, "dst")
	for _, d := range []string{dst, filepath.Join(root, "outside")} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "secret"), []byte("host"), 0600); err != nil {
		t.Fatal(err)
	}
	res, err = Extract(context.Background(), build(t, entries), dst, Options{Limits: l, UID: -1, GID: -1})
	return
}

func TestUnsafeArchives(t *testing.T) {
	const sym, hard = tar.TypeSymlink, tar.TypeLink
	for name, entries := range map[string][]entry{
		"dotdot":              {reg("../evil", "x")},
		"dotdot inside":       {reg("a/../../evil", "x")},
		"absolute":            {reg("/evil", "x")},
		"hardlink outside":    {link(hard, "leak", "../secret")},
		"hardlink absolute":   {link(hard, "leak", "/etc/passwd")},
		"file under symlink":  {link(sym, "a", "../outside"), reg("a/pwn", "x")},
		"link under symlink":  {link(sym, "a", "../outside"), link(sym, "a/pwn", "/etc")},
		"hardlink of symlink": {link(sym, "a", "../outside"), link(hard, "b", "a"), link(sym, "b/pwn", "/etc")},
		"hardlink via link":   {link(sym, "a", ".."), link(hard, "b", "a/secret")},
		"dir then symlink":    {entry{tar.Header{Name: "a", Typeflag: tar.TypeDir, Mode: 0755}, ""}, link(sym, "a", "../outside")},
		"symlink then dir":    {link(sym, "a", "../outside"), entry{tar.Header{Name: "a", Typeflag: tar.TypeDir, Mode: 0777}, ""}},
		"fifo":                {entry{tar.Header{Name: "f", Typeflag: tar.TypeFifo}, ""}},
		"device":              {entry{tar.Header{Name: "d", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}, ""}},
	} {
		t.Run(name, func(t *testing.T) {
			root, _, _, err := extract(t, entries, Limits{})
			if !errors.Is(err, ErrUnsafe) {
				t.Errorf("expected ErrUnsafe, got %v", err)
			}
			out, _ := os.ReadDir(filepath.Join(root, "outside"))
			if _, err := os.Lstat(filepath.Join(root, "evil")); err == nil || len(out) > 0 {
				t.Error("files written outside of the target")
			}
		})
	}
}

func TestLimits(t *testing.T) {
	big := []entry{reg("a", strings.Repeat("x", 1000)), reg("b", strings.Repeat("x", 1000))}
	for name, l := range map[string]Limits{
		"size": {MaxSize: 1500}, "file": {MaxFileSize: 999}, "entries": {MaxEntries: 1},
	} {
		if _, _, _, err := extract(t, big, l); !errors.Is(err, ErrLimit) {
			t.Errorf("%s: expected ErrLimit, got %v", name, err)
		}
	}
	if _, _, res, err := extract(t, big, Limits{MaxSize: 2000, MaxFileSize: 1000, MaxEntries: 2}); err != nil || res.Bytes != 2000 {
		t.Errorf("valid archive refused: %v", err)
	}
}

func TestExtractAttributes(t *testing.T) {
	mt := time.Unix(1600000000, 0)
	e := []entry{
		{tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0777}, ""},
		{tar.Header{Name: "ro/", Typeflag: tar.TypeDir, Mode: 0555, ModTime: mt}, ""},
		{tar.Header{Name: "ro/suid", Typeflag: tar.TypeReg, Mode: 04755, ModTime: mt, Uid: 12345}, "data"},
		reg("implicit/dir/file", "x"),
		link(tar.TypeSymlink, "ro/abs", "/etc/passwd"),
		link(tar.TypeLink, "hard", "ro/suid"),
	}
	before, _ := os.Stat("/etc/passwd")
	_, dst, _, err := extract(t, e, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(dst, "ro"), 0755)
	for name, mode := range map[string]os.FileMode{
		"ro": 0555 | os.ModeDir, "ro/suid": 0755, "implicit": 0755 | os.ModeDir, "implicit/dir": 0755 | os.ModeDir, "hard": 0755,
	} {
		i, err := os.Lstat(filepath.Join(dst, name))
		if err != nil || i.Mode() != mode {
			t.Errorf("%s: expected mode %s, got %v %v", name, mode, i, err)
		}
	}
	for _, n := range []string{"ro", "ro/suid"} {
		if i, _ := os.Stat(filepath.Join(dst, n)); !i.ModTime().Equal(mt) {
			t.Errorf("%s: wrong time %s", n, i.ModTime())
		}
	}
	if after, _ := os.Stat("/etc/passwd"); !after.ModTime().Equal(before.ModTime()) {
		t.Error("target of the symlink modified")
	}
}

func TestCreateExtract(t *testing.T) {
	src := t.TempDir()
	os.MkdirAll(filepath.Join(src, "a/b"), 0750)
	os.WriteFile(filepath.Join(src, "a/b/f"), []byte("hello"), 0600)
	os.Link(filepath.Join(src, "a/b/f"), filepath.Join(src, "z"))
	os.Symlink("b/f", filepath.Join(src, "a/s"))
	var b bytes.Buffer
	if err := Create(context.Background(), &b, src); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	res, err := Extract(context.Background(), &b, dst, Options{UID: -1, GID: -1})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"a/b/f", "z", "a/s"} {
		if d, err := os.ReadFile(filepath.Join(dst, f)); err != nil || string(d) != "hello" {
			t.Errorf("%s: %q %v", f, d, err)
		}
	}
	if res.Bytes != 5 || res.Entries != 5 {
		t.Errorf("unexpected result %+v", res)
	}
}

func TestExtractRootfs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("it requires root")
	}
	own := func(e entry, uid, gid int, mode int64) entry {
		e.Uid, e.Gid, e.Mode = uid, gid, mode
		return e
	}
	run := func(entries ...entry) (string, error) {
		dir := t.TempDir()
		_, err := Extract(context.Background(), build(t, entries), dir, Options{Rootfs: true, UID: 5, GID: 5})
		return dir, err
	}
	xattr := own(reg("usr/bin/ping", "x"), 0, 0, 0755)
	xattr.PAXRecords = map[string]string{"SCHILY.xattr.user.overlay.opaque": "y"}
	dir, err := run(own(entry{Header: tar.Header{Name: "./", Typeflag: tar.TypeDir}}, 7, 7, 0700),
		own(reg("usr/bin/su", "x"), 0, 42, 04755), link(tar.TypeSymlink, "bin", "usr/bin"),
		own(entry{Header: tar.Header{Name: "tmp/", Typeflag: tar.TypeDir}}, 0, 0, 01777),
		own(entry{Header: tar.Header{Name: "home/a/", Typeflag: tar.TypeDir}}, 1000, 65535, 02750),
		own(link(tar.TypeSymlink, "home/a/l", "/etc/passwd"), 1000, 1000, 0777), xattr,
		entry{Header: tar.Header{Name: "dev/null", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}},
		link(tar.TypeLink, "dev/zero", "dev/null"), entry{Header: tar.Header{Name: "run/f", Typeflag: tar.TypeFifo}},
		own(link(tar.TypeLink, "usr/bin/sudo", "usr/bin/su"), 0, 42, 04755))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"usr": "drwxr-xr-x 0:0", "usr/bin/su": "-rwxr-xr-x 0:42", "usr/bin/sudo": "-rwxr-xr-x 0:42", "tmp": "dtrwxrwxrwx 0:0",
		"home/a": "drwxr-x--- 1000:65535", "home/a/l": "Lrwxrwxrwx 1000:1000", "bin": "Lrwxrwxrwx 0:0",
	} {
		i, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			t.Error(err)
			continue
		}
		st := i.Sys().(*syscall.Stat_t)
		if got := fmt.Sprintf("%s %d:%d", i.Mode(), st.Uid, st.Gid); got != want {
			t.Errorf("%s: %s instead of %s", name, got, want)
		}
	}
	for _, n := range []string{"dev/null", "dev/zero", "run/f"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			t.Errorf("%s was created", n)
		}
	}
	if n, _ := syscall.Listxattr(filepath.Join(dir, "usr/bin/ping"), make([]byte, 256)); n > 0 {
		t.Error("unexpected attributes")
	}
	for name, e := range map[string][]entry{
		"uid":        {own(reg("a", ""), 65536, 0, 0644)},
		"gid":        {own(reg("a", ""), 0, 1<<20, 0644)},
		"parent":     {reg("../a", "")},
		"absolute":   {reg("/etc/a", "")},
		"symlink":    {link(tar.TypeSymlink, "bin", "/usr/bin"), reg("bin/sh", "")},
		"hard link":  {link(tar.TypeLink, "a", "../secret")},
		"whiteout":   {reg("etc/.wh.passwd", "")},
		"dev parent": {link(tar.TypeSymlink, "dev", "/dev"), entry{Header: tar.Header{Name: "dev/x", Typeflag: tar.TypeChar}}},
	} {
		if _, err := run(e...); !errors.Is(err, ErrUnsafe) {
			t.Errorf("%s: unexpected error %v", name, err)
		}
	}
}
