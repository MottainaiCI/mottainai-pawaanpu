/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package tarformers extracts and creates the archives with tar-formers.
//
// tar-formers trusts the content of the archives: this package validates
// every entry before the extraction, so an archive can't write or link files
// outside of the target directory.
package tarformers

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/geaaru/tar-formers/pkg/executor"
	"github.com/geaaru/tar-formers/pkg/specs"
	"golang.org/x/sys/unix"
)

// ErrUnsafe is returned for the archives refused by the validation.
var ErrUnsafe = errors.New("unsafe archive")

// ErrLimit is returned for the archives over the limits.
var ErrLimit = errors.New("archive over the limits")

// Limits of an archive, 0 is unlimited.
type Limits struct {
	MaxSize     uint64 // Sum of the files.
	MaxFileSize uint64
	MaxEntries  int
}

// Options of the extraction.
type Options struct {
	Limits
	// UID and GID of the files, -1 for the user of the process. The owners of
	// the archive are ignored.
	UID, GID int
	// Rootfs extracts a complete root filesystem, i.e. that of docker export:
	// the files maintain their owners, the directories the sticky bit, and the
	// devices are skipped. UID and GID are ignored.
	Rootfs bool
	// OnEntry is called before the extraction of every entry.
	OnEntry func(size uint64) error
}

// Result of an extraction.
type Result struct {
	Bytes   uint64
	Entries uint64
}

// maxID is the last user and group of a rootfs.
const maxID = 65535

type dirMeta struct {
	mode     os.FileMode
	uid, gid int
	mtime    time.Time
}

type extractor struct {
	opts     Options
	dir      string
	res      Result
	symlinks map[string]bool
	dirs     map[string]dirMeta
	skipped  map[string]bool // Devices of a rootfs.
	// Last regular file: its time is set when the content is written.
	lastFile  string
	lastMtime time.Time
}

func newTarFormers() *executor.TarFormers {
	cfg := specs.NewConfig(nil)
	cfg.GetLogging().Level = "error"
	return executor.NewTarFormers(cfg)
}

// Extract extracts the tar stream on a new directory, that must be empty and
// not accessible by other users: the validation supposes that nobody modifies
// it. On error the directory contains a partial extraction.
func Extract(ctx context.Context, r io.Reader, dir string, opts Options) (*Result, error) {
	if entries, err := os.ReadDir(dir); err != nil {
		return nil, err
	} else if len(entries) > 0 {
		return nil, fmt.Errorf("the directory %s is not empty", dir)
	}
	if opts.UID < 0 {
		opts.UID = os.Geteuid()
	}
	if opts.GID < 0 {
		opts.GID = os.Getegid()
	}
	if opts.Rootfs {
		opts.UID, opts.GID = 0, 0 // Of the directories that aren't on the archive.
	}
	x := &extractor{opts: opts, dir: dir, symlinks: map[string]bool{}, dirs: map[string]dirMeta{}, skipped: map[string]bool{}}

	in := io.Reader(&ctxReader{ctx, r})
	if opts.MaxSize > 0 {
		// The headers are not included on the size of the files.
		in = &limitReader{r: in, left: opts.MaxSize + 64<<20 + 4096*uint64(max(opts.MaxEntries, 0))}
	}
	tf := newTarFormers()
	tf.SetReader(in)
	tf.SetFileHandler(x.handle)
	spec := specs.NewSpecFile()
	spec.SameOwner = true
	spec.SameChtimes = false // It follows the symlinks.
	spec.BrokenLinksFatal = true
	spec.SkipSync = true
	if err := tf.RunTask(spec, dir); err != nil {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		return nil, err
	}
	if err := x.finish(); err != nil {
		return nil, err
	}
	// Read the padding, to verify the checksum of the compression.
	if _, err := io.Copy(io.Discard, in); err != nil {
		return nil, err
	}
	return &x.res, nil
}

func unsafe(format string, a ...interface{}) error {
	return fmt.Errorf("%w: "+format, append([]interface{}{ErrUnsafe}, a...)...)
}

func cleanName(name string) (string, error) {
	if len(name) > unix.PathMax || strings.ContainsRune(name, 0) || strings.HasPrefix(name, "/") {
		return "", unsafe("invalid path %.200q", name)
	}
	// The path is verified before the clean: a/../../b is refused also if
	// a/../b would be valid.
	for _, p := range strings.Split(name, "/") {
		if p == ".." {
			return "", unsafe("path %q with ..", name)
		}
	}
	c := path.Clean(name)
	if !filepath.IsLocal(c) {
		return "", unsafe("invalid path %q", name)
	}
	return c, nil
}

// checkParents refuses the entries under a symlink and registers the
// directories that are not on the archive.
func (x *extractor) checkParents(name string) error {
	for d := path.Dir(name); d != "."; d = path.Dir(d) {
		if x.symlinks[d] {
			return unsafe("%q is under the symlink %q", name, d)
		}
		if _, ok := x.dirs[d]; !ok {
			x.dirs[d] = dirMeta{mode: 0755, uid: x.opts.UID, gid: x.opts.GID}
		}
	}
	return nil
}

func (x *extractor) handle(_, _ string, h *tar.Header, _ io.Reader,
	op *executor.TarFileOperation, _ *executor.TarFormers) error {
	if err := x.flushFile(); err != nil {
		return err
	}
	name, err := cleanName(h.Name)
	if err != nil {
		return err
	}
	if name == "." {
		if h.Typeflag != tar.TypeDir {
			return unsafe("invalid entry %q", h.Name)
		}
		op.Skip = true
		return nil
	}
	x.res.Entries++
	if x.opts.MaxEntries > 0 && x.res.Entries > uint64(x.opts.MaxEntries) {
		return fmt.Errorf("%w: more than %d entries", ErrLimit, x.opts.MaxEntries)
	}
	if err := x.checkParents(name); err != nil {
		return err
	}
	_, isDir := x.dirs[name]
	if x.symlinks[name] || (isDir && h.Typeflag != tar.TypeDir) {
		return unsafe("%q is defined more times with different types", name)
	}

	op.Rename, op.NewName = true, name
	size := uint64(0)
	mtime := h.ModTime
	if !x.opts.Rootfs {
		h.Uid, h.Gid = x.opts.UID, x.opts.GID
	} else if h.Uid < 0 || h.Uid > maxID || h.Gid < 0 || h.Gid > maxID {
		return unsafe("owner %d:%d of %q not valid: the max is %d", h.Uid, h.Gid, name, maxID)
	} else if strings.HasPrefix(path.Base(name), ".wh.") {
		return unsafe("%q belongs to the layer of an image: a complete root filesystem is required", name)
	}
	sticky := h.Mode&unix.S_ISVTX != 0
	h.Mode &= 0777                    // Without setuid, setgid and sticky.
	h.Xattrs, h.PAXRecords = nil, nil //nolint:staticcheck // Used by tar-formers.

	switch h.Typeflag {
	case tar.TypeReg, tar.TypeRegA: //nolint:staticcheck // Old archives.
		if h.Size < 0 {
			return unsafe("invalid size of %q", name)
		}
		size = uint64(h.Size)
		if x.opts.MaxFileSize > 0 && size > x.opts.MaxFileSize {
			return fmt.Errorf("%w: file %q of %d bytes", ErrLimit, name, size)
		}
		x.lastFile, x.lastMtime = name, mtime
	case tar.TypeDir:
		x.dirs[name] = dirMeta{mode: os.FileMode(h.Mode), uid: h.Uid, gid: h.Gid, mtime: mtime}
		if sticky && x.opts.Rootfs {
			d := x.dirs[name]
			d.mode |= os.ModeSticky
			x.dirs[name] = d
		}
		// The final mode is set at the end: it could be not writable.
		h.Mode |= 0700
	case tar.TypeSymlink:
		if h.Linkname == "" || len(h.Linkname) >= unix.PathMax || strings.ContainsRune(h.Linkname, 0) {
			return unsafe("invalid symlink %q", name)
		}
		// The target is not verified: the symlink is never followed here.
		x.symlinks[name] = true
	case tar.TypeLink:
		target, err := cleanName(h.Linkname)
		if err != nil {
			return err
		}
		if err := x.checkParents(target); err != nil {
			return err
		}
		if target == "." || target == name {
			return unsafe("invalid hard link %q", name)
		}
		if x.skipped[target] {
			x.skipped[name], op.Skip = true, true
			return nil
		}
		if x.symlinks[target] {
			x.symlinks[name] = true
		}
		op.NewLinkname = target
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		if x.opts.Rootfs {
			// The commands have their own /dev.
			x.skipped[name], op.Skip = true, true
			return nil
		}
		fallthrough
	default:
		return unsafe("type %q of the entry %q not supported", h.Typeflag, name)
	}

	if x.opts.MaxSize > 0 && (size > x.opts.MaxSize || x.res.Bytes > x.opts.MaxSize-size) {
		return fmt.Errorf("%w: more than %d bytes", ErrLimit, x.opts.MaxSize)
	}
	x.res.Bytes += size
	if x.opts.OnEntry != nil {
		return x.opts.OnEntry(size)
	}
	return nil
}

func (x *extractor) flushFile() error {
	if x.lastFile == "" {
		return nil
	}
	f := x.lastFile
	x.lastFile = ""
	return x.setTime(f, x.lastMtime)
}

func (x *extractor) setTime(name string, t time.Time) error {
	if t.IsZero() {
		return nil
	}
	ts, err := unix.TimeToTimespec(t)
	if err != nil {
		return nil // Not representable: keep the current time.
	}
	err = unix.UtimesNanoAt(unix.AT_FDCWD, filepath.Join(x.dir, name),
		[]unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil // Replaced by a link.
	}
	return err
}

// finish sets the attributes of the directories, from the deepest.
func (x *extractor) finish() error {
	// The last file could be replaced by a link: the time is optional.
	if err := x.flushFile(); err != nil {
		return err
	}
	names := make([]string, 0, len(x.dirs))
	for n := range x.dirs {
		names = append(names, n)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for _, n := range names {
		p, m := filepath.Join(x.dir, n), x.dirs[n]
		info, err := os.Lstat(p)
		if x.opts.Rootfs && errors.Is(err, unix.ENOENT) {
			continue // It would have contained only devices.
		}
		if err != nil || !info.IsDir() {
			return unsafe("%q is not a directory", n)
		}
		if err := os.Lchown(p, m.uid, m.gid); err != nil {
			return err
		}
		if err := os.Chmod(p, m.mode); err != nil {
			return err
		}
		if err := x.setTime(n, m.mtime); err != nil {
			return err
		}
	}
	return nil
}

// Create writes the tar of a local directory. The paths are relative to the
// directory. It must be used only for directories not modified by untrusted
// processes.
func Create(ctx context.Context, w io.Writer, dir string) error {
	dir, err := filepath.Abs(dir)
	if err == nil {
		dir, err = filepath.EvalSymlinks(dir)
	}
	if err != nil {
		return err
	}
	if info, err := os.Stat(dir); err != nil {
		return err
	} else if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	tf := newTarFormers()
	tf.SetWriter(&ctxWriter{ctx, w})
	tf.SetFileWriterHandler(func(p, _ string, h *tar.Header, _ *tar.Writer,
		op *executor.TarFileOperation, _ *executor.TarFormers) error {
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeDir, tar.TypeSymlink, tar.TypeLink:
		default:
			return fmt.Errorf("type of the file %s not supported", p)
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		op.Rename, op.NewName = true, filepath.ToSlash(rel)
		return nil
	})
	spec := specs.NewSpecFile()
	spec.Writer = specs.NewWriter()
	spec.Writer.AddDir(dir)
	if err := tf.RunTaskWriter(spec); err != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return err
	}
	return nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *ctxReader) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil {
		return 0, context.Cause(r.ctx)
	}
	return r.r.Read(p)
}

type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (w *ctxWriter) Write(p []byte) (int, error) {
	if w.ctx.Err() != nil {
		return 0, context.Cause(w.ctx)
	}
	return w.w.Write(p)
}

type limitReader struct {
	r    io.Reader
	left uint64
}

func (l *limitReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if uint64(n) > l.left {
		return 0, fmt.Errorf("%w: too many data", ErrLimit)
	}
	l.left -= uint64(n)
	return n, err
}
