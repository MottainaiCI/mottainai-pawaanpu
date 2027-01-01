/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package filesystem

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"golang.org/x/sys/unix"
)

// WriteTree writes the tar of a directory of root. For uid see OpenRegular.
//
// tar-formers isn't used here because it opens the files by path: a process,
// i.e. of the workspace, could replace a directory with a symlink during the
// visit and read files outside of root.
func WriteTree(ctx context.Context, root *os.Root, dir string, uid uint32, w io.Writer, onEntry func(size uint64)) error {
	tw := tar.NewWriter(w)
	links := map[[2]uint64]string{}
	err := Walk(ctx, root, dir, func(name string, info os.FileInfo) error {
		rel := "."
		if name != dir {
			rel = strings.TrimPrefix(name, dir+"/")
			if dir == "." {
				rel = name
			}
		}
		mode := info.Mode()
		target := ""
		switch {
		case mode.IsDir(), mode.IsRegular():
		case mode&os.ModeSymlink != 0:
			var err error
			if target, err = root.Readlink(name); errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.EINVAL) {
				return nil // Removed or replaced.
			} else if err != nil {
				return err
			}
		default:
			return nil // Sockets, FIFOs and devices.
		}
		var f *os.File
		if mode.IsRegular() {
			var err error
			f, info, err = OpenRegular(root, name, uid)
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			defer f.Close()
		}
		h, err := tar.FileInfoHeader(info, target)
		if err != nil {
			return err
		}
		h.Name = rel
		if info.IsDir() {
			h.Name += "/"
		}
		size := uint64(0)
		if f != nil {
			size = uint64(info.Size())
			if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
				key := [2]uint64{uint64(st.Dev), st.Ino}
				if first, ok := links[key]; ok {
					h.Typeflag, h.Linkname, h.Size = tar.TypeLink, first, 0
					f = nil
					size = 0
				} else {
					links[key] = rel
				}
			}
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if f != nil {
			// The file could grow during the copy.
			n, err := io.Copy(tw, io.LimitReader(f, h.Size))
			if err != nil {
				return err
			}
			if n != h.Size {
				return errs.Precondition("the file %s was truncated during the transfer", name)
			}
		}
		if onEntry != nil {
			onEntry(size)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

// Publish moves the staged file or directory to the destination. It returns
// true if the destination was modified atomically.
func Publish(root *os.Root, stage, dest string, policy controlpb.DestinationPolicy, uid, gid int) (bool, error) {
	if dest == "." {
		return false, merge(root, stage, dest)
	}
	dir, base := path.Split(dest)
	if dir = path.Clean(dir); dir == "" {
		dir = "."
	}
	if err := MkdirAll(root, dir, 0755, uid, gid); err != nil {
		return false, err
	}
	parent, err := OpenDir(root, dir)
	if err != nil {
		return false, err
	}
	defer parent.Close()
	pfd := int(parent.Fd())

	err = unix.Renameat2(unix.AT_FDCWD, stage, pfd, base, unix.RENAME_NOREPLACE)
	if err == nil {
		return true, nil
	}
	exists := errors.Is(err, unix.EEXIST)
	if !exists {
		if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) {
			return false, &fs.PathError{Op: "rename", Path: dest, Err: err}
		}
		// Flag not supported by the
		if _, err := root.Lstat(dest); errors.Is(err, fs.ErrNotExist) {
			return policy != controlpb.DestinationPolicy_DESTINATION_POLICY_FAIL_IF_EXISTS, wrap("rename", dest, unix.Renameat(unix.AT_FDCWD, stage, pfd, base))
		} else if err != nil {
			return false, err
		}
	}
	if policy == controlpb.DestinationPolicy_DESTINATION_POLICY_FAIL_IF_EXISTS {
		return false, &fs.PathError{Op: "publish", Path: dest, Err: fs.ErrExist}
	}

	old, err := root.Lstat(dest)
	if err != nil {
		return false, err
	}
	staged, err := os.Lstat(stage)
	if err != nil {
		return false, err
	}
	switch {
	case !staged.IsDir() && old.IsDir():
		return false, &fs.PathError{Op: "publish", Path: dest, Err: syscall.EISDIR}
	case !staged.IsDir():
		return true, wrap("rename", dest, unix.Renameat(unix.AT_FDCWD, stage, pfd, base))
	case policy == controlpb.DestinationPolicy_DESTINATION_POLICY_MERGE:
		if !old.IsDir() {
			return false, &fs.PathError{Op: "publish", Path: dest, Err: syscall.ENOTDIR}
		}
		return false, merge(root, stage, dest)
	}
	// The old tree goes to the staging directory, removed by the caller.
	err = unix.Renameat2(unix.AT_FDCWD, stage, pfd, base, unix.RENAME_EXCHANGE)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) {
		return false, wrap("rename", dest, err)
	}
	if err := unix.Renameat(pfd, base, unix.AT_FDCWD, stage+".old"); err != nil {
		return false, wrap("rename", dest, err)
	}
	return false, wrap("rename", dest, unix.Renameat(unix.AT_FDCWD, stage, pfd, base))
}

func wrap(op, name string, err error) error {
	if err == nil {
		return nil
	}
	return &fs.PathError{Op: op, Path: name, Err: err}
}

// merge moves the staged entries on an existing directory. Every file is
// replaced atomically, but not the tree.
func merge(root *os.Root, stage, dest string) error {
	entries, err := os.ReadDir(stage)
	if err != nil {
		return err
	}
	d, err := OpenDir(root, dest)
	if err != nil {
		return err
	}
	defer d.Close()
	for _, e := range entries {
		src, dst := path.Join(stage, e.Name()), path.Join(dest, e.Name())
		old, err := root.Lstat(dst)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err == nil && (old.IsDir() || e.IsDir()) {
			if old.IsDir() != e.IsDir() {
				return errs.Precondition("the existing entry %s has a different type", dst)
			}
			if err := merge(root, src, dst); err != nil {
				return err
			}
			continue
		}
		if err := unix.Renameat(unix.AT_FDCWD, src, int(d.Fd()), e.Name()); err != nil {
			return wrap("rename", dst, err)
		}
	}
	return nil
}
