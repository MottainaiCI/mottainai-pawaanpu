/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package filesystem implements the operations on the files of a workspace.
//
// All the operations use os.Root: the processes of the workspace could
// replace a directory with a symlink at any time, and the daemon could have
// more privileges than them.
package filesystem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	DefaultPageSize = 200
	MaxPageSize     = 1000
	// Max entries visited by a request of Search.
	maxVisited = 50000
	maxDepth   = 1000
)

// ErrSkipDir stops the visit of a directory.
var ErrSkipDir = fs.SkipDir

// Clean validates a path of the client. The paths are relative to the
// workspace, a leading / is ignored.
func Clean(p string) (string, error) {
	if strings.ContainsRune(p, 0) {
		return "", errs.Invalid("invalid path")
	}
	p = path.Clean(strings.TrimLeft(p, "/"))
	if !filepath.IsLocal(p) {
		return "", errs.Invalid("the path %q is outside of the workspace", p)
	}
	return p, nil
}

// CleanEntry is like Clean but it refuses the workspace itself.
func CleanEntry(p string) (string, error) {
	p, err := Clean(p)
	if err == nil && p == "." {
		err = errs.Invalid("the root of the workspace is not a valid path for this operation")
	}
	return p, err
}

// OpenDir opens a directory without the risk to block on a FIFO.
func OpenDir(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK, 0)
}

// AnyOwner is for the programs that run with the user of the files: the kernel
// already verifies what it can read.
const AnyOwner = ^uint32(0)

// OpenRegular opens a regular file for reading. If the daemon runs with
// another user, the hard links to files of other users are refused: the
// process could not read them. AnyOwner accepts all of them.
func OpenRegular(root *os.Root, name string, uid uint32) (*os.File, os.FileInfo, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errs.Invalid("%s is not a regular file", name)
	}
	if err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && uid != AnyOwner && st.Nlink > 1 && st.Uid != uid {
			err = &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
		}
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// Names returns the sorted names of a directory.
func Names(root *os.Root, dir string) ([]string, error) {
	f, err := OpenDir(root, dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	slices.Sort(names)
	return names, err
}

// Walk visits a tree in lexical order without following the symlinks. The
// entries removed during the visit are ignored.
func Walk(ctx context.Context, root *os.Root, start string, fn func(name string, info os.FileInfo) error) error {
	info, err := root.Lstat(start)
	if err != nil {
		return err
	}
	err = walk(ctx, root, start, info, fn, 0)
	if errors.Is(err, ErrSkipDir) {
		return nil
	}
	return err
}

func walk(ctx context.Context, root *os.Root, name string, info os.FileInfo,
	fn func(string, os.FileInfo) error, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxDepth {
		return errs.Invalid("%s: too many nested directories", name)
	}
	if err := fn(name, info); err != nil || !info.IsDir() {
		return err
	}
	names, err := Names(root, name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return nil
		}
		return err
	}
	for _, n := range names {
		child := path.Join(name, n)
		ci, err := root.Lstat(child)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := walk(ctx, root, child, ci, fn, depth+1); err != nil && !errors.Is(err, ErrSkipDir) {
			return err
		}
	}
	return nil
}

// Info converts the information of a file.
func Info(name string, i os.FileInfo) *controlpb.FileInfo {
	ans := &controlpb.FileInfo{Path: name, Size: uint64(i.Size()),
		Mode: uint32(i.Mode().Perm()), ModifiedAt: timestamppb.New(i.ModTime())}
	switch {
	case i.Mode().IsRegular():
		ans.Type = controlpb.FileType_FILE_TYPE_REGULAR
	case i.IsDir():
		ans.Type = controlpb.FileType_FILE_TYPE_DIRECTORY
	case i.Mode()&os.ModeSymlink != 0:
		ans.Type = controlpb.FileType_FILE_TYPE_SYMLINK
	default:
		ans.Type = controlpb.FileType_FILE_TYPE_OTHER
	}
	if st, ok := i.Sys().(*syscall.Stat_t); ok {
		ans.Uid, ans.Gid = st.Uid, st.Gid
	}
	return ans
}

// PageSize returns the size to use for a page.
func PageSize(n uint32) int {
	if n == 0 {
		return DefaultPageSize
	}
	return int(min(n, MaxPageSize))
}

// List returns a page of a directory. The token is the last name returned.
func List(root *os.Root, dir, token string, size int) ([]*controlpb.FileInfo, string, error) {
	names, err := Names(root, dir)
	if err != nil {
		return nil, "", err
	}
	from := 0
	if token != "" {
		i, found := slices.BinarySearch(names, token)
		if from = i; found {
			from++
		}
	}
	ans := []*controlpb.FileInfo{}
	for i := from; i < len(names); i++ {
		if len(ans) == size {
			return ans, names[i-1], nil
		}
		p := path.Join(dir, names[i])
		info, err := root.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		ans = append(ans, Info(p, info))
	}
	return ans, "", nil
}

// Search returns a page of the entries with a base name that matches the
// pattern. The token is the last path visited.
func Search(ctx context.Context, root *os.Root, start, pattern string, kind controlpb.FileType,
	token string, size int) ([]*controlpb.FileInfo, string, error) {
	if _, err := path.Match(pattern, ""); err != nil {
		return nil, "", errs.Invalid("invalid pattern %q", pattern)
	}
	var after []string
	if token != "" {
		after = strings.Split(token, "/")
	}
	ans, next, last, visited := []*controlpb.FileInfo{}, "", "", 0
	stop := errors.New("stop")
	err := Walk(ctx, root, start, func(name string, info os.FileInfo) error {
		if name == start {
			return nil
		}
		if after != nil {
			cur := strings.Split(name, "/")
			if slices.Compare(cur, after) <= 0 {
				if info.IsDir() && (len(cur) > len(after) || !slices.Equal(cur, after[:len(cur)])) {
					return ErrSkipDir // Completely visited.
				}
				return nil
			}
		}
		if len(ans) == size || visited == maxVisited {
			next = last
			return stop
		}
		visited++
		last = name
		if ok, _ := path.Match(pattern, path.Base(name)); pattern == "" || ok {
			fi := Info(name, info)
			if kind == controlpb.FileType_FILE_TYPE_UNSPECIFIED || kind == fi.Type {
				ans = append(ans, fi)
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, stop) {
		return nil, "", err
	}
	return ans, next, nil
}

// Checksum returns the sha256 of a regular file.
func Checksum(ctx context.Context, root *os.Root, name string, uid uint32) (string, uint64, error) {
	f, _, err := OpenRegular(root, name, uid)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, &ctxReader{ctx, f})
	return hex.EncodeToString(h.Sum(nil)), uint64(n), err
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Usage returns the bytes allocated and the number of the entries.
func Usage(ctx context.Context, root *os.Root) (bytes, files uint64, err error) {
	seen := map[uint64]bool{} // Inodes with hard links.
	err = Walk(ctx, root, ".", func(name string, info os.FileInfo) error {
		if name == "." {
			return nil
		}
		files++
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			if st.Nlink > 1 && !info.IsDir() {
				if seen[st.Ino] {
					return nil
				}
				seen[st.Ino] = true
			}
			bytes += uint64(st.Blocks) * 512
		}
		return nil
	})
	return bytes, files, err
}

// MkdirAll creates the missing directories with the owner of the workspace.
func MkdirAll(root *os.Root, dir string, mode os.FileMode, uid, gid int) error {
	if dir == "." {
		return nil
	}
	cur := ""
	for _, p := range strings.Split(dir, "/") {
		cur = path.Join(cur, p)
		err := root.Mkdir(cur, mode)
		if errors.Is(err, fs.ErrExist) {
			info, serr := root.Stat(cur)
			if serr != nil {
				return serr
			}
			if !info.IsDir() {
				return &fs.PathError{Op: "mkdir", Path: cur, Err: syscall.ENOTDIR}
			}
			continue
		}
		if err != nil {
			return err
		}
		if uid >= 0 {
			if err := root.Lchown(cur, uid, gid); err != nil {
				return err
			}
		}
	}
	return nil
}
