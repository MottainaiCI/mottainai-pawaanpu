/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package mcp

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/filesystem"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/archive/tarformers"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
)

// The local directories are used only through os.Root: another process could
// replace a directory with a symlink after the verification of its path, and the
// transfers continue in background.

// localDir opens the root of <root>:<path> and returns also the relative path.
func (x *session) localDir(s string, write bool) (*os.Root, string, error) {
	name, rel, _ := strings.Cut(s, ":")
	for _, r := range x.cfg.Local.Roots {
		if r.Name != name {
			continue
		}
		if write && r.ReadOnly {
			return nil, "", integration.BadRequest("the directory %s is read-only", name)
		}
		if rel = root(rel); !filepath.IsLocal(rel) {
			return nil, "", integration.BadRequest("invalid path %q", rel)
		}
		dir, err := os.OpenRoot(r.Path)
		if err != nil {
			return nil, "", integration.BadRequest("directory %s not accessible", name)
		}
		return dir, filepath.Clean(rel), nil
	}
	return nil, "", integration.BadRequest("unknown local directory %q", name)
}

// notAccessible doesn't tell what there is outside of the root.
func notAccessible(s string) error {
	return integration.BadRequest("%q isn't an accessible directory, or a link goes outside of its root", s)
}

// openSource opens the directory of an upload.
func (x *session) openSource(s string) (*os.Root, error) {
	dir, rel, err := x.localDir(s, false)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	ans, err := dir.OpenRoot(rel)
	if err != nil {
		return nil, notAccessible(s)
	}
	return ans, nil
}

func uploadDir(ctx context.Context, c *client, ws string, source *os.Root, destination string, o pawaanpu.TransferOption) error {
	r, w := io.Pipe()
	defer r.Close()
	go func() { w.CloseWithError(filesystem.WriteTree(ctx, source, ".", filesystem.AnyOwner, w, nil)) }()
	return c.Archives.UploadTar(ctx, ws, r, destination, o)
}

// destination is the directory of a fetch, that could not exist yet.
type destination struct {
	parent *os.Root
	name   string
}

func (d *destination) Close() error { return d.parent.Close() }

// openDestination creates and opens the parent of the directory of a fetch.
func (x *session) openDestination(s string) (*destination, error) {
	dir, rel, err := x.localDir(s, true)
	if err != nil {
		return nil, err
	}
	if rel == "." {
		return &destination{dir, rel}, nil
	}
	defer dir.Close()
	if i, err := dir.Stat(rel); err == nil && !i.IsDir() {
		return nil, notAccessible(s)
	} else if err != nil {
		// A broken link, or that goes outside, exists for Lstat.
		if _, lerr := dir.Lstat(rel); lerr == nil || !errors.Is(err, fs.ErrNotExist) {
			return nil, notAccessible(s)
		}
	}
	if err := filesystem.MkdirAll(dir, path.Dir(rel), 0755, -1, -1); err != nil {
		return nil, notAccessible(s)
	}
	parent, err := dir.OpenRoot(path.Dir(rel))
	if err != nil {
		return nil, notAccessible(s)
	}
	return &destination{parent, path.Base(rel)}, nil
}

// fetchDir extracts the files on a private directory and moves them only if the
// transfer is valid.
func fetchDir(ctx context.Context, c *client, ws, source string, d *destination, o pawaanpu.TransferOption) error {
	name := ".pawaanpu-" + rand.Text()
	if err := d.parent.Mkdir(name, 0700); err != nil {
		return err
	}
	defer d.parent.Remove(name) // Empty.
	f, err := filesystem.OpenDir(d.parent, name)
	if err != nil {
		return err
	}
	defer f.Close()
	// The other users can rename the directory but not enter it.
	if i, err := f.Stat(); err != nil {
		return err
	} else if !private(i) {
		return fmt.Errorf("the directory %s was replaced", name)
	}
	// This path is always that of the directory opened.
	stage := fmt.Sprintf("/proc/self/fd/%d/content", f.Fd())
	if err := os.Mkdir(stage, 0755); err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	r, w := io.Pipe()
	extracted := make(chan error, 1)
	go func() {
		_, err := tarformers.Extract(ctx, r, stage, tarformers.Options{UID: -1, GID: -1})
		r.CloseWithError(err) // Without an error all the stream was read.
		extracted <- err
	}()
	err = c.Archives.FetchTar(ctx, ws, source, w, o)
	w.CloseWithError(err)
	if xerr := <-extracted; err == nil {
		err = xerr
	}
	if err == nil {
		err = os.Chmod(stage, 0755)
	}
	if err != nil {
		return err
	}
	_, err = filesystem.Publish(d.parent, stage, d.name, controlpb.DestinationPolicy_DESTINATION_POLICY_MERGE, -1, -1)
	return err
}

func private(i os.FileInfo) bool {
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && i.Mode().Perm()&0077 == 0
}
