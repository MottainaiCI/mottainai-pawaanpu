/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// Roots contains the overlays of the workspaces with a rootfs. They are mounted
// by the creation of the workspace, or by the first command after a restart.
type Roots struct {
	mu     sync.Mutex
	closed bool
	mounts map[string]*os.File
}

func NewRoots() *Roots { return &Roots{mounts: map[string]*os.File{}} }

// Mount mounts the overlay of a workspace, if it isn't already mounted.
func (r *Roots) Mount(workspace string, s *Spec, dir string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.mount(workspace, s, dir)
	return err
}

func (r *Roots) mount(workspace string, s *Spec, dir string) (*os.File, error) {
	if r.closed {
		return nil, errors.New("the runtime is stopping")
	}
	if f := r.mounts[workspace]; f != nil {
		return f, nil
	}
	f, err := mountRoot(s, dir)
	if err == nil {
		r.mounts[workspace] = f
	}
	return f, err
}

// Open returns a mount for a command. The caller must close it.
func (r *Roots) Open(workspace string, s *Spec, dir string) (*os.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, err := r.mount(workspace, s, dir)
	if err != nil {
		return nil, err
	}
	return cloneRoot(f)
}

// Remove unmounts the overlay of a workspace.
func (r *Roots) Remove(workspace string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f := r.mounts[workspace]; f != nil {
		f.Close()
		delete(r.mounts, workspace)
	}
}

func (r *Roots) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	for id, f := range r.mounts {
		f.Close()
		delete(r.mounts, id)
	}
}

// Prepare verifies the rootfs and defines the architecture of a new workspace.
func (s *Spec) Prepare() error {
	if s.Rootfs == "" {
		return nil
	}
	root, err := filepath.EvalSymlinks(s.Rootfs)
	if err != nil {
		return err
	}
	a, err := rootfsArch(root, s.Arch)
	if err != nil {
		return err
	}
	// The target of the link remains that of the creation of the workspace.
	s.Rootfs, s.Arch = root, a.name
	_, err = s.Qemu()
	return err
}

// Trial verifies a new rootfs as for a workspace, with its overlay on dir, that
// must be empty and private. It returns the architecture.
func Trial(rootfs, arch, dir string, base uint32) (string, error) {
	s := &Spec{Rootfs: rootfs, Arch: arch}
	if err := s.Prepare(); err != nil {
		return "", err
	}
	s.SetBase(base)
	f, err := mountRoot(s, dir)
	if err != nil {
		return "", err
	}
	return s.Arch, f.Close()
}

// Qemu returns the interpreter of the programs, empty if it isn't needed.
func (s *Spec) Qemu() (string, error) {
	if s.Rootfs == "" {
		return "", nil
	}
	a := archByName(s.Arch)
	if a == nil {
		return "", errors.New("unknown architecture " + s.Arch)
	}
	if a.native() {
		return "", nil
	}
	return a.findQemu()
}
