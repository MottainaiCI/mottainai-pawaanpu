/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package profiles

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/isolation"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/status"
)

// The directory of the rootfs contains:
//
//	<profile>/<hash>       the files, never modified after the import
//	<profile>/<hash>.json  the description
//	.staging               imports in progress
//	.trash                 directories to delete
const (
	stagingName = ".staging"
	trashName   = ".trash"
	// Space that must remain free on the filesystem.
	reservedSpace = 256 << 20
	hashLength    = 32
)

var hashRegex = regexp.MustCompile(`^[0-9a-f]{32}$`)

type rootfsInfo struct {
	Sha256   string    `json:"sha256"`
	Bytes    uint64    `json:"bytes"`
	Files    uint64    `json:"files"`
	Arch     string    `json:"arch"`
	Author   string    `json:"author"`
	Uploaded time.Time `json:"uploaded"`
}

// prepareRootfs creates the directories and discards the interrupted imports.
func (s *Store) prepareRootfs() error {
	if err := os.MkdirAll(filepath.Join(s.rootfs, trashName), 0700); err != nil {
		return err
	}
	if err := os.Chmod(s.rootfs, 0700); err != nil {
		return err
	}
	staging := filepath.Join(s.rootfs, stagingName)
	if err := s.trash(staging); err != nil {
		return err
	}
	return os.Mkdir(staging, 0700)
}

// trash moves a directory, deleted later by collect.
func (s *Store) trash(dir string) error {
	err := os.Rename(dir, filepath.Join(s.rootfs, trashName, security.NewID("t")))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// rootfsInfo returns nil for a rootfs of the administrator.
func (s *Store) rootfsInfo(rootfs string) *rootfsInfo {
	if !strings.HasPrefix(rootfs, s.rootfs+"/") {
		return nil
	}
	data, err := os.ReadFile(rootfs + ".json")
	i := &rootfsInfo{}
	if err != nil || json.Unmarshal(data, i) != nil {
		return nil
	}
	return i
}

// collect deletes the rootfs received that aren't used anymore.
func (s *Store) collect(ctx context.Context) {
	s.ops.Lock() // No imports between the rename and the change of the profile.
	profiles, err := os.ReadDir(s.rootfs)
	if err != nil {
		s.log.Errorf("rootfs of the isolation profiles: %s", err)
	}
	// Read after the directory, with the workspaces during their creation.
	used := map[string]bool{}
	s.mu.Lock()
	for _, e := range s.entries {
		used[e.profile.Rootfs] = true
	}
	for _, r := range s.revisions {
		for _, i := range r.List {
			used[s.revisionPath(i)] = true
		}
	}
	for l := range s.leases {
		used[l.rootfs] = true
	}
	for _, w := range s.workspaces.Isolated() {
		used[w.Spec.Rootfs] = true
	}
	s.mu.Unlock()
	for _, p := range profiles {
		if !p.IsDir() || !nameRegex.MatchString(p.Name()) {
			continue
		}
		dir := filepath.Join(s.rootfs, p.Name())
		all, _ := os.ReadDir(dir)
		for _, r := range all {
			hash, isInfo := strings.CutSuffix(r.Name(), ".json")
			rootfs := filepath.Join(dir, hash)
			if !hashRegex.MatchString(hash) || used[rootfs] {
				continue
			}
			if err := s.trash(filepath.Join(dir, r.Name())); err != nil {
				s.log.Errorf("rootfs %s: %s", rootfs, err)
			} else if !isInfo {
				s.log.Infof("rootfs %s not used anymore: deleted", rootfs)
			}
		}
		_ = os.Remove(dir) // Only if it's empty.
	}
	s.ops.Unlock()

	trash := filepath.Join(s.rootfs, trashName)
	all, _ := os.ReadDir(trash)
	for _, e := range all {
		if ctx.Err() != nil {
			return
		}
		if err := os.RemoveAll(filepath.Join(trash, e.Name())); err != nil {
			s.log.Errorf("rootfs not deleted: %s", err)
		}
	}
}

// Import is an operation with a new rootfs, received by the data plane.
type Import struct {
	s      *Store
	author string
	op     Operation
	arch   string // Declared by the profile.
	found  string // Of the rootfs.
}

// Prepare verifies an operation before the reception of its rootfs.
func (s *Store) Prepare(author string, op Operation) (*Import, error) {
	if err := s.managed(); err != nil {
		return nil, err
	}
	if s.unsupported != nil {
		return nil, errs.Precondition("the rootfs are not available: %s", s.unsupported)
	}
	s.ops.Lock()
	defer s.ops.Unlock()
	i := &Import{s: s, author: author, op: op}
	p, err := s.plan(author, op, filepath.Join(s.rootfs, op.Name, "new"))
	if err != nil {
		return nil, err
	}
	i.arch = p.next.Arch
	dir := filepath.Join(s.rootfs, op.Name)
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		if n := strings.TrimSuffix(e.Name(), ".json"); !hashRegex.MatchString(n) && !strings.HasPrefix(n, ".") {
			return nil, errs.Precondition("the directory %s contains files not created by the daemon: move them", dir)
		}
	}
	return i, i.Space(0)
}

// Name returns the profile.
func (i *Import) Name() string { return i.op.Name }

// Stage returns the private directory of an import.
func (i *Import) Stage(id string) string { return filepath.Join(i.s.rootfs, stagingName, id) }

// Space verifies that the filesystem has enough space for other files.
func (i *Import) Space(size uint64) error {
	if _, free := resources.Disk(i.s.rootfs); free < reservedSpace || free-reservedSpace < size {
		hint := ""
		if i.s.previous(i.op.Name) {
			hint = "; the previous revisions of the profile " + i.op.Name + " can be deleted: see pawaanpuctl isolation update --revisions"
		}
		return errs.Exhausted("not enough space for the rootfs on %s: %s must remain free%s", i.s.rootfs, config.ByteSize(reservedSpace), hint)
	}
	return nil
}

// Verify checks the files extracted on the directory content of stage.
func (i *Import) Verify(stage string) error {
	dir := filepath.Join(stage, "content")
	// The attributes of the root aren't those of the archive.
	if err := os.Chown(dir, 0, 0); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0755); err != nil {
		return err
	}
	trial := filepath.Join(stage, "trial")
	if err := os.Mkdir(trial, 0700); err != nil {
		return err
	}
	var err error
	u := i.s.cfg.Execution
	if i.found, err = isolation.Trial(dir, i.arch, trial, u.IsolationUIDStart+u.IsolationUIDCount); err != nil {
		for _, f := range []string{"oci-layout", "manifest.json"} {
			if _, serr := os.Lstat(filepath.Join(dir, f)); serr == nil {
				return errs.Invalid("the archive contains the layers of an image: a root filesystem is required, i.e. that of docker export")
			}
		}
		return errs.Invalid("rootfs not valid: %s", err)
	}
	// On the disk before the profile that uses it.
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return unix.Syncfs(int(f.Fd()))
}

// Commit activates the rootfs verified.
func (i *Import) Commit(stage, sha256 string, bytes, files uint64) error {
	s := i.s
	s.ops.Lock()
	defer s.ops.Unlock()
	dir := filepath.Join(s.rootfs, i.op.Name)
	target := filepath.Join(dir, sha256[:hashLength])
	// The profile could be changed during the transfer.
	p, err := s.plan(i.author, i.op, target)
	if err != nil {
		return err
	}
	if p.next.Arch != "" && p.next.Arch != i.found {
		return errs.Precondition("the isolation profile %s was modified during the transfer", i.op.Name)
	}
	_, derr := os.Lstat(target)
	if info := s.rootfsInfo(target); derr == nil && info != nil && info.Sha256 == sha256 {
		return s.execute(i.author, p) // The same archive again.
	} else if derr == nil {
		return errs.Precondition("the directory %s already exists", target)
	}
	data, err := json.MarshalIndent(&rootfsInfo{Sha256: sha256, Bytes: bytes, Files: files, Arch: i.found,
		Author: i.author, Uploaded: time.Now()}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := writeFile(target+".json", data, 0600); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(stage, "content"), target); err != nil {
		return err
	}
	syncDir(dir)
	// If it fails the directory is deleted by collect.
	return s.execute(i.author, p)
}

// Failed notifies the end of an import without changes.
func (i *Import) Failed(err error) {
	i.s.publish("failed", i.op.Name, i.author, eventspb.Severity_SEVERITY_ERROR,
		map[string]interface{}{"operation": "rootfs", "error": status.Convert(err).Message()})
}
