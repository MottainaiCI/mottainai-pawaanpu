/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package profiles

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"google.golang.org/protobuf/types/known/timestamppb"
)

// revision is a rootfs received by the daemon, that can be used again.
type revision struct {
	Number uint32 `json:"number"`
	// Rootfs is <profile>/<hash>: the profile is another one after a copy.
	Rootfs string `json:"rootfs"`
	// Used is when it was put in use, or replaced.
	Used time.Time `json:"used"`
}

type revisions struct {
	// Max is the number of the previous revisions, if different from that of the
	// configuration.
	Max  *uint32 `json:"max,omitempty"`
	Last uint32  `json:"last,omitempty"` // The numbers are never used again.
	// List has the revision in use, then the others from the last one used.
	List []revision `json:"list,omitempty"`
}

func (s *Store) revisionPath(r revision) string { return filepath.Join(s.rootfs, r.Rootfs) }

// loadRevisions reads the revisions and aligns them to the profiles.
func (s *Store) loadRevisions() error {
	s.revisions = map[string]revisions{}
	data, err := os.ReadFile(s.revFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err == nil {
		if err := json.Unmarshal(data, &s.revisions); err != nil {
			return fmt.Errorf("%s: %w", s.revFile, err)
		}
	}
	old := maps.Clone(s.revisions)
	maps.DeleteFunc(s.revisions, func(n string, _ revisions) bool { return s.entries[n] == nil })
	for n, r := range s.revisions {
		// Deleted, or not valid.
		r.List = slices.DeleteFunc(slices.Clone(r.List), func(i revision) bool {
			dir, hash, _ := strings.Cut(i.Rootfs, "/")
			_, err := os.Lstat(s.revisionPath(i))
			return !nameRegex.MatchString(dir) || !hashRegex.MatchString(hash) || err != nil || s.rootfsInfo(s.revisionPath(i)) == nil
		})
		s.revisions[n] = r
	}
	for n := range s.entries {
		if r := s.updated(n, "", nil); !reflect.DeepEqual(r, revisions{}) {
			s.revisions[n] = r
		}
	}
	if reflect.DeepEqual(old, s.revisions) {
		return nil
	}
	return s.saveRevisions(s.revisions)
}

func (s *Store) saveRevisions(all map[string]revisions) error {
	data, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(s.revFile, data, 0600)
}

// limit returns the number of the previous revisions to maintain.
func (s *Store) limit(r revisions) int {
	if r.Max != nil {
		return int(*r.Max)
	}
	return s.cfg.IsolationRevisions
}

func (s *Store) maxRevisions(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.limit(s.revisions[name])
}

// updated returns the revisions of a profile with the rootfs in use, after the
// replacement of previous. It's called with mu, or before the first request.
func (s *Store) updated(name, previous string, limit *controlpb.RevisionsLimit) revisions {
	r := s.revisions[name]
	r.List = slices.Clone(r.List)
	if limit != nil {
		r.Max = limit.Max
	}
	// The rootfs of the administrator aren't revisions.
	find := func(path string) int {
		if path == "" || s.rootfsInfo(path) == nil {
			return -1
		}
		rel := strings.TrimPrefix(path, s.rootfs+"/")
		i := slices.IndexFunc(r.List, func(x revision) bool { return x.Rootfs == rel })
		if i < 0 {
			r.Last++
			r.List = append(r.List, revision{Number: r.Last, Rootfs: rel, Used: time.Now().UTC()})
			i = len(r.List) - 1
		}
		return i
	}
	rootfs := s.entries[name].profile.Rootfs
	if previous != "" && previous != rootfs {
		if i := find(previous); i >= 0 {
			r.List[i].Used = time.Now().UTC()
		}
	}
	current := uint32(0)
	if i := find(rootfs); i >= 0 {
		current = r.List[i].Number
		if previous != rootfs && previous != "" {
			r.List[i].Used = time.Now().UTC()
		}
	}
	slices.SortStableFunc(r.List, func(a, b revision) int {
		switch {
		case a.Number == current:
			return -1
		case b.Number == current:
			return 1
		case !a.Used.Equal(b.Used):
			return b.Used.Compare(a.Used)
		}
		return int(b.Number) - int(a.Number)
	})
	keep := s.limit(r)
	if current > 0 {
		keep++
	}
	if len(r.List) > keep {
		r.List = r.List[:keep]
	}
	if len(r.List) == 0 {
		r.List = nil
	}
	return r
}

// record updates the revisions of a profile after a change. Those in excess are
// deleted by collect. It's called with ops.
func (s *Store) record(name, previous string, limit *controlpb.RevisionsLimit) error {
	s.mu.Lock()
	r, all := s.updated(name, previous, limit), maps.Clone(s.revisions)
	s.mu.Unlock()
	if reflect.DeepEqual(r, all[name]) {
		return nil
	}
	if all[name] = r; reflect.DeepEqual(r, revisions{}) {
		delete(all, name)
	}
	if err := s.saveRevisions(all); err != nil {
		return err
	}
	s.mu.Lock()
	s.revisions = all
	s.mu.Unlock()
	return nil
}

// recordChange is for a profile already modified: an error isn't of the request.
func (s *Store) recordChange(name, previous string) {
	if err := s.record(name, previous, nil); err != nil {
		s.log.Errorf("rootfs revisions of the isolation profile %s: %s", name, err)
	}
}

// forget removes the revisions of a profile removed. It's called with ops.
func (s *Store) forget(name string) {
	s.mu.Lock()
	all := maps.Clone(s.revisions)
	s.mu.Unlock()
	if _, ok := all[name]; !ok {
		return
	}
	delete(all, name)
	if err := s.saveRevisions(all); err != nil { // Then it's done by the next start.
		s.log.Errorf("rootfs revisions of the isolation profile %s: %s", name, err)
	}
	s.mu.Lock()
	s.revisions = all
	s.mu.Unlock()
}

// previous returns true if a profile has revisions not in use.
func (s *Store) previous(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[name]
	return e != nil && slices.ContainsFunc(s.revisions[name].List, func(r revision) bool { return s.revisionPath(r) != e.profile.Rootfs })
}

func (i *rootfsInfo) proto() *controlpb.RootfsInfo {
	return &controlpb.RootfsInfo{Sha256: i.Sha256, Bytes: i.Bytes, Files: i.Files, Arch: i.Arch,
		Author: i.Author, UploadedAt: timestamppb.New(i.Uploaded)}
}

// revisionsInfo adds the revisions to a profile, with the workspaces by rootfs.
func (s *Store) revisionsInfo(p *controlpb.Profile, workspaces map[string]uint32) {
	s.mu.Lock()
	r := s.revisions[p.Name]
	s.mu.Unlock()
	p.RevisionsMax, p.RevisionsDefault = uint32(s.limit(r)), uint32(s.cfg.IsolationRevisions)
	p.RevisionsCustom = r.Max != nil
	for _, x := range r.List {
		path := s.revisionPath(x)
		if i := s.rootfsInfo(path); i != nil {
			p.Revisions = append(p.Revisions, &controlpb.RootfsRevision{Number: x.Number, Current: path == p.Rootfs,
				Info: i.proto(), Workspaces: workspaces[path]})
		}
	}
}

// Rollback puts in use a revision, by default that with the number before the
// current one. The other options of the profile aren't modified.
func (s *Store) Rollback(author, name string, number uint32, clean *controlpb.CleanOptions) error {
	if err := s.managed(); err != nil {
		return err
	}
	if s.unsupported != nil {
		return errs.Precondition("the rootfs are not available: %s", s.unsupported)
	}
	s.ops.Lock()
	defer s.ops.Unlock()
	e, err := s.available(name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	list := s.revisions[name].List
	s.mu.Unlock()
	var current, target *revision
	for i := range list {
		if s.revisionPath(list[i]) == e.profile.Rootfs {
			current = &list[i]
		}
	}
	for i := range list {
		switch r := &list[i]; {
		case number > 0:
			if r.Number == number {
				target = r
			}
		case current == nil:
			if target == nil {
				target = r // The last one used, before a rootfs of the administrator.
			}
		case r.Number < current.Number && (target == nil || r.Number > target.Number):
			target = r
		}
	}
	switch {
	case target == nil && number > 0:
		return errs.NotFound("rootfs revision", fmt.Sprint(number))
	case target == nil:
		return errs.Precondition("the isolation profile %s has no previous rootfs", name)
	case target == current:
		return errs.Precondition("the revision %d of the rootfs is already in use", number)
	}
	path := s.revisionPath(*target)
	info := s.rootfsInfo(path)
	if _, err := os.Lstat(path); err != nil || info == nil {
		return errs.Precondition("the files of the revision %d aren't available", target.Number)
	}
	if a := e.profile.Arch; a != "" && a != info.Arch {
		return errs.Precondition("the revision %d is for %s, but the profile %s requires %s", target.Number, info.Arch, name, a)
	}
	p, err := s.plan(author, Operation{Name: name, Clean: clean}, path)
	if err != nil {
		return err
	}
	p.event, p.payload = "rolledback", map[string]interface{}{"revision": target.Number, "sha256": info.Sha256}
	if current != nil {
		p.payload["previous"] = current.Number
	}
	return s.execute(author, p)
}
