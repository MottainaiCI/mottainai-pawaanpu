/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package profiles manages the isolation profiles while the daemon is running.
//
// A profile is defined by the configuration, that is never modified, or by a
// file of a directory, that has the priority. The workspaces keep the
// definition of their creation. The rootfs received from the clients are in
// the state directory, everyone in a new directory: the overlays of the
// workspaces don't permit to modify that in use.
package profiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/workspace"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"
)

const (
	defaultIdle    = 10 * time.Minute
	defaultMaxWait = time.Hour
	maxMaxWait     = 7 * 24 * time.Hour
)

var nameRegex = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// Workspaces is the manager of the workspaces.
type Workspaces interface {
	Isolated() []workspace.Isolated
	Retire(id string)
	Remove(id, reason string) error
}

// cleaning removes the workspaces of a profile.
type cleaning struct {
	Idle     time.Duration `json:"idle"`
	Deadline time.Time     `json:"deadline"`
	Author   string        `json:"author"`
	// Before limits the removal to the workspaces with a previous definition.
	Before *time.Time `json:"before,omitempty"`
}

// state is what isn't on the file of the profile. It survives a restart.
type state struct {
	Drain    bool      `json:"drain,omitempty"`
	Removing bool      `json:"removing,omitempty"`
	Author   string    `json:"author,omitempty"`
	Cleaning *cleaning `json:"cleaning,omitempty"`
}

// entry is never modified: it's replaced.
type entry struct {
	profile    *config.IsolationProfile
	definition string
	file       *config.ProfileFile // nil if it's only on the configuration.
	info       *rootfsInfo
}

type lease struct{ name, rootfs string }

// Store contains the profiles.
type Store struct {
	cfg       *config.Config
	log       *logrus.Logger
	events    *events.Manager
	rootfs    string // Directory of the rootfs received.
	stateFile string
	revFile   string
	// unsupported is the reason why the rootfs aren't available.
	unsupported       error
	assigned, allowed map[string]bool
	wake              chan struct{}

	workspaces Workspaces
	// cancel stops the executions and the transfers of a workspace.
	cancel func(ctx context.Context, workspaceID string) error

	// ops serializes the changes. It's always taken before mu.
	ops sync.Mutex

	mu      sync.Mutex
	entries map[string]*entry
	states  map[string]state
	// revisions is never modified: it's replaced.
	revisions map[string]revisions
	leases    map[*lease]struct{} // Workspaces during the creation.
}

// New reads the profiles, already validated by the configuration. unsupported is
// the reason why the rootfs aren't available, if any.
func New(cfg *config.Config, log *logrus.Logger, ev *events.Manager, unsupported error) (*Store, error) {
	s := &Store{cfg: cfg, log: log, events: ev, unsupported: unsupported, wake: make(chan struct{}, 1),
		stateFile: filepath.Join(cfg.Agent.StateDir, "isolation.json"),
		revFile:   filepath.Join(cfg.Agent.StateDir, "revisions.json"),
		entries:   map[string]*entry{}, states: map[string]state{}, leases: map[*lease]struct{}{}}
	s.assigned, s.allowed = cfg.UsedProfiles()
	dir, err := filepath.EvalSymlinks(cfg.Agent.StateDir)
	if err != nil {
		return nil, err
	}
	// The workspaces have the path without links.
	s.rootfs = filepath.Join(dir, "rootfs")
	if err := s.prepareRootfs(); err != nil {
		return nil, err
	}
	for n, p := range cfg.IsolationProfiles {
		s.entries[n] = s.newEntry(p, nil)
	}
	for n, f := range cfg.ProfileFiles() {
		s.entries[n] = s.newEntry(f.Profile, f)
	}
	data, err := os.ReadFile(s.stateFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(data, &s.states); err != nil {
			return nil, fmt.Errorf("%s: %w", s.stateFile, err)
		}
	}
	// Removals interrupted after that of the file.
	maps.DeleteFunc(s.states, func(n string, _ state) bool { return s.entries[n] == nil })
	if err := s.loadRevisions(); err != nil {
		return nil, err
	}
	for _, w := range cfg.Warnings() {
		log.Warn(w)
	}
	for _, n := range slices.Sorted(maps.Keys(s.states)) {
		if s.states[n].Drain {
			log.Warnf("the isolation profile %s is in drain", n)
		}
	}
	return s, nil
}

// Bind defines the managers used by the cleaning. It must be called before Run
// and the first request.
func (s *Store) Bind(w Workspaces, cancel func(ctx context.Context, workspaceID string) error) {
	s.workspaces, s.cancel = w, cancel
}

func definition(p *config.IsolationProfile) string {
	data, _ := yaml.Marshal(p) // It never fails for this type.
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

func (s *Store) newEntry(p *config.IsolationProfile, f *config.ProfileFile) *entry {
	return &entry{profile: p, definition: definition(p), file: f, info: s.rootfsInfo(p.Rootfs)}
}

// Acquire returns the profile for a new workspace: see workspace.Profiles.
func (s *Store) Acquire(name string) (*config.IsolationProfile, string, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[name]
	if e == nil {
		return nil, "", nil, errs.Precondition("the isolation profile %s is not defined", name)
	}
	if st := s.states[name]; st.Removing {
		return nil, "", nil, errs.Precondition("the isolation profile %s is being removed: it doesn't accept new workspaces", name)
	} else if st.Drain {
		return nil, "", nil, errs.Precondition("the isolation profile %s is in drain: it doesn't accept new workspaces", name)
	}
	l := &lease{name, e.profile.Rootfs}
	s.leases[l] = struct{}{}
	return e.profile, e.definition, func() {
		s.mu.Lock()
		delete(s.leases, l)
		s.mu.Unlock()
	}, nil
}

// using returns the number of the workspaces of a profile. It's called with mu,
// so there aren't new ones.
func (s *Store) using(name string) int {
	ids := 0
	for _, w := range s.workspaces.Isolated() {
		if w.Spec.Profile == name {
			ids++
		}
	}
	for l := range s.leases {
		if l.name == name {
			ids++ // Possibly counted two times: only the zero is important.
		}
	}
	return ids
}

// Info returns a profile. The details are for the clients that manage them.
func (s *Store) Info(name string, details bool) (*controlpb.Profile, error) {
	s.mu.Lock()
	e, st := s.entries[name], s.states[name]
	s.mu.Unlock()
	if e == nil {
		return nil, errs.NotFound("isolation profile", name)
	}
	p := e.profile
	ans := &controlpb.Profile{Name: name, State: controlpb.ProfileState_PROFILE_STATE_AVAILABLE, Mode: p.Mode,
		Network: p.Network, Root: p.Root, Arch: p.Arch, HasRootfs: p.Rootfs != ""}
	switch {
	case st.Removing:
		ans.State = controlpb.ProfileState_PROFILE_STATE_REMOVING
	case st.Drain:
		ans.State = controlpb.ProfileState_PROFILE_STATE_DRAIN
	}
	if !details {
		return ans, nil
	}
	ans.Configured, ans.Assigned, ans.Allowed = s.cfg.IsolationProfiles[name] != nil, s.assigned[name], s.assigned[name] || s.allowed[name]
	ans.ProxyAllow, ans.ProxyAllowPrivate = p.Proxy.Allow, p.Proxy.AllowPrivate
	ans.ReadOnly, ans.Writable, ans.Rootfs = p.ReadOnly, p.Writable, p.Rootfs
	ans.Memory, ans.CpuMillis, ans.Pids = uint64(p.Limits.Memory), p.Limits.CPUMillis, p.Limits.Pids
	if e.file != nil {
		ans.File, ans.ChangedAt = e.file.Path, timestamppb.New(e.file.ModTime)
	}
	if i := e.info; i != nil {
		ans.RootfsInfo = i.proto()
	}
	if c := st.Cleaning; c != nil {
		ans.Cleaning = &controlpb.ProfileCleaning{Idle: durationpb.New(c.Idle), Deadline: timestamppb.New(c.Deadline),
			Author: c.Author, PreviousOnly: c.Before != nil}
	}
	ans.Owners = map[string]uint32{}
	rootfs := map[string]uint32{}
	defer func() { s.revisionsInfo(ans, rootfs) }()
	for _, w := range s.workspaces.Isolated() {
		if w.Spec.Profile != name {
			continue
		}
		rootfs[w.Spec.Rootfs]++
		ans.Workspaces++
		ans.Owners[w.Owner]++
		if w.Spec.Definition != e.definition {
			ans.PreviousWorkspaces++
		}
		if w.Busy {
			ans.BusyWorkspaces++
		}
	}
	return ans, nil
}

// Names returns the profiles, sorted.
func (s *Store) Names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.entries))
}

func (s *Store) publish(event, name, author string, sev eventspb.Severity, payload map[string]interface{}) {
	if payload == nil {
		payload = map[string]interface{}{}
	}
	payload["author"] = author
	s.log.WithFields(logrus.Fields{"profile": name, "author": author}).Info("isolation profile " + event)
	// Visible to the author and to the administrators.
	s.events.Publish(events.Event{Type: "isolation." + event, ResourceType: events.ResourceIsolation, ResourceID: name,
		Owner: author, Severity: sev, Payload: payload})
}

func (s *Store) kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// managed returns an error if the changes aren't permitted.
func (s *Store) managed() error {
	if !s.cfg.IsolationManagement {
		return errs.Precondition("the management of the isolation profiles is disabled: see the option isolation_management")
	}
	return nil
}

// setState stores the state of a profile. It's called with ops.
func (s *Store) setState(name string, f func(st *state)) error {
	s.mu.Lock()
	all, st := maps.Clone(s.states), s.states[name]
	s.mu.Unlock()
	f(&st)
	if st == (state{}) {
		delete(all, name)
	} else {
		all[name] = st
	}
	data, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFile(s.stateFile, data, 0600); err != nil {
		return err
	}
	s.mu.Lock()
	s.states = all
	s.mu.Unlock()
	return nil
}

func newCleaning(author string, o *controlpb.CleanOptions) (*cleaning, error) {
	if o == nil {
		return nil, nil
	}
	c, wait := &cleaning{Idle: defaultIdle, Author: author}, defaultMaxWait
	if o.Idle != nil {
		c.Idle = o.Idle.AsDuration()
	}
	if o.MaxWait != nil {
		wait = o.MaxWait.AsDuration()
	}
	if c.Idle < 0 || wait < 0 || wait > maxMaxWait {
		return nil, errs.Invalid("invalid times of the cleaning: the max is %s", maxMaxWait)
	}
	c.Deadline = time.Now().Add(wait)
	return c, nil
}

// Drain stops the creation of the workspaces of a profile and, with the options
// of the cleaning, removes the existing ones.
func (s *Store) Drain(author, name string, o *controlpb.CleanOptions) error {
	if err := s.managed(); err != nil {
		return err
	}
	c, err := newCleaning(author, o)
	if err != nil {
		return err
	}
	s.ops.Lock()
	defer s.ops.Unlock()
	if _, err := s.available(name); err != nil {
		return err
	}
	if err := s.setState(name, func(st *state) { *st = state{Drain: true, Author: author, Cleaning: c} }); err != nil {
		return errs.FromOS(err)
	}
	s.publish("draining", name, author, 0, map[string]interface{}{"clean": c != nil})
	s.kick()
	return nil
}

// available returns a profile that isn't being removed.
func (s *Store) available(name string) (*entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[name]
	if e == nil {
		return nil, errs.NotFound("isolation profile", name)
	}
	if s.states[name].Removing {
		return nil, errs.Precondition("the isolation profile %s is being removed: undrain it to stop the removal", name)
	}
	return e, nil
}

// Undrain makes a profile available again and stops the cleaning and the
// removal.
func (s *Store) Undrain(author, name string) error {
	if err := s.managed(); err != nil {
		return err
	}
	s.ops.Lock()
	defer s.ops.Unlock()
	s.mu.Lock()
	e, st := s.entries[name], s.states[name]
	s.mu.Unlock()
	if e == nil {
		return errs.NotFound("isolation profile", name)
	}
	if st == (state{}) {
		return nil
	}
	if err := s.setState(name, func(st *state) { *st = state{} }); err != nil {
		return errs.FromOS(err)
	}
	s.publish("undrained", name, author, 0, nil)
	return nil
}

// Remove removes a profile, now or at the end of the cleaning.
func (s *Store) Remove(author, name string, o *controlpb.CleanOptions) (removed bool, err error) {
	if err := s.managed(); err != nil {
		return false, err
	}
	c, err := newCleaning(author, o)
	if err != nil {
		return false, err
	}
	s.ops.Lock()
	defer s.ops.Unlock()
	s.mu.Lock()
	e := s.entries[name]
	s.mu.Unlock()
	switch {
	case e == nil:
		return false, errs.NotFound("isolation profile", name)
	case s.cfg.IsolationProfiles[name] != nil:
		return false, errs.Precondition("the isolation profile %s is defined by the configuration: it can be modified but not removed", name)
	case s.assigned[name]:
		return false, errs.Precondition("the isolation profile %s is the default of some clients: they couldn't create workspaces", name)
	}
	if err := s.unchanged(name, e); err != nil {
		return false, err
	}
	if removed, err = s.remove(author, name, e); removed || err != nil {
		return removed, err
	}
	if c == nil {
		s.mu.Lock()
		n := s.using(name)
		s.mu.Unlock()
		return false, errs.Precondition("the isolation profile %s has %d workspaces: remove them or use the option clean", name, n)
	}
	if err := s.setState(name, func(st *state) { *st = state{Drain: true, Removing: true, Author: author, Cleaning: c} }); err != nil {
		return false, errs.FromOS(err)
	}
	s.publish("draining", name, author, 0, map[string]interface{}{"clean": true, "remove": true})
	s.kick()
	return false, nil
}

// remove removes a profile without workspaces. It's called with ops.
func (s *Store) remove(author, name string, e *entry) (bool, error) {
	s.mu.Lock()
	if s.using(name) > 0 {
		s.mu.Unlock()
		return false, nil
	}
	delete(s.entries, name) // From now there aren't new workspaces.
	s.mu.Unlock()
	err := os.Remove(e.file.Path)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		s.mu.Lock()
		s.entries[name] = e
		s.mu.Unlock()
		return false, errs.FromOS(err)
	}
	syncDir(filepath.Dir(e.file.Path))
	if err := s.setState(name, func(st *state) { *st = state{} }); err != nil {
		s.log.Errorf("isolation profile %s: %s", name, err)
	}
	s.forget(name)
	s.publish("removed", name, author, 0, nil)
	s.kick()
	return true, nil
}

// unchanged verifies that the file of a profile is that in use.
func (s *Store) unchanged(name string, e *entry) error {
	path := s.path(name)
	i, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) && (e == nil || e.file == nil):
		return nil
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return errs.FromOS(err)
	case err == nil && i.Mode()&fs.ModeSymlink != 0:
		return errs.Precondition("the file %s is a link: it's managed by another program", path)
	case err == nil && e != nil && e.file != nil:
		if data, _, err := config.ReadProfileFile(path); err == nil && bytes.Equal(data, e.file.Data) {
			return nil
		}
	}
	return errs.Precondition("the file %s was modified outside of the daemon: execute the reload of the profiles before", path)
}

func (s *Store) path(name string) string {
	return filepath.Join(s.cfg.IsolationProfilesDir, name+config.ProfileExt)
}

// Reload reads again the directory. A file not valid doesn't modify its profile.
func (s *Store) Reload(author string) (*controlpb.ReloadProfilesResponse, error) {
	if s.cfg.IsolationProfilesDir == "" {
		return nil, errs.Precondition("the option isolation_profiles_dir is not defined")
	}
	s.ops.Lock()
	defer s.ops.Unlock()
	files, invalid, err := s.cfg.ReadProfiles()
	if err != nil {
		return nil, errs.FromOS(err)
	}
	ans := &controlpb.ReloadProfilesResponse{}
	for _, n := range slices.Sorted(maps.Keys(invalid)) {
		ans.Errors = append(ans.Errors, strings.ReplaceAll(invalid[n].Error(), "\n", "; "))
	}
	s.mu.Lock()
	old := maps.Clone(s.entries)
	s.mu.Unlock()
	names := maps.Clone(old)
	for n := range files {
		names[n] = nil
	}
	for _, n := range slices.Sorted(maps.Keys(names)) {
		e, f := old[n], files[n]
		if invalid[n] != nil {
			continue
		}
		if f == nil {
			if e.file == nil {
				continue
			}
			if p := s.cfg.IsolationProfiles[n]; p != nil {
				s.replace(n, s.newEntry(p, nil))
				s.recordChange(n, e.profile.Rootfs)
				ans.Updated = append(ans.Updated, n)
				s.publish("updated", n, author, 0, changes(e.profile, p))
			} else if s.assigned[n] {
				ans.Errors = append(ans.Errors, fmt.Sprintf("%s: the profile can't be removed, it's the default of some clients", e.file.Path))
			} else {
				s.mu.Lock()
				delete(s.entries, n)
				s.mu.Unlock()
				if err := s.setState(n, func(st *state) { *st = state{} }); err != nil {
					s.log.Errorf("isolation profile %s: %s", n, err)
				}
				s.forget(n)
				ans.Removed = append(ans.Removed, n)
				s.publish("removed", n, author, 0, nil)
			}
			continue
		}
		s.replace(n, s.newEntry(f.Profile, f))
		if e != nil {
			s.recordChange(n, e.profile.Rootfs)
		} else {
			s.recordChange(n, "")
		}
		if e == nil {
			ans.Created = append(ans.Created, n)
			s.publish("created", n, author, 0, nil)
		} else if definition(e.profile) != definition(f.Profile) {
			ans.Updated = append(ans.Updated, n)
			s.publish("updated", n, author, 0, changes(e.profile, f.Profile))
		}
	}
	s.kick()
	return ans, nil
}

func (s *Store) replace(name string, e *entry) {
	s.mu.Lock()
	s.entries[name] = e
	s.mu.Unlock()
}

// Run cleans the workspaces and the rootfs until stop.
func (s *Store) Run(stop <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for n := 0; ; n++ {
		s.clean(ctx)
		if n%10 == 0 {
			s.collect(ctx)
		}
		select {
		case <-stop:
			return
		case <-s.wake:
			n = -1 // Also the rootfs.
		case <-t.C:
		}
	}
}

// clean removes the workspaces of the profiles in cleaning.
func (s *Store) clean(ctx context.Context) {
	s.mu.Lock()
	states := maps.Clone(s.states)
	entries := maps.Clone(s.entries)
	s.mu.Unlock()
	for _, n := range slices.Sorted(maps.Keys(states)) {
		if c := states[n].Cleaning; c != nil && entries[n] != nil && ctx.Err() == nil && s.cleanProfile(ctx, n, entries[n], c) == 0 {
			s.cleaned(n, c)
		}
	}
}

// cleanProfile returns the number of the workspaces that remain.
func (s *Store) cleanProfile(ctx context.Context, name string, e *entry, c *cleaning) (left int) {
	reason := "the isolation profile " + name + " is in drain"
	if c.Before != nil {
		reason = "the isolation profile " + name + " was updated"
	}
	expired := !time.Now().Before(c.Deadline)
	for _, w := range s.workspaces.Isolated() {
		if w.Spec.Profile != name || c.Before != nil && (w.Spec.Definition == e.definition || w.Created.After(*c.Before)) {
			continue
		}
		if !w.Active || !expired && (w.Busy || time.Since(w.LastUsed) < c.Idle) || !s.cleaning(name, c) {
			left++
			continue
		}
		err := error(nil)
		if expired {
			s.workspaces.Retire(w.ID)
			wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			err = s.cancel(wctx, w.ID)
			cancel()
		}
		if err == nil {
			err = s.workspaces.Remove(w.ID, reason)
		}
		if code := status.Code(err); err != nil && code != codes.NotFound {
			left++
			if code != codes.FailedPrecondition { // Used again just now.
				s.log.Errorf("error on remove the workspace %s: %s", w.ID, err)
			}
		}
	}
	return left
}

// cleaning returns true if the cleaning wasn't stopped or replaced.
func (s *Store) cleaning(name string, c *cleaning) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.states[name].Cleaning == c
}

// cleaned completes a cleaning, with the removal of the profile if required.
func (s *Store) cleaned(name string, c *cleaning) {
	s.ops.Lock()
	defer s.ops.Unlock()
	s.mu.Lock()
	e, st := s.entries[name], s.states[name]
	left := c.Before == nil && s.using(name) > 0
	s.mu.Unlock()
	if e == nil || st.Cleaning != c || left {
		return
	}
	if st.Removing {
		err := s.unchanged(name, e)
		if err == nil {
			_, err = s.remove(st.Author, name, e)
		}
		if err == nil {
			return
		}
		s.publish("failed", name, st.Author, eventspb.Severity_SEVERITY_ERROR,
			map[string]interface{}{"operation": "remove", "error": status.Convert(err).Message()})
	}
	if err := s.setState(name, func(st *state) { st.Cleaning, st.Removing = nil, false }); err != nil {
		s.log.Errorf("isolation profile %s: %s", name, err)
	}
}
