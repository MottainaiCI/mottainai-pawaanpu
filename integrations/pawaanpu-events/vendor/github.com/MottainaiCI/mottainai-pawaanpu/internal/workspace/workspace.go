/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package workspace implements the working directories of the clients.
package workspace

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/filesystem"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/isolation"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
)

const (
	metadataFile = "workspace.json"
	dataDir      = "data"
	stagingDir   = "staging"
	homeDir      = "home" // Of the isolated workspaces.
	tmpDir       = "tmp"
	rootfsDir    = "rootfs"
	maxLabels    = 64
)

var idRegex = regexp.MustCompile(`^ws-[0-9a-f]{20}$`)

// Info is the persistent state of a workspace.
type Info struct {
	ID            string                  `json:"id"`
	Name          string                  `json:"name"`
	Owner         string                  `json:"owner"`
	Labels        map[string]string       `json:"labels,omitempty"`
	QuotaBytes    uint64                  `json:"quota_bytes,omitempty"`
	SessionPolicy controlpb.SessionPolicy `json:"session_policy"`
	Created       time.Time               `json:"created"`
	// Isolation is never modified after the creation, nil without isolation.
	Isolation *isolation.Spec `json:"isolation,omitempty"`
}

func (i Info) clone() Info {
	i.Labels = maps.Clone(i.Labels)
	return i
}

// Workspace is a directory with the files of a client.
type Workspace struct {
	dir  string
	root *os.Root

	mu     sync.Mutex
	info   Info
	runAs  *security.RunAs
	users  int // Executions and transfers in progress.
	closed bool
	// retired refuses the new executions and transfers, before the removal.
	retired bool
	used    time.Time // End of the last operation.
	// commit serializes the publication of the uploads.
	commit sync.Mutex
}

func (w *Workspace) Info() Info {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.info.clone()
}

func (w *Workspace) ID() string { return w.info.ID } // Never modified.

// RunAs is the user of the processes and of the files.
func (w *Workspace) RunAs() *security.RunAs { return w.runAs }

// Isolation returns nil for a workspace without isolation.
func (w *Workspace) Isolation() *isolation.Spec { return w.info.Isolation }

// HomePath and TmpPath are the private directories of an isolated workspace.
func (w *Workspace) HomePath() string { return filepath.Join(w.dir, homeDir) }
func (w *Workspace) TmpPath() string {
	if w.info.Isolation != nil && w.info.Isolation.Rootfs != "" {
		return filepath.Join(w.RootfsPath(), tmpDir)
	}
	return filepath.Join(w.dir, tmpDir)
}

// RootfsPath contains the changes to the rootfs.
func (w *Workspace) RootfsPath() string { return filepath.Join(w.dir, rootfsDir) }

// Root is the directory of the files.
func (w *Workspace) Root() *os.Root { return w.root }

// DataPath is the path of the directory of the files.
func (w *Workspace) DataPath() string { return filepath.Join(w.dir, dataDir) }

// StagingPath is a private directory on the same filesystem of the files.
func (w *Workspace) StagingPath() string { return filepath.Join(w.dir, stagingDir) }

// CommitLock serializes the publication of the uploads.
func (w *Workspace) CommitLock() *sync.Mutex { return &w.commit }

// Acquire prevents the removal of the workspace until Release.
func (w *Workspace) Acquire() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errs.NotFound("workspace", w.info.ID)
	}
	if w.retired {
		return errs.Precondition("the workspace %s is being removed: its isolation profile is in drain", w.info.ID)
	}
	w.users++
	return nil
}

func (w *Workspace) Release() {
	w.mu.Lock()
	w.users--
	w.used = time.Now()
	w.mu.Unlock()
}

func (w *Workspace) save() error {
	data, err := json.MarshalIndent(w.info, "", "  ")
	if err != nil {
		return err
	}
	f := filepath.Join(w.dir, metadataFile)
	if err := os.WriteFile(f+".tmp", data, 0600); err != nil {
		return err
	}
	return os.Rename(f+".tmp", f)
}

// Manager contains the workspaces. They survive a restart of the daemon.
type Manager struct {
	dir           string
	runAs         *security.RunAs
	defaultPolicy controlpb.SessionPolicy
	events        *events.Manager
	isolation     Isolation
	onDestroy     func(id string)
	max           int // Workspaces of all the clients, 0: unlimited.
	owners        resources.Counter

	mu         sync.Mutex
	nextUID    uint32
	nextBase   uint32
	uids       map[string]uint32 // First user of the isolated workspaces.
	workspaces map[string]*Workspace
	// specs contains also the workspaces during their creation and removal.
	specs map[string]Isolated
}

// Profiles contains the isolation profiles, that can change.
type Profiles interface {
	// Acquire returns a profile and its definition for a new workspace, and
	// the function to call when the workspace is registered.
	Acquire(name string) (p *config.IsolationProfile, definition string, release func(), err error)
}

// Isolation contains the profiles and the range of the users.
type Isolation struct {
	Profiles           Profiles
	UIDStart, UIDCount uint32
	RootfsMax          uint32 // Workspaces with a rootfs, after the others.
	// Mount prepares the rootfs of a workspace on a private directory.
	Mount func(id string, s *isolation.Spec, dir string) error
	// Unsupported is the reason why it isn't available, nil if it is.
	Unsupported error
	// RootfsUnsupported is the same for the profiles with a rootfs.
	RootfsUnsupported error
}

// Isolated is the state of a workspace with a profile.
type Isolated struct {
	ID, Owner string
	Created   time.Time
	Spec      *isolation.Spec
	Active    bool // False during the creation and the removal.
	Busy      bool // With executions or transfers.
	LastUsed  time.Time
}

// Isolated returns the workspaces with a profile, of all the clients.
func (m *Manager) Isolated() []Isolated {
	m.mu.Lock()
	defer m.mu.Unlock()
	ans := make([]Isolated, 0, len(m.specs))
	for id, i := range m.specs {
		if w := m.workspaces[id]; w != nil {
			w.mu.Lock()
			i.Active, i.Busy, i.LastUsed = !w.closed, w.users > 0, w.used
			w.mu.Unlock()
		}
		ans = append(ans, i)
	}
	return ans
}

// Retire refuses the new operations on a workspace that must be removed.
func (m *Manager) Retire(wid string) {
	m.mu.Lock()
	w := m.workspaces[wid]
	m.mu.Unlock()
	if w != nil {
		w.mu.Lock()
		w.retired = true
		w.mu.Unlock()
	}
}

// OnDestroy registers a function called when a workspace is removed. It must be
// called before the first request.
func (m *Manager) OnDestroy(f func(id string)) { m.onDestroy = f }

// user returns the user of a workspace.
func (m *Manager) user(s *isolation.Spec) *security.RunAs {
	if s == nil || !s.Sandbox {
		return m.runAs
	}
	if s.Rootfs != "" {
		ans := &security.RunAs{UID: s.UID, GID: s.UID, Name: isolation.UserName, Home: isolation.HomeDir, Switch: true}
		if s.Root {
			ans.Name, ans.Home = "root", "/root"
		}
		return ans
	}
	ans := &security.RunAs{UID: s.UID, GID: s.UID, Name: isolation.UserName, Home: isolation.HomeDir, Switch: true}
	if m.runAs.GID != 0 {
		// To share the paths of the option writable.
		ans.Groups = []uint32{m.runAs.GID}
	}
	return ans
}

// isolate returns the isolation of a new workspace of the client, that can select
// a profile between those permitted.
func (m *Manager) isolate(id *security.Identity, name string) (*isolation.Spec, func(), error) {
	if name == "" {
		name = id.Isolation
	} else if name != id.Isolation && !slices.Contains(id.IsolationAllowed, name) {
		return nil, nil, status.Errorf(codes.PermissionDenied, "the isolation profile %q isn't permitted: available %q", name,
			strings.Join(id.IsolationAllowed, ", "))
	}
	if name == "" {
		return nil, func() {}, nil
	}
	p, definition, release, err := m.isolation.Profiles.Acquire(name)
	if err != nil {
		return nil, nil, err
	}
	s := isolation.NewSpec(name, p)
	s.Definition = definition
	if !s.Sandbox {
		return s, release, nil
	}
	err = m.isolation.Unsupported
	if err == nil && s.Rootfs != "" {
		err = m.isolation.RootfsUnsupported
	}
	if err == nil {
		err = s.Prepare()
	}
	if err != nil {
		release()
		return nil, nil, errs.Precondition("the isolation required by the profile %s is not available: %s", s.Profile, err)
	}
	return s, release, nil
}

// assign assigns the users to a new workspace and registers it, so they aren't
// assigned to another one.
func (m *Manager) assign(w *Workspace) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := w.info.Isolation; s != nil && s.Sandbox {
		used := map[uint32]bool{}
		for _, uid := range m.uids {
			used[uid] = true
		}
		first, count, size, next := m.isolation.UIDStart, m.isolation.UIDCount, uint32(1), &m.nextUID
		if s.Rootfs != "" {
			first, count, size, next = first+count, m.isolation.RootfsMax, isolation.RootfsIDs, &m.nextBase
		}
		// They aren't assigned again immediately: they could own files outside.
		found := false
		for range count {
			uid := first + *next%count*size
			*next++
			if !used[uid] {
				if found = true; s.Rootfs != "" {
					s.SetBase(uid)
				} else {
					s.UID = uid
				}
				m.uids[w.info.ID] = uid
				break
			}
		}
		if !found {
			return errs.Exhausted("no users available for the isolation")
		}
	}
	w.runAs = m.user(w.info.Isolation)
	m.register(w)
	return nil
}

func (m *Manager) register(w *Workspace) {
	if s := w.info.Isolation; s != nil {
		m.specs[w.info.ID] = Isolated{ID: w.info.ID, Owner: w.info.Owner, Created: w.info.Created, Spec: s}
	}
}

func (m *Manager) release(id string) {
	m.mu.Lock()
	delete(m.uids, id)
	delete(m.specs, id)
	m.mu.Unlock()
}

func NewManager(dir string, runAs *security.RunAs, policy controlpb.SessionPolicy, max int, iso Isolation,
	ev *events.Manager) (*Manager, error) {
	// The processes must be able to reach their workspace but not to list
	// the others.
	if err := os.MkdirAll(dir, 0711); err != nil {
		return nil, err
	}
	m := &Manager{dir: dir, runAs: runAs, defaultPolicy: policy, max: max, events: ev, isolation: iso,
		workspaces: map[string]*Workspace{}, uids: map[string]uint32{}, specs: map[string]Isolated{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() || !idRegex.MatchString(e.Name()) {
			continue
		}
		if err := m.load(e.Name()); err != nil {
			return nil, fmt.Errorf("error on load workspace %s: %w", e.Name(), err)
		}
	}
	return m, nil
}

func (m *Manager) load(id string) error {
	w := &Workspace{dir: filepath.Join(m.dir, id), used: time.Now()}
	data, err := os.ReadFile(filepath.Join(w.dir, metadataFile))
	if os.IsNotExist(err) {
		// Creation or removal interrupted.
		return os.RemoveAll(w.dir)
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &w.info); err != nil {
		return err
	}
	if w.info.ID != id {
		return fmt.Errorf("unexpected id %q", w.info.ID)
	}
	// Transfers interrupted by the previous stop.
	if err := os.RemoveAll(w.StagingPath()); err != nil {
		return err
	}
	if err := os.Mkdir(w.StagingPath(), 0700); err != nil {
		return err
	}
	if w.root, err = os.OpenRoot(w.DataPath()); err != nil {
		return err
	}
	w.runAs = m.user(w.info.Isolation)
	if s := w.info.Isolation; s != nil && s.Rootfs != "" {
		m.uids[id] = s.Base
		if first := m.isolation.UIDStart + m.isolation.UIDCount; s.Base >= first {
			m.nextBase = max(m.nextBase, (s.Base-first)/isolation.RootfsIDs+1)
		}
	} else if s != nil && s.Sandbox {
		m.uids[id] = s.UID
		if s.UID >= m.isolation.UIDStart {
			m.nextUID = max(m.nextUID, s.UID-m.isolation.UIDStart+1)
		}
	}
	m.workspaces[id] = w
	m.owners.Add(w.info.Owner)
	m.register(w)
	return nil
}

func validLabels(labels map[string]string) error {
	if len(labels) > maxLabels {
		return errs.Invalid("too many labels")
	}
	for k, v := range labels {
		if k == "" || len(k) > 128 || len(v) > 1024 {
			return errs.Invalid("invalid label %q", k)
		}
	}
	return nil
}

// Create creates an empty workspace.
func (m *Manager) Create(id *security.Identity, req *controlpb.CreateWorkspaceRequest) (_ *Workspace, err error) {
	if len(req.Name) > 256 {
		return nil, errs.Invalid("name too long")
	}
	if err := validLabels(req.Labels); err != nil {
		return nil, err
	}
	policy := req.SessionPolicy
	if policy == controlpb.SessionPolicy_SESSION_POLICY_UNSPECIFIED {
		policy = m.defaultPolicy
	}
	switch ok, total := m.owners.TryAdd(id.Name, id.Limits.MaxWorkspaces, m.max); {
	case !ok:
		return nil, errs.Identity("max_workspaces", id.Limits.MaxWorkspaces)
	case !total:
		return nil, errs.Exhausted("too many workspaces")
	}
	defer func() {
		if err != nil {
			m.owners.Remove(id.Name)
		}
	}()
	spec, release, err := m.isolate(id, req.Isolation)
	if err != nil {
		return nil, err
	}
	defer release()
	w := &Workspace{used: time.Now(), info: Info{ID: security.NewID("ws"), Isolation: spec, Name: req.Name, Owner: id.Name,
		Labels: maps.Clone(req.Labels), QuotaBytes: req.QuotaBytes, SessionPolicy: policy, Created: time.Now()}}
	w.dir = filepath.Join(m.dir, w.info.ID)
	if err := m.assign(w); err != nil {
		return nil, err
	}
	if err := m.create(w); err != nil {
		if m.onDestroy != nil {
			m.onDestroy(w.info.ID)
		}
		m.release(w.info.ID)
		os.RemoveAll(w.dir)
		return nil, errs.FromOS(err)
	}
	m.mu.Lock()
	m.workspaces[w.info.ID] = w
	m.mu.Unlock()
	m.publish("workspace.created", w, "")
	return w, nil
}

func (m *Manager) create(w *Workspace) error {
	if err := os.Mkdir(w.dir, 0711); err != nil {
		return err
	}
	if err := os.Mkdir(w.DataPath(), 0750); err != nil {
		return err
	}
	dirs := []string{w.DataPath()}
	if s := w.info.Isolation; s != nil && s.Sandbox {
		if s.Rootfs != "" {
			// Private: it contains files of all the users of the rootfs.
			if err := os.Mkdir(w.RootfsPath(), 0700); err != nil {
				return err
			}
		}
		dirs = append(dirs, w.HomePath(), w.TmpPath())
		for _, d := range dirs[1:] {
			if err := os.Mkdir(d, 0700); err != nil {
				return err
			}
		}
		if s.Rootfs != "" {
			// Used by more users, as every /tmp.
			if err := os.Chmod(w.TmpPath(), 0777|os.ModeSticky); err != nil {
				return err
			}
			if err := m.isolation.Mount(w.info.ID, s, w.RootfsPath()); err != nil {
				return errs.Precondition("the isolation required by the profile %s is not available: %s", s.Profile, err)
			}
		}
	}
	if u := w.runAs; u.Switch {
		for _, d := range dirs {
			if err := os.Chown(d, int(u.UID), int(u.GID)); err != nil {
				return err
			}
		}
	}
	if err := os.Mkdir(w.StagingPath(), 0700); err != nil {
		return err
	}
	var err error
	if w.root, err = os.OpenRoot(w.DataPath()); err != nil {
		return err
	}
	// Written at the end: without it the workspace is not valid.
	return w.save()
}

func (m *Manager) publish(event string, w *Workspace, reason string) {
	e := events.Event{Type: event, ResourceType: events.ResourceWorkspace, ResourceID: w.ID(), WorkspaceID: w.ID(), Owner: w.Info().Owner}
	if s := w.Isolation(); s != nil {
		e.Payload = map[string]interface{}{"isolation": s.Profile, "network": s.Network}
		if reason != "" {
			e.Payload["reason"] = reason
		}
	}
	m.events.Publish(e)
}

// Get returns a workspace accessible by the identity.
func (m *Manager) Get(id *security.Identity, wid string) (*Workspace, error) {
	m.mu.Lock()
	w := m.workspaces[wid]
	m.mu.Unlock()
	if w == nil || !id.CanAccess(w.Info().Owner) {
		return nil, errs.NotFound("workspace", wid)
	}
	return w, nil
}

// List returns the workspaces of the identity, sorted by id.
func (m *Manager) List(id *security.Identity) []Info {
	m.mu.Lock()
	all := []*Workspace{}
	for _, w := range m.workspaces {
		all = append(all, w)
	}
	m.mu.Unlock()
	ans := []Info{}
	for _, w := range all {
		if i := w.Info(); id.CanAccess(i.Owner) {
			ans = append(ans, i)
		}
	}
	sort.Slice(ans, func(i, j int) bool { return ans[i].ID < ans[j].ID })
	return ans
}

// Update modifies the fields defined on the request.
func (m *Manager) Update(id *security.Identity, req *controlpb.UpdateWorkspaceRequest) (*Workspace, error) {
	w, err := m.Get(id, req.WorkspaceId)
	if err != nil {
		return nil, err
	}
	w.mu.Lock()
	old := w.info
	i := w.info.clone()
	if req.Name != nil {
		i.Name = *req.Name
	}
	if req.QuotaBytes != nil {
		i.QuotaBytes = *req.QuotaBytes
	}
	if req.SessionPolicy != controlpb.SessionPolicy_SESSION_POLICY_UNSPECIFIED {
		i.SessionPolicy = req.SessionPolicy
	}
	if i.Labels == nil {
		i.Labels = map[string]string{}
	}
	maps.Copy(i.Labels, req.SetLabels)
	for _, k := range req.RemoveLabels {
		delete(i.Labels, k)
	}
	err = validLabels(i.Labels)
	if err == nil && len(i.Name) > 256 {
		err = errs.Invalid("name too long")
	}
	if err == nil && w.closed {
		err = errs.NotFound("workspace", req.WorkspaceId)
	}
	if err == nil {
		w.info = i
		if err = w.save(); err != nil {
			w.info = old
		}
	}
	w.mu.Unlock()
	if err != nil {
		return nil, errs.FromOS(err)
	}
	m.publish("workspace.updated", w, "")
	return w, nil
}

// Destroy removes a workspace not in use.
func (m *Manager) Destroy(id *security.Identity, wid string) error { return m.destroy(id, wid, "") }

// Remove is like Destroy for a workspace of any client. The reason is notified to
// its owner.
func (m *Manager) Remove(wid, reason string) error {
	return m.destroy(&security.Identity{Admin: true}, wid, reason)
}

func (m *Manager) destroy(id *security.Identity, wid, reason string) error {
	w, err := m.Get(id, wid)
	if err != nil {
		return err
	}
	w.mu.Lock()
	if w.closed || w.users > 0 {
		closed := w.closed
		w.mu.Unlock()
		if closed {
			return errs.NotFound("workspace", wid)
		}
		return errs.Precondition("the workspace %s is in use by executions or transfers", wid)
	}
	w.closed = true
	w.mu.Unlock()

	m.mu.Lock()
	delete(m.workspaces, wid)
	m.mu.Unlock()
	m.owners.Remove(w.Info().Owner)
	w.root.Close()
	if m.onDestroy != nil {
		m.onDestroy(wid)
	}
	// Without the metadata a removal interrupted is completed on startup.
	if err := os.Remove(filepath.Join(w.dir, metadataFile)); err != nil {
		return errs.FromOS(err)
	}
	if err := os.RemoveAll(w.dir); err != nil {
		return errs.FromOS(err)
	}
	m.release(wid)
	m.publish("workspace.destroyed", w, reason)
	return nil
}

// Usage returns the space used by a workspace.
func (m *Manager) Usage(ctx context.Context, w *Workspace) (bytes, files uint64, err error) {
	bytes, files, err = filesystem.Usage(ctx, w.root)
	return bytes, files, errs.FromOS(err)
}

func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.workspaces)
}
