/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package secrets keeps the secrets of the clients in memory and writes them
// on a tmpfs only for the executions that use them.
package secrets

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const dirName = "mottainai-pawaanpu-secrets"

var (
	fileRegex = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	envRegex  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// ValidEnvName returns true if the name can be used for a variable.
func ValidEnvName(s string) bool { return envRegex.MatchString(s) }

type secret struct {
	id, name, owner  string
	value            []byte
	state            controlpb.SecretState
	created, expires time.Time
	timer            *time.Timer
	files            map[string]string // Execution id -> path.
	envs             map[string]bool   // Executions with the value on the environment.
	outdated         map[string]bool   // As envs, with a previous value.
	workspace        string            // The only one where it can be used, optional.
}

func (s *secret) proto() *controlpb.Secret {
	ans := &controlpb.Secret{Id: s.id, Name: s.name, State: s.state,
		CreatedAt: timestamppb.New(s.created), ExpiresAt: timestamppb.New(s.expires), WorkspaceId: s.workspace,
		OutdatedExecutionIds: slices.Sorted(maps.Keys(s.outdated))}
	for id := range s.files {
		ans.ExecutionIds = append(ans.ExecutionIds, id)
	}
	for id := range s.envs {
		if _, ok := s.files[id]; !ok {
			ans.ExecutionIds = append(ans.ExecutionIds, id)
		}
	}
	slices.Sort(ans.ExecutionIds)
	return ans
}

// Manager contains the secrets.
type Manager struct {
	cfg    config.SecretsConfig
	dir    string
	events *events.Manager

	mu      sync.Mutex
	secrets map[string]*secret
	users   map[string]user // By execution.
}

// user is who reads the files of an execution.
type user struct {
	*security.RunAs
	dir       string // Path of the directory for the process.
	workspace string
}

// NewManager prepares the directory of the files. It fails without a tmpfs:
// the secrets are never written on disk.
func NewManager(cfg config.SecretsConfig, runtimeDir string, ev *events.Manager) (*Manager, error) {
	m := &Manager{cfg: cfg, events: ev, secrets: map[string]*secret{}, users: map[string]user{}}
	bases := []string{runtimeDir, "/dev/shm", "/run"}
	// Only its owner enters there. root could have that of another user (sudo -E),
	// where the user of the executions can't read the files.
	if os.Geteuid() != 0 {
		bases = slices.Insert(bases, 1, os.Getenv("XDG_RUNTIME_DIR"))
	}
	for _, base := range bases {
		if base == "" || !resources.IsTmpfs(base) {
			continue
		}
		// The name is stable: the files left by a crash are removed.
		sum := sha256.Sum256([]byte(runtimeDir))
		dir := filepath.Join(base, dirName+"-"+hex.EncodeToString(sum[:6]))
		if os.RemoveAll(dir) != nil || os.Mkdir(dir, 0700) != nil {
			continue
		}
		// The processes reach only the directory of their execution.
		if err := os.Chmod(dir, 0711); err != nil {
			os.Remove(dir)
			return nil, err
		}
		m.dir = dir
		return m, nil
	}
	return nil, fmt.Errorf("no tmpfs available for the secrets")
}

// Options of a new secret.
type Options struct {
	Name  string
	Value []byte
	TTL   time.Duration // 0: the default.
	// WorkspaceID, optional, is the only workspace where it can be used.
	WorkspaceID string
	// Replace updates the active secret of the workspace with the same name.
	Replace bool
}

// Inject stores a secret. It returns true if it replaced the value of another.
func (m *Manager) Inject(id *security.Identity, o Options) (*controlpb.Secret, bool, error) {
	if o.Name == "" || len(o.Name) > 256 {
		return nil, false, errs.Invalid("invalid name of the secret")
	}
	if len(o.Value) == 0 || uint64(len(o.Value)) > uint64(m.cfg.MaxSize) {
		return nil, false, errs.Invalid("the secret must be between 1 byte and %s", m.cfg.MaxSize)
	}
	if o.Replace && o.WorkspaceID == "" {
		return nil, false, errs.Invalid("only a secret of a workspace can be replaced")
	}
	if o.TTL <= 0 {
		o.TTL = m.cfg.DefaultTTL
	}
	if max := m.cfg.MaxTTL; max > 0 && o.TTL > max {
		return nil, false, errs.Invalid("the duration of the secret is over the limit of %s", max)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	own := 0
	for _, s := range m.secrets {
		if s.state != controlpb.SecretState_SECRET_STATE_ACTIVE || s.owner != id.Name {
			continue
		}
		own++
		if o.WorkspaceID == "" || s.workspace != o.WorkspaceID || s.name != o.Name {
			continue
		}
		if !o.Replace {
			return nil, false, errs.New(codes.AlreadyExists, commonpb.ErrorReason_ERROR_REASON_UNSPECIFIED,
				"the workspace %s already has the secret %s: replace or revoke it", s.workspace, s.name)
		}
		if err := m.replace(s, o.Value, o.TTL); err != nil {
			return nil, false, errs.FromOS(err)
		}
		return s.proto(), true, nil
	}
	if max := id.Limits.MaxSecrets; max > 0 && own >= max {
		return nil, false, errs.Identity("max_secrets", max)
	}
	if len(m.secrets) >= m.cfg.MaxSecrets && !m.purge() {
		return nil, false, errs.Exhausted("too many secrets")
	}
	s := &secret{id: security.NewID("sec"), name: o.Name, owner: id.Name, workspace: o.WorkspaceID,
		state: controlpb.SecretState_SECRET_STATE_ACTIVE, created: time.Now(),
		files: map[string]string{}, envs: map[string]bool{}, outdated: map[string]bool{}}
	m.secrets[s.id] = s
	m.set(s, o.Value, o.TTL)
	m.publish("secret.injected", s, eventspb.Severity_SEVERITY_INFO)
	return s.proto(), false, nil
}

// set defines the value and the expiration.
func (m *Manager) set(s *secret, value []byte, ttl time.Duration) {
	if s.timer != nil {
		s.timer.Stop()
	}
	clear(s.value)
	s.value, s.expires = bytes.Clone(value), time.Now().Add(ttl)
	s.timer = time.AfterFunc(ttl, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		// A replacement could arrive when the previous timer was already fired.
		if !time.Now().Before(s.expires) {
			m.end(s, controlpb.SecretState_SECRET_STATE_EXPIRED, "secret.expired")
		}
	})
}

// replace updates a secret and its files. A process reads the previous value or
// the new one, never a part of them.
func (m *Manager) replace(s *secret, value []byte, ttl time.Duration) error {
	staged := map[string]string{}
	defer func() {
		for tmp := range staged {
			os.Remove(tmp)
		}
	}()
	for execID, path := range s.files {
		tmp, err := m.stage(execID, value)
		if err != nil {
			return err
		}
		staged[tmp] = path
	}
	for tmp, path := range staged {
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
		delete(staged, tmp)
	}
	maps.Copy(s.outdated, s.envs)
	m.set(s, value, ttl)
	m.publish("secret.replaced", s, eventspb.Severity_SEVERITY_INFO)
	return nil
}

// WorkspaceRemoved deletes the secrets of a workspace.
func (m *Manager) WorkspaceRemoved(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.secrets {
		if s.workspace == id {
			m.end(s, controlpb.SecretState_SECRET_STATE_REVOKED, "secret.revoked")
		}
	}
}

// purge removes the oldest secret no longer active.
func (m *Manager) purge() bool {
	var old *secret
	for _, s := range m.secrets {
		if s.state != controlpb.SecretState_SECRET_STATE_ACTIVE && (old == nil || s.created.Before(old.created)) {
			old = s
		}
	}
	if old == nil {
		return false
	}
	delete(m.secrets, old.id)
	return true
}

func (m *Manager) publish(event string, s *secret, sev eventspb.Severity) {
	m.events.Publish(events.Event{Type: event, ResourceType: events.ResourceSecret, ResourceID: s.id,
		Owner: s.owner, Severity: sev, Payload: map[string]interface{}{"name": s.name}})
}

func (m *Manager) end(s *secret, state controlpb.SecretState, event string) {
	if s.state != controlpb.SecretState_SECRET_STATE_ACTIVE {
		return
	}
	s.state = state
	s.timer.Stop()
	clear(s.value)
	s.value = nil
	for id, f := range s.files {
		os.Remove(f)
		delete(s.files, id)
	}
	m.publish(event, s, eventspb.Severity_SEVERITY_WARNING)
}

func (m *Manager) get(id *security.Identity, sid string) (*secret, error) {
	s := m.secrets[sid]
	if s == nil || !id.CanAccess(s.owner) {
		return nil, errs.NotFound("secret", sid)
	}
	return s, nil
}

func (m *Manager) active(id *security.Identity, sid string) (*secret, error) {
	s, err := m.get(id, sid)
	if err == nil && s.state != controlpb.SecretState_SECRET_STATE_ACTIVE {
		err = errs.Precondition("the secret %s is revoked or expired", sid)
	}
	return s, err
}

// usable is like active for an execution of a workspace.
func (m *Manager) usable(id *security.Identity, sid, workspace string) (*secret, error) {
	s, err := m.active(id, sid)
	if err == nil && s.workspace != "" && s.workspace != workspace {
		err = errs.Precondition("the secret %s can be used only in the workspace %s", sid, s.workspace)
	}
	return s, err
}

// Path returns the directory of an execution on the machine.
func (m *Manager) Path(execID string) string { return filepath.Join(m.dir, execID) }

// Prepare writes the files of an execution and returns the environment. The
// directory is created also without secrets, for AttachSecret. visible is its
// path for the process, if it's different.
func (m *Manager) Prepare(id *security.Identity, execID, workspace string, u *security.RunAs, visible string, refs []*controlpb.SecretRef) (string, map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dir := filepath.Join(m.dir, execID)
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", nil, errs.FromOS(err)
	}
	if visible == "" {
		visible = dir
	}
	m.users[execID] = user{u, visible, workspace}
	env := map[string]string{}
	err := func() error {
		if u.Switch {
			// The process can read the files but not replace them.
			if err := os.Chown(dir, 0, int(u.GID)); err != nil {
				return err
			}
			if err := os.Chmod(dir, 0750); err != nil {
				return err
			}
		}
		for _, r := range refs {
			s, err := m.usable(id, r.SecretId, workspace)
			if err != nil {
				return err
			}
			switch t := r.Target.(type) {
			case *controlpb.SecretRef_Env:
				if !ValidEnvName(t.Env) {
					return errs.Invalid("invalid variable %q", t.Env)
				}
				if bytes.IndexByte(s.value, 0) >= 0 {
					return errs.Invalid("the secret %s contains a NUL: use a file", s.id)
				}
				env[t.Env] = string(s.value)
				s.envs[execID] = true
			case *controlpb.SecretRef_File:
				if _, err := m.write(s, execID, t.File); err != nil {
					return err
				}
			default:
				return errs.Invalid("target of the secret %s not defined", s.id)
			}
		}
		return nil
	}()
	if err != nil {
		m.release(execID)
		return "", nil, errs.FromOS(err)
	}
	return visible, env, nil
}

func (m *Manager) write(s *secret, execID, file string) (string, error) {
	if !fileRegex.MatchString(file) {
		return "", errs.Invalid("invalid file name %q", file)
	}
	if _, ok := s.files[execID]; ok {
		return "", errs.Precondition("the secret %s is already attached", s.id)
	}
	u, ok := m.users[execID]
	if !ok {
		return "", errs.Precondition("the execution %s is finished", execID)
	}
	tmp, err := m.stage(execID, s.value)
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp)
	path := filepath.Join(m.dir, execID, file)
	if err := os.Link(tmp, path); err != nil { // Unlike a rename it never replaces a file.
		return "", err
	}
	s.files[execID] = path
	return filepath.Join(u.dir, file), nil
}

// stage writes a value on a temporary file: the process could wait for the file,
// that must appear only when it's complete.
func (m *Manager) stage(execID string, value []byte) (string, error) {
	u, tmp := m.users[execID], filepath.Join(m.dir, "."+execID)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0400)
	if err != nil {
		return "", err
	}
	_, err = f.Write(value)
	if err == nil && u.Switch {
		err = f.Chown(int(u.UID), int(u.GID))
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// Attach writes a secret for a running execution.
func (m *Manager) Attach(id *security.Identity, sid, execID, file string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.usable(id, sid, m.users[execID].workspace)
	if err != nil {
		return "", err
	}
	p, err := m.write(s, execID, file)
	return p, errs.FromOS(err)
}

// Detach removes the file of a secret from an execution. The value could be
// already read by the process.
func (m *Manager) Detach(id *security.Identity, sid, execID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.get(id, sid)
	if err != nil {
		return err
	}
	f, ok := s.files[execID]
	if !ok {
		if s.envs[execID] {
			return errs.Precondition("the secret is on the environment of the process: it can't be detached")
		}
		return errs.Precondition("the secret %s is not attached to %s", sid, execID)
	}
	if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
		return errs.FromOS(err)
	}
	delete(s.files, execID)
	return nil
}

// Release removes the files at the end of an execution.
func (m *Manager) Release(execID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.release(execID)
}

func (m *Manager) release(execID string) {
	delete(m.users, execID)
	os.RemoveAll(filepath.Join(m.dir, execID))
	for _, s := range m.secrets {
		delete(s.files, execID)
		delete(s.envs, execID)
		delete(s.outdated, execID)
	}
}

// Revoke deletes the value and the files of a secret.
func (m *Manager) Revoke(id *security.Identity, sid string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.get(id, sid)
	if err != nil {
		return err
	}
	m.end(s, controlpb.SecretState_SECRET_STATE_REVOKED, "secret.revoked")
	return nil
}

func (m *Manager) Get(id *security.Identity, sid string) (*controlpb.Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.get(id, sid)
	if err != nil {
		return nil, err
	}
	return s.proto(), nil
}

// List returns the secrets of the identity, sorted by id.
func (m *Manager) List(id *security.Identity) []*controlpb.Secret {
	m.mu.Lock()
	defer m.mu.Unlock()
	ans := []*controlpb.Secret{}
	for _, s := range m.secrets {
		if id.CanAccess(s.owner) {
			ans = append(ans, s.proto())
		}
	}
	sort.Slice(ans, func(i, j int) bool { return ans[i].Id < ans[j].Id })
	return ans
}

// Shutdown deletes all the values and the files.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.secrets {
		s.timer.Stop()
		clear(s.value)
	}
	m.secrets = map[string]*secret{}
	if m.cfg.CleanupOnExit {
		os.RemoveAll(m.dir)
	}
}
