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
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"golang.org/x/sys/unix"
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
}

func (s *secret) proto() *controlpb.Secret {
	ans := &controlpb.Secret{Id: s.id, Name: s.name, State: s.state,
		CreatedAt: timestamppb.New(s.created), ExpiresAt: timestamppb.New(s.expires)}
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
	dir string // Path of the directory for the process.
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

// Inject stores a new secret.
func (m *Manager) Inject(id *security.Identity, name string, value []byte, ttl time.Duration) (*controlpb.Secret, error) {
	if name == "" || len(name) > 256 {
		return nil, errs.Invalid("invalid name of the secret")
	}
	if len(value) == 0 || uint64(len(value)) > uint64(m.cfg.MaxSize) {
		return nil, errs.Invalid("the secret must be between 1 byte and %s", m.cfg.MaxSize)
	}
	if ttl <= 0 {
		ttl = m.cfg.DefaultTTL
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.secrets) >= m.cfg.MaxSecrets && !m.purge() {
		return nil, errs.Exhausted("too many secrets")
	}
	now := time.Now()
	s := &secret{id: security.NewID("sec"), name: name, owner: id.Name, value: bytes.Clone(value),
		state: controlpb.SecretState_SECRET_STATE_ACTIVE, created: now, expires: now.Add(ttl),
		files: map[string]string{}, envs: map[string]bool{}}
	m.secrets[s.id] = s
	s.timer = time.AfterFunc(ttl, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.end(s, controlpb.SecretState_SECRET_STATE_EXPIRED, "secret.expired")
	})
	m.publish("secret.injected", s, eventspb.Severity_SEVERITY_INFO)
	return s.proto(), nil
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

// Path returns the directory of an execution on the machine.
func (m *Manager) Path(execID string) string { return filepath.Join(m.dir, execID) }

// Prepare writes the files of an execution and returns the environment. The
// directory is created also without secrets, for AttachSecret. visible is its
// path for the process, if it's different.
func (m *Manager) Prepare(id *security.Identity, execID string, u *security.RunAs, visible string, refs []*controlpb.SecretRef) (string, map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dir := filepath.Join(m.dir, execID)
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", nil, errs.FromOS(err)
	}
	if visible == "" {
		visible = dir
	}
	m.users[execID] = user{u, visible}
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
			s, err := m.active(id, r.SecretId)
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
	// The process could wait for the file: it appears only when it's complete.
	path, tmp := filepath.Join(m.dir, execID, file), filepath.Join(m.dir, "."+execID)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0400)
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp)
	_, err = f.Write(s.value)
	if err == nil && u.Switch {
		err = f.Chown(int(u.UID), int(u.GID))
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Link(tmp, path) // Unlike a rename it never replaces a file.
	}
	if err != nil {
		return "", err
	}
	s.files[execID] = path
	return filepath.Join(u.dir, file), nil
}

// Attach writes a secret for a running execution.
func (m *Manager) Attach(id *security.Identity, sid, execID, file string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.active(id, sid)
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
