/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package profiles

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"
)

// Operation creates or updates a profile.
type Operation struct {
	Create bool
	Name   string
	From   string // Only with Create.
	Change *controlpb.ProfileChange
	Clean  *controlpb.CleanOptions // Only without Create.
	// Revisions modifies the number of the revisions, only without Create.
	Revisions *controlpb.RevisionsLimit
}

// CreateOperation and UpdateOperation convert the requests.
func CreateOperation(r *controlpb.CreateProfileRequest) Operation {
	return Operation{Create: true, Name: r.GetName(), From: r.GetFrom(), Change: r.GetChange()}
}

func UpdateOperation(r *controlpb.UpdateProfileRequest) Operation {
	return Operation{Name: r.GetName(), Change: r.GetChange(), Clean: r.GetClean(), Revisions: r.GetRevisions()}
}

// HasChange returns true if a request modifies some options.
func HasChange(c *controlpb.ProfileChange) bool {
	return c != nil && (c.Network != nil || c.ProxyAllow != nil || c.Root != nil || c.Arch != nil ||
		c.Memory != nil || c.CpuMillis != nil || c.Pids != nil)
}

// apply returns a copy of a profile with the changes. The options that open the
// machine are only on the files.
func apply(old *config.IsolationProfile, c *controlpb.ProfileChange) (*config.IsolationProfile, error) {
	p := *old
	if c == nil {
		return &p, nil
	}
	if c.Network != nil {
		if p.Network = *c.Network; p.Network != "none" && p.Network != "proxy" {
			return nil, errs.Invalid("the network %q can be defined only on the file of the profile: use none or proxy", p.Network)
		}
		if p.Network == "none" {
			p.Proxy = config.IsolationProxy{}
		}
	}
	if c.ProxyAllow != nil {
		p.Proxy.Allow = slices.Clone(c.ProxyAllow.Hosts)
	}
	if c.Root != nil {
		p.Root = *c.Root
	}
	if c.Arch != nil {
		p.Arch = *c.Arch
	}
	if c.Memory != nil {
		p.Limits.Memory = config.ByteSize(*c.Memory)
	}
	if c.CpuMillis != nil {
		p.Limits.CPUMillis = *c.CpuMillis
	}
	if c.Pids != nil {
		p.Limits.Pids = *c.Pids
	}
	return &p, nil
}

// options returns the options of a profile by path, only those defined.
func options(p *config.IsolationProfile) (keys []string, values map[string]interface{}) {
	values = map[string]interface{}{}
	var add func(prefix string, v reflect.Value)
	add = func(prefix string, v reflect.Value) {
		for i := range v.NumField() {
			name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("yaml"), ",")
			if f := v.Field(i); f.Kind() == reflect.Struct {
				add(prefix+name+".", f)
			} else {
				keys = append(keys, prefix+name)
				if !f.IsZero() && (f.Kind() != reflect.Slice || f.Len() > 0) {
					values[prefix+name] = f.Interface()
				}
			}
		}
	}
	add("", reflect.ValueOf(p).Elem())
	return keys, values
}

// changed returns the options that are different.
func changed(old, p *config.IsolationProfile) (ans []string) {
	keys, a := options(old)
	_, b := options(p)
	for _, k := range keys {
		if !reflect.DeepEqual(a[k], b[k]) {
			ans = append(ans, k)
		}
	}
	return ans
}

// changes is the payload of the events.
func changes(old, p *config.IsolationProfile) map[string]interface{} {
	list := []interface{}{}
	for _, k := range changed(old, p) {
		list = append(list, k)
	}
	return map[string]interface{}{"changed": list}
}

// content returns the new file of a profile. The keys not modified and the
// comments of an existing file are maintained.
func content(name string, e *entry, p *config.IsolationProfile) ([]byte, error) {
	if e == nil || e.file == nil {
		data, err := yaml.Marshal(p)
		if err != nil {
			return nil, err
		}
		head := "# Isolation profile " + name + ", see isolation_profiles of the configuration.\n"
		if e != nil {
			head += "# It replaces the definition of the configuration.\n"
		}
		return append([]byte(head), data...), nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(e.file.Data, &doc); err != nil {
		return nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("unexpected content")
	}
	_, values := options(p)
	for _, k := range changed(e.profile, p) {
		if err := set(doc.Content[0], strings.Split(k, "."), values[k]); err != nil {
			return nil, err
		}
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	// The file could contain i.e. anchors used by more options.
	if n, err := config.ParseProfile(b.Bytes()); err != nil || definition(n) != definition(p) {
		return nil, errors.New("its structure isn't supported by the automatic changes")
	}
	return b.Bytes(), nil
}

// set modifies an option, or removes it if the value is nil.
func set(m *yaml.Node, path []string, value interface{}) error {
	pos := -1
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == path[0] {
			pos = i
		}
	}
	if len(path) > 1 {
		if pos < 0 {
			if value == nil {
				return nil
			}
			m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: path[0]}, &yaml.Node{Kind: yaml.MappingNode})
			pos = len(m.Content) - 2
		}
		sub := m.Content[pos+1]
		if sub.Kind == yaml.ScalarNode && sub.Tag == "!!null" {
			*sub = yaml.Node{Kind: yaml.MappingNode}
		}
		if sub.Kind != yaml.MappingNode {
			return errors.New("its structure isn't supported by the automatic changes")
		}
		if err := set(sub, path[1:], value); err != nil {
			return err
		}
		if len(sub.Content) == 0 {
			m.Content = slices.Delete(m.Content, pos, pos+2)
		}
		return nil
	}
	if value == nil {
		if pos >= 0 {
			m.Content = slices.Delete(m.Content, pos, pos+2)
		}
		return nil
	}
	var n yaml.Node
	if err := n.Encode(value); err != nil {
		return err
	}
	if pos < 0 {
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: path[0]}, &n)
		return nil
	}
	old := m.Content[pos+1]
	n.HeadComment, n.LineComment, n.FootComment = old.HeadComment, old.LineComment, old.FootComment
	m.Content[pos+1] = &n
	return nil
}

// plan is a change validated.
type plan struct {
	op    Operation
	old   *entry // nil for a new profile.
	next  *config.IsolationProfile
	data  []byte
	clean *cleaning
	// event and payload replace those of an update.
	event   string
	payload map[string]interface{}
}

// plan validates an operation, with the new rootfs if it isn't empty. It's called
// with ops.
func (s *Store) plan(author string, op Operation, rootfs string) (*plan, error) {
	ans := &plan{op: op}
	base := &config.IsolationProfile{Mode: config.IsolationWorkspace, Network: "none"}
	var err error
	if op.Create {
		if !nameRegex.MatchString(op.Name) {
			return nil, errs.Invalid("invalid name %q of the profile: use lowercase letters, digits, - and _", op.Name)
		}
		s.mu.Lock()
		exists, from := s.entries[op.Name] != nil, s.entries[op.From]
		s.mu.Unlock()
		if exists {
			return nil, status.Errorf(codes.AlreadyExists, "the isolation profile %s already exists", op.Name)
		}
		if op.From != "" {
			if from == nil {
				return nil, errs.NotFound("isolation profile", op.From)
			}
			base = from.profile
		}
	} else {
		if ans.old, err = s.available(op.Name); err != nil {
			return nil, err
		}
		base = ans.old.profile
		if rootfs == "" && !HasChange(op.Change) && op.Clean == nil && op.Revisions == nil {
			return nil, errs.Invalid("no changes defined")
		}
		if m := op.Revisions; m != nil && m.GetMax() > config.MaxIsolationRevisions {
			return nil, errs.Invalid("the max number of revisions is %d", config.MaxIsolationRevisions)
		}
		if ans.clean, err = newCleaning(author, op.Clean); err != nil {
			return nil, err
		}
	}
	if err := s.unchanged(op.Name, ans.old); err != nil {
		return nil, err
	}
	if ans.next, err = apply(base, op.Change); err != nil {
		return nil, err
	}
	if op.Create {
		// A name already permitted to the clients could be created again.
		if o := ans.next.NodeAccess(); len(o) > 0 {
			return nil, errs.Precondition("the profile %s can't be copied: %s can be defined only on the file of a profile",
				op.From, strings.Join(o, ", "))
		}
	}
	if rootfs != "" {
		ans.next.Rootfs = rootfs
	}
	if err := s.cfg.CheckProfile(op.Name, ans.next); err != nil {
		return nil, errs.Invalid("%s", strings.ReplaceAll(err.Error(), "\n", "; "))
	}
	if ans.old == nil || definition(ans.old.profile) != definition(ans.next) {
		if ans.data, err = content(op.Name, ans.old, ans.next); err != nil {
			return nil, errs.Precondition("the file %s can't be modified: %s", s.path(op.Name), err)
		}
	}
	return ans, nil
}

// execute writes the file and activates the profile. It's called with ops.
func (s *Store) execute(author string, p *plan) error {
	name := p.op.Name
	if p.data != nil {
		if err := os.MkdirAll(s.cfg.IsolationProfilesDir, 0755); err != nil {
			return errs.FromOS(err)
		}
		f := &config.ProfileFile{Name: name, Path: s.path(name), Data: p.data, Profile: p.next, ModTime: time.Now()}
		if err := writeFile(f.Path, p.data, 0644); err != nil {
			return errs.FromOS(err)
		}
		s.replace(name, s.newEntry(p.next, f))
		if p.old == nil {
			var payload map[string]interface{}
			if p.op.From != "" {
				payload = map[string]interface{}{"from": p.op.From}
			}
			s.publish("created", name, author, 0, payload)
		} else if p.event != "" {
			s.publish(p.event, name, author, 0, p.payload)
		} else {
			s.publish("updated", name, author, 0, changes(p.old.profile, p.next))
		}
	}
	previous := ""
	if p.old != nil {
		previous = p.old.profile.Rootfs
	}
	if p.op.Revisions != nil {
		if err := s.record(name, previous, p.op.Revisions); err != nil {
			return errs.FromOS(err)
		}
		s.log.WithFields(logrus.Fields{"profile": name, "author": author}).Infof("rootfs revisions maintained: %d", s.maxRevisions(name))
	} else {
		s.recordChange(name, previous)
	}
	if p.clean != nil {
		s.mu.Lock()
		cur := s.states[name].Cleaning
		s.mu.Unlock()
		// The cleaning of a drain includes also these workspaces.
		if cur == nil || cur.Before != nil {
			now := time.Now()
			p.clean.Before = &now
			if err := s.setState(name, func(st *state) { st.Cleaning = p.clean }); err != nil {
				return errs.FromOS(err)
			}
		}
	}
	s.kick()
	return nil
}

// Apply creates or updates a profile, without a new rootfs.
func (s *Store) Apply(author string, op Operation) error {
	if err := s.managed(); err != nil {
		return err
	}
	s.ops.Lock()
	defer s.ops.Unlock()
	p, err := s.plan(author, op, "")
	if err != nil {
		return err
	}
	return s.execute(author, p)
}

// writeFile replaces a file: after an interruption there is the previous or the
// new content. The owner and the mode of an existing file are maintained.
func writeFile(path string, data []byte, mode os.FileMode) (err error) {
	uid, gid := -1, -1
	if i, err := os.Lstat(path); err == nil {
		mode = i.Mode().Perm()
		if st, ok := i.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if uid >= 0 {
		if err = f.Chown(uid, gid); err != nil {
			return err
		}
	}
	if err = f.Chmod(mode); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replacement of %s: %w", path, err)
	}
	syncDir(filepath.Dir(path))
	return nil
}

func syncDir(dir string) {
	if f, err := os.Open(dir); err == nil {
		_ = f.Sync()
		f.Close()
	}
}
