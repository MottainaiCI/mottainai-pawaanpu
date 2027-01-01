/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ProfileExt is the extension of the files of the profiles.
const ProfileExt = ".yml"

const maxProfileFile = 1 << 20

// ProfileFile is a profile of the directory.
type ProfileFile struct {
	Name    string
	Path    string
	Data    []byte
	ModTime time.Time
	Profile *IsolationProfile
}

// ParseProfile reads the content of a file: the options of a profile, with the
// default values for those not defined.
func ParseProfile(data []byte) (*IsolationProfile, error) {
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	var p *IsolationProfile
	if err := d.Decode(&p); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if p == nil { // Also a file truncated.
		return nil, errors.New("empty profile")
	}
	if err := d.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("only one document is permitted")
	}
	p.setDefaults()
	return p, nil
}

// ReadProfileFile reads a file without validation.
func ReadProfileFile(path string) (data []byte, modified time.Time, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, modified, err
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		return nil, modified, err
	}
	if !i.Mode().IsRegular() || i.Size() > maxProfileFile {
		return nil, modified, fmt.Errorf("%s: it isn't a regular file or it's too large", path)
	}
	data, err = io.ReadAll(io.LimitReader(f, maxProfileFile))
	return data, i.ModTime(), err
}

// ReadProfiles reads and validates the directory. The errors of the single files
// are returned by name of the profile.
func (c *Config) ReadProfiles() (files map[string]*ProfileFile, invalid map[string]error, err error) {
	files, invalid = map[string]*ProfileFile{}, map[string]error{}
	entries, err := os.ReadDir(c.IsolationProfilesDir)
	if errors.Is(err, fs.ErrNotExist) {
		return files, invalid, nil
	}
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ProfileExt)
		if !ok || strings.HasPrefix(name, ".") {
			continue
		}
		f := &ProfileFile{Name: name, Path: filepath.Join(c.IsolationProfilesDir, e.Name())}
		if f.Data, f.ModTime, err = ReadProfileFile(f.Path); err != nil {
			invalid[name] = err
			continue
		}
		if f.Profile, err = ParseProfile(f.Data); err != nil {
			invalid[name] = fmt.Errorf("%s: %w", f.Path, err)
			continue
		}
		var errs []error
		c.validateIsolationProfile(f.Path, name, f.Profile, func(format string, a ...interface{}) {
			errs = append(errs, fmt.Errorf(format, a...))
		})
		if err := errors.Join(errs...); err != nil {
			invalid[name] = err
			continue
		}
		files[name] = f
	}
	return files, invalid, nil
}

// ProfileFiles returns the profiles of the directory, read by Validate.
func (c *Config) ProfileFiles() map[string]*ProfileFile { return maps.Clone(c.files) }

// Profiles returns all the profiles, read by Validate.
func (c *Config) Profiles() map[string]*IsolationProfile {
	ans := map[string]*IsolationProfile{}
	maps.Copy(ans, c.IsolationProfiles)
	for n, f := range c.files {
		ans[n] = f.Profile
	}
	return ans
}

// UsedProfiles returns the default profiles of some clients, and those that
// the clients can request.
func (c *Config) UsedProfiles() (assigned, allowed map[string]bool) {
	assigned, allowed = map[string]bool{}, map[string]bool{}
	for _, l := range c.AllListeners() {
		names, list := []string{l.Access.Isolation, l.Access.DelegatedIsolation}, slices.Clone(l.Access.IsolationAllowed)
		for _, i := range l.Access.Identities {
			names = append(names, i.Isolation)
			if i.IsolationAllowed != nil {
				list = append(list, *i.IsolationAllowed...)
			}
		}
		for _, n := range names {
			if n != "" {
				assigned[n] = true
			}
		}
		for _, n := range list {
			allowed[n] = true
		}
	}
	return assigned, allowed
}

// Warnings returns what is valid but could be unexpected.
func (c *Config) Warnings() []string {
	ans, profiles := []string{}, c.Profiles()
	for _, n := range slices.Sorted(maps.Keys(c.files)) {
		if c.IsolationProfiles[n] != nil {
			ans = append(ans, fmt.Sprintf("the isolation profile %s of the configuration is replaced by %s", n, c.files[n].Path))
		}
	}
	_, allowed := c.UsedProfiles()
	for _, n := range slices.Sorted(maps.Keys(allowed)) {
		if n != "" && profiles[n] == nil {
			ans = append(ans, fmt.Sprintf("the isolation profile %s of isolation_allowed is not defined", n))
		}
	}
	return ans
}
