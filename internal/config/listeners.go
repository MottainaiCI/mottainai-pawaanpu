/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
)

// ListenerConfig is an additional listener. It has the three planes like those
// of the transports, with its own addresses, TLS profile and access rules.
type ListenerConfig struct {
	Name      string `mapstructure:"name" yaml:"name"`
	Transport string `mapstructure:"transport" yaml:"transport"` // vsock, tcp or unix.
	// Namespace separates the clients of an integration: the same name on
	// two namespaces is a different identity. It's mandatory if the CA of the
	// clients isn't that of the other listeners.
	Namespace string `mapstructure:"namespace" yaml:"namespace,omitempty"`

	BindAddress string     `mapstructure:"bind_address" yaml:"bind_address,omitempty"` // tcp
	Ports       PlanePorts `mapstructure:"ports" yaml:"ports,omitempty"`               // vsock and tcp

	Directory string      `mapstructure:"directory" yaml:"directory,omitempty"` // unix
	Sockets   UnixSockets `mapstructure:"sockets" yaml:"sockets,omitempty"`
	Mode      string      `mapstructure:"mode" yaml:"mode,omitempty"`
	Owner     string      `mapstructure:"owner" yaml:"owner,omitempty"`

	// TLSProfile is default-mtls for vsock and tcp. For unix it's optional.
	TLSProfile string       `mapstructure:"tls_profile" yaml:"tls_profile"`
	Access     AccessConfig `mapstructure:"access" yaml:"access"`

	key string // Path of the options, for the errors.
}

func (l *ListenerConfig) setDefaults() {
	def := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	switch l.Transport {
	case "tcp":
		def(&l.BindAddress, "0.0.0.0")
		def(&l.TLSProfile, "default-mtls")
	case "vsock":
		def(&l.TLSProfile, "default-mtls")
	case "unix":
		def(&l.Sockets.Control, "control.sock")
		def(&l.Sockets.Data, "data.sock")
		def(&l.Sockets.Events, "events.sock")
		def(&l.Mode, "0660")
	}
	if l.Access.MaxConnections == 0 {
		l.Access.MaxConnections = 64
	}
}

// AllListeners returns the enabled transports, with their name, and the
// additional listeners.
func (c *Config) AllListeners() []*ListenerConfig {
	ans, t := []*ListenerConfig{}, &c.Transports
	if v := t.Vsock; v.Enabled {
		ans = append(ans, &ListenerConfig{Name: "vsock", Transport: "vsock", Ports: v.Ports,
			TLSProfile: v.TLSProfile, Access: v.Access, key: "transports.vsock"})
	}
	if v := t.TCP; v.Enabled {
		ans = append(ans, &ListenerConfig{Name: "tcp", Transport: "tcp", BindAddress: v.BindAddress, Ports: v.Ports,
			TLSProfile: v.TLSProfile, Access: v.Access, key: "transports.tcp"})
	}
	if v := t.Unix; v.Enabled {
		ans = append(ans, &ListenerConfig{Name: "unix", Transport: "unix", Directory: v.Directory, Sockets: v.Sockets,
			Mode: v.Mode, Owner: v.Owner, TLSProfile: v.TLSProfile, Access: v.Access, key: "transports.unix"})
	}
	for i := range c.Listeners {
		l := c.Listeners[i]
		l.key = "listeners." + l.Name
		if l.Name == "" {
			l.key = fmt.Sprintf("listeners[%d]", i)
		}
		ans = append(ans, &l)
	}
	return ans
}

// FileMode returns the permissions of the sockets.
func (l *ListenerConfig) FileMode() (os.FileMode, error) {
	m, err := strconv.ParseUint(l.Mode, 8, 32)
	if err != nil || m > 0777 {
		return 0, fmt.Errorf("invalid %s.mode %q", l.key, l.Mode)
	}
	return os.FileMode(m), nil
}

var (
	listenerName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62})$`)
	socketName   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// overlap returns true if two listeners use the same address.
func (l *ListenerConfig) overlap(o *ListenerConfig) bool {
	if l.Transport != o.Transport {
		return false
	}
	if l.Transport == "unix" {
		a, b := l.Sockets, o.Sockets
		for _, x := range []string{a.Control, a.Data, a.Events} {
			for _, y := range []string{b.Control, b.Data, b.Events} {
				if filepath.Join(l.Directory, x) == filepath.Join(o.Directory, y) {
					return true
				}
			}
		}
		return false
	}
	if l.Transport == "tcp" {
		a, b := net.ParseIP(l.BindAddress), net.ParseIP(o.BindAddress)
		if a != nil && b != nil && !a.IsUnspecified() && !b.IsUnspecified() && !a.Equal(b) {
			return false
		}
	}
	a, b := l.Ports, o.Ports
	for _, x := range []uint32{a.Control, a.Data, a.Events} {
		for _, y := range []uint32{b.Control, b.Data, b.Events} {
			if x == y && x != 0 {
				return true
			}
		}
	}
	return false
}

func (c *Config) validateListeners(report func(error)) {
	all := c.AllListeners()
	if len(all) == 0 {
		report(fmt.Errorf("no transports or listeners enabled"))
	}
	names := map[string]bool{"vsock": true, "tcp": true, "unix": true}
	for i, l := range all {
		bad := func(format string, a ...interface{}) { report(fmt.Errorf(l.key+format, a...)) }
		additional := i >= len(all)-len(c.Listeners)
		if additional {
			if !listenerName.MatchString(l.Name) || names[l.Name] {
				bad(": invalid name %q: it must be unique, with lowercase letters, digits and -, and different from the transports", l.Name)
			}
			names[l.Name] = true
			if l.Namespace != "" && !listenerName.MatchString(l.Namespace) {
				bad(".namespace: invalid value %q", l.Namespace)
			}
		}

		switch l.Transport {
		case "vsock", "tcp":
			// Port 0 (chosen by the kernel) is used by the tests.
			if p := l.Ports; p != (PlanePorts{}) || l.Transport == "vsock" {
				if p.Control == p.Data || p.Control == p.Events || p.Data == p.Events {
					bad(".ports: every plane needs its own port")
				}
			} else if additional {
				bad(".ports: the ports of the planes are mandatory")
			}
			if l.Directory != "" || l.Owner != "" || l.Mode != "" || l.Sockets != (UnixSockets{}) {
				bad(": directory, sockets, mode and owner are only for unix")
			}
			c.validateProfile(l.TLSProfile, bad)
		case "unix":
			if !filepath.IsAbs(l.Directory) {
				bad(".directory must be an absolute path")
			}
			if l.Ports != (PlanePorts{}) || l.BindAddress != "" {
				bad(": ports and bind_address are only for tcp and vsock")
			}
			s := l.Sockets
			if s.Control == s.Data || s.Control == s.Events || s.Data == s.Events {
				bad(".sockets: every plane needs its own socket")
			}
			for _, n := range []string{s.Control, s.Data, s.Events} {
				if !socketName.MatchString(n) || n == "." || n == ".." {
					bad(".sockets: invalid name %q", n)
				}
			}
			if _, err := l.FileMode(); err != nil {
				report(err)
			}
			if l.TLSProfile != "" {
				c.validateProfile(l.TLSProfile, bad)
			}
		default:
			bad(".transport: invalid value %q: use vsock, tcp or unix", l.Transport)
		}

		c.validateAccess(&l.Access, bad)
		for j, o := range all[:i] {
			if l.overlap(o) {
				bad(": it uses the same address of %s", o.key)
			}
			// The names certified by different CAs aren't the same client. The
			// transports have no namespace, so they are compared only
			// with the additional listeners.
			if (additional || j >= len(all)-len(c.Listeners)) && l.Namespace == "" && o.Namespace == "" && c.differentCA(l, o) {
				bad(": the CAs of its clients aren't those of %s: define a namespace", o.key)
			}
		}
	}
}

func (c *Config) differentCA(a, b *ListenerConfig) bool {
	x, y := c.TLSProfiles[a.TLSProfile], c.TLSProfiles[b.TLSProfile]
	if x == nil || y == nil {
		return false
	}
	differ := func(a, b string) bool { return a != "" && b != "" && filepath.Clean(a) != filepath.Clean(b) }
	return differ(x.ClientCA, y.ClientCA) || differ(x.DelegationCA, y.DelegationCA)
}

func (c *Config) validateProfile(name string, bad func(string, ...interface{})) {
	p := c.TLSProfiles[name]
	switch {
	case p == nil:
		bad(": the TLS profile %q is not defined", name)
	case !p.MutualAuth:
		bad(": tls_profiles.%s: mutual_auth is mandatory, the certificate is the identity of the client", name)
	case p.Cert == "" || p.Key == "" || p.ClientCA == "":
		bad(": tls_profiles.%s: cert, key and client_ca are mandatory", name)
	}
}

func (c *Config) validateAccess(a *AccessConfig, bad func(string, ...interface{})) {
	if a.MaxConnections <= 0 {
		bad(".access.max_connections must be greater than zero")
	}
	names, assigned := []string{a.Policy, a.DelegatedPolicy}, []string{a.Isolation, a.DelegatedIsolation}
	seen := map[string]bool{}
	for _, i := range a.Identities {
		if i.Name == "" || i.Policy == "" && i.Isolation == "" && len(i.IsolationAllowed) == 0 || seen[i.Name] {
			bad(".access.identities: name (unique) and policy or isolation are mandatory")
		}
		seen[i.Name] = true
		names, assigned = append(names, i.Policy), append(assigned, i.Isolation)
	}
	// Those of isolation_allowed can be created later: see Warnings.
	for _, n := range assigned {
		if n != "" && c.IsolationProfiles[n] == nil && c.files[n] == nil {
			bad(".access: the isolation profile %q is not defined", n)
		}
	}
	for _, n := range names {
		// The errors of the policies are already reported.
		if n != "" && c.Policies[n] == nil {
			bad(".access: the policy %q is not defined", n)
		}
	}
}
