/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Values of isolation_profiles.<name>.mode.
const (
	// IsolationNone applies only the limits.
	IsolationNone = "none"
	// IsolationWorkspace separates files, processes, user and network.
	IsolationWorkspace = "workspace"
)

// IsolationProfile defines what the commands of a workspace can reach.
type IsolationProfile struct {
	Mode string `mapstructure:"mode" yaml:"mode"`
	// Network is none (only a private loopback), proxy (only the hosts of the
	// section proxy), host or netns:<name>, prepared with ip netns.
	Network string         `mapstructure:"network" yaml:"network"`
	Proxy   IsolationProxy `mapstructure:"proxy" yaml:"proxy,omitempty"`
	// Other paths of the machine, in addition to those of the system.
	ReadOnly []string        `mapstructure:"read_only" yaml:"read_only,omitempty"`
	Writable []string        `mapstructure:"writable" yaml:"writable,omitempty"`
	Limits   IsolationLimits `mapstructure:"limits" yaml:"limits,omitempty"`
	// Rootfs is a directory used, in place of the system of the machine, as
	// the root of the commands. It's shared and never modified: the changes
	// are of the workspace.
	Rootfs string `mapstructure:"rootfs" yaml:"rootfs,omitempty"`
	// Root executes the commands with the root user of the rootfs, without
	// privileges on the machine, i.e. to install packages.
	Root bool `mapstructure:"root" yaml:"root,omitempty"`
	// Arch is the architecture of the rootfs, default detected. QEMU is used if
	// it's different from that of the machine.
	Arch string `mapstructure:"arch" yaml:"arch,omitempty"`
}

// NodeAccess returns the options that open the machine to the commands. They
// are written only on the files, never with the API.
func (p *IsolationProfile) NodeAccess() (ans []string) {
	for _, o := range []struct {
		name string
		used bool
	}{
		{"mode: none", p.Mode == "none"},
		{"network: " + p.Network, p.Network == "host" || strings.HasPrefix(p.Network, "netns:")},
		{"allow_private", len(p.Proxy.AllowPrivate) > 0},
		{"read_only", len(p.ReadOnly) > 0},
		{"writable", len(p.Writable) > 0},
	} {
		if o.used {
			ans = append(ans, o.name)
		}
	}
	return ans
}

// RootfsIDs is the number of users of a workspace with a rootfs.
const RootfsIDs = 65536

var rootfsArchs = []string{"amd64", "386", "arm64", "arm", "riscv64", "ppc64le"}

// IsolationProxy contains the hosts reachable with the network proxy, as
// host[:port] or *.domain[:port]. Without a port 80 and 443 are admitted.
type IsolationProxy struct {
	Allow []string `mapstructure:"allow" yaml:"allow,omitempty"`
	// AllowPrivate are the hosts that can have a private address.
	AllowPrivate []string `mapstructure:"allow_private" yaml:"allow_private,omitempty"`
}

// UpstreamProxy is the proxy of the network of the machine, for the hosts that the
// profiles permit with allow.
type UpstreamProxy struct {
	Upstream string `mapstructure:"upstream" yaml:"upstream"` // http://host:port, empty for direct connections.
	// CredentialsFile contains user:password, only for the basic authentication.
	CredentialsFile string `mapstructure:"credentials_file" yaml:"credentials_file"`
	// NoProxy are the destinations with a direct connection, if permitted by the
	// profile: host[:port], *.domain[:port] or a network.
	NoProxy []string `mapstructure:"no_proxy" yaml:"no_proxy"`
}

// Address returns host:port of the upstream proxy.
func (u *UpstreamProxy) Address() (string, error) {
	x, err := url.Parse(u.Upstream)
	if err != nil || x.Scheme != "http" || x.Hostname() == "" || x.Port() == "" || x.User != nil ||
		x.Path != "" && x.Path != "/" || x.RawQuery != "" || x.Fragment != "" {
		return "", errors.New("use http://<host>:<port>, with the credentials on credentials_file") // It could contain a password.
	}
	return x.Host, nil
}

func (u *UpstreamProxy) validate(bad func(string, ...interface{})) {
	if u.Upstream == "" {
		if u.CredentialsFile != "" || len(u.NoProxy) > 0 {
			bad("isolation_proxy: upstream is mandatory")
		}
		return
	}
	if _, err := u.Address(); err != nil {
		bad("isolation_proxy.upstream: %w", err)
	}
	if f := u.CredentialsFile; f != "" && (!filepath.IsAbs(f) || filepath.Clean(f) != f) {
		bad("isolation_proxy.credentials_file: the path %q must be absolute and normalized", f)
	}
	for _, s := range u.NoProxy {
		if _, err := ParseDirectRule(s); err != nil {
			bad("isolation_proxy.no_proxy: %w", err)
		}
	}
}

// DirectRule is a destination of no_proxy. Without a port it's for all of them.
type DirectRule struct {
	host HostRule
	net  netip.Prefix
}

// ParseDirectRule parses host[:port], *.domain[:port] or the CIDR of a network.
func ParseDirectRule(s string) (r DirectRule, err error) {
	if strings.Contains(s, "/") {
		if r.net, err = netip.ParsePrefix(s); err != nil || r.net != r.net.Masked() {
			return r, fmt.Errorf("invalid network %q", s)
		}
		return r, nil
	}
	r.host, err = ParseHostRule(s)
	return r, err
}

// Match verifies a destination, with the host in lowercase. The names aren't
// resolved: a network is only for the requests with an address.
func (r DirectRule) Match(host, port string) bool {
	if r.net.IsValid() {
		a, err := netip.ParseAddr(host)
		return err == nil && r.net.Contains(a.Unmap())
	}
	return (r.host.port == "" || r.host.port == port) && r.host.matchHost(host)
}

// IsolationLimits are the limits of a workspace, sum of its executions.
type IsolationLimits struct {
	Memory    ByteSize `mapstructure:"memory" yaml:"memory,omitempty"`
	CPUMillis uint32   `mapstructure:"cpu_millis" yaml:"cpu_millis,omitempty"`
	Pids      uint32   `mapstructure:"pids" yaml:"pids,omitempty"`
}

func (p *IsolationProfile) setDefaults() {
	if p.Mode == "" {
		p.Mode = IsolationWorkspace
	}
	if p.Network == "" {
		p.Network = "none"
		if p.Mode == IsolationNone {
			p.Network = "host"
		}
	}
}

// HostRule is a host, or the subdomains of a domain, with an optional port.
type HostRule struct {
	host, port string
	sub        bool
}

var hostName = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$`)

// ValidHost returns true for a name or an address, in lowercase.
func ValidHost(s string) bool { return net.ParseIP(s) != nil || hostName.MatchString(s) }

// ParseHostRule parses host[:port] or *.domain[:port].
func ParseHostRule(s string) (HostRule, error) {
	r := HostRule{host: strings.ToLower(s)}
	if h, p, err := net.SplitHostPort(r.host); err == nil {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return r, fmt.Errorf("invalid host %q", s)
		}
		r.host, r.port = h, p
	}
	r.host, r.sub = strings.CutPrefix(r.host, "*.")
	if !ValidHost(r.host) || r.sub && !strings.Contains(r.host, ".") {
		return r, fmt.Errorf("invalid host %q: use host[:port] or *.domain[:port]", s)
	}
	return r, nil
}

// Match verifies a destination, with the host in lowercase.
func (r HostRule) Match(host, port string) bool {
	if r.port != "" && r.port != port || r.port == "" && port != "443" && port != "80" {
		return false
	}
	return r.matchHost(host)
}

func (r HostRule) matchHost(host string) bool {
	if r.sub {
		return strings.HasSuffix(host, "."+r.host)
	}
	return host == r.host
}

// Paths replaced inside of the isolation.
var isolationPaths = []string{"/proc", "/sys", "/dev", "/tmp", "/var/tmp", "/workspace", "/home/pawaanpu",
	"/run/secrets", "/run/pawaanpu", ConfDir}

func within(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// CheckProfile validates a profile.
func (c *Config) CheckProfile(name string, p *IsolationProfile) error {
	var errs []error
	c.validateIsolationProfile("isolation profile "+name, name, p, func(format string, a ...interface{}) {
		errs = append(errs, fmt.Errorf(format, a...))
	})
	return errors.Join(errs...)
}

func (c *Config) validateIsolationProfile(label, name string, p *IsolationProfile, bad func(string, ...interface{})) {
	key := func(format string, a ...interface{}) {
		if strings.HasSuffix(label, ProfileExt) { // A file.
			format = ": " + strings.TrimLeft(format, ".: ")
		}
		bad("%s"+format, append([]interface{}{label}, a...)...)
	}
	if p == nil {
		key(": empty profile")
		return
	}
	if !policyName.MatchString(name) || len(name) > 64 {
		key(": invalid name")
	}
	if p.Mode != IsolationNone && p.Mode != IsolationWorkspace {
		key(".mode: invalid value %q: use %s or %s", p.Mode, IsolationNone, IsolationWorkspace)
	}
	netns, isNetns := strings.CutPrefix(p.Network, "netns:")
	switch {
	case isNetns && (!socketName.MatchString(netns) || netns == "." || netns == ".."):
		key(".network: invalid name %q", netns)
	case !isNetns && p.Network != "none" && p.Network != "proxy" && p.Network != "host":
		key(".network: invalid value %q: use none, proxy, host or netns:<name>", p.Network)
	}
	hosts := append(append([]string{}, p.Proxy.Allow...), p.Proxy.AllowPrivate...)
	if (p.Network == "proxy") != (len(hosts) > 0) {
		key(".proxy: the hosts are mandatory with the network proxy and not used by the others")
	}
	for _, h := range hosts {
		if _, err := ParseHostRule(h); err != nil {
			key(".proxy: %w", err)
		}
	}
	paths := append(append([]string{}, p.ReadOnly...), p.Writable...)
	if p.Rootfs != "" {
		if !filepath.IsAbs(p.Rootfs) || filepath.Clean(p.Rootfs) != p.Rootfs || p.Rootfs == "/" {
			key(".rootfs: the path %q must be absolute, normalized and not /", p.Rootfs)
		}
	} else if p.Root || p.Arch != "" {
		key(": root and arch require a rootfs")
	}
	if p.Arch != "" && !slices.Contains(rootfsArchs, p.Arch) {
		key(".arch: invalid value %q: use one of %s", p.Arch, strings.Join(rootfsArchs, ", "))
	}
	if p.Mode == IsolationNone && (p.Network != "host" || len(paths) > 0 || p.Rootfs != "") {
		key(": with the mode none only the limits are available")
	}
	for _, d := range paths {
		if !filepath.IsAbs(d) || filepath.Clean(d) != d || d == "/" {
			key(": invalid path %q", d)
			continue
		}
		reserved := append([]string{c.Agent.StateDir, c.Agent.RuntimeDir}, isolationPaths...)
		if c.IsolationProfilesDir != "" {
			reserved = append(reserved, c.IsolationProfilesDir)
		}
		for _, r := range reserved {
			if r = filepath.Clean(r); within(d, r) || within(r, d) {
				key(": the path %s contains or is under %s", d, r)
			}
		}
	}
	l := p.Limits
	if l != (IsolationLimits{}) && c.Execution.CgroupParent == "" {
		key(".limits: execution.cgroup_parent is mandatory")
	}
	if l.Pids > 0 && l.Pids < 32 {
		key(".limits.pids must be at least 32")
	}
	if p.Mode == IsolationNone && l == (IsolationLimits{}) {
		key(": no limits defined")
	}
}

// MaxIsolationRevisions is the max number of the previous rootfs of a profile.
const MaxIsolationRevisions = 1000

func (c *Config) validateIsolation(bad func(string, ...interface{})) {
	for name, p := range c.IsolationProfiles {
		c.validateIsolationProfile("isolation_profiles."+name, name, p, bad)
	}
	if c.IsolationRevisions < 0 || c.IsolationRevisions > MaxIsolationRevisions {
		bad("isolation_revisions: %d isn't between 0 and %d", c.IsolationRevisions, MaxIsolationRevisions)
	}
	c.IsolationProxy.validate(bad)
	c.files = nil
	if d := c.IsolationProfilesDir; d == "" {
		if c.IsolationManagement {
			bad("isolation_management: isolation_profiles_dir is mandatory")
		}
	} else if !filepath.IsAbs(d) || filepath.Clean(d) != d || d == "/" {
		bad("isolation_profiles_dir: the path %q must be absolute, normalized and not /", d)
	} else {
		files, invalid, err := c.ReadProfiles()
		if err != nil {
			bad("isolation_profiles_dir: %w", err)
		}
		for _, err := range invalid {
			bad("%w", err)
		}
		c.files = files
	}
	if u := c.Execution; u.IsolationUIDStart < 1000 || u.IsolationUIDCount < 1 || u.IsolationRootfsMax < 1 ||
		uint64(u.IsolationUIDStart)+uint64(u.IsolationUIDCount)+uint64(u.IsolationRootfsMax)*RootfsIDs > 1<<31 {
		bad("execution.isolation_uid_start, isolation_uid_count and isolation_rootfs_max: invalid range")
	}
}
