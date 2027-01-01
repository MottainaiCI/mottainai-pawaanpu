/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package config contains the configuration of the daemon.
package config

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/permission"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

const (
	EnvPrefix       = "MOTTAINAI_PAWAANPU"
	ConfDir         = "/etc/mottainai-pawaanpu"
	DefaultConfFile = ConfDir + "/config.yml"
)

type Config struct {
	Viper *viper.Viper `mapstructure:"-" yaml:"-"`

	Agent       AgentConfig            `mapstructure:"agent" yaml:"agent"`
	Transports  TransportsConfig       `mapstructure:"transports" yaml:"transports"`
	Listeners   []ListenerConfig       `mapstructure:"listeners" yaml:"listeners"`
	TLSProfiles map[string]*TLSProfile `mapstructure:"tls_profiles" yaml:"tls_profiles"`
	Sessions    SessionsConfig         `mapstructure:"sessions" yaml:"sessions"`
	Planes      PlanesConfig           `mapstructure:"planes" yaml:"planes"`
	Transfers   TransfersConfig        `mapstructure:"transfers" yaml:"transfers"`
	Logging     LoggingConfig          `mapstructure:"logging" yaml:"logging"`
	Execution   ExecutionConfig        `mapstructure:"execution" yaml:"execution"`
	Workspaces  WorkspacesConfig       `mapstructure:"workspaces" yaml:"workspaces"`
	Limits      LimitsConfig           `mapstructure:"limits" yaml:"limits"`
	Secrets     SecretsConfig          `mapstructure:"secrets" yaml:"secrets"`
	Metrics     MetricsConfig          `mapstructure:"metrics" yaml:"metrics"`
	Tracing     TracingConfig          `mapstructure:"tracing" yaml:"tracing"`
	// Policies contains the operations permitted to the clients. A client
	// without a policy can use all the operations.
	Policies map[string]*PolicyConfig `mapstructure:"policies" yaml:"policies"`
	// IsolationProfiles are assigned to the clients like the policies.
	IsolationProfiles map[string]*IsolationProfile `mapstructure:"isolation_profiles" yaml:"isolation_profiles"`
	// IsolationProfilesDir contains other profiles, as <name>.yml. They have
	// the priority on those of the configuration.
	IsolationProfilesDir string `mapstructure:"isolation_profiles_dir" yaml:"isolation_profiles_dir"`
	// IsolationManagement permits to modify the profiles with the API.
	IsolationManagement bool `mapstructure:"isolation_management" yaml:"isolation_management"`
	// IsolationRevisions is the number of the previous rootfs maintained for
	// every profile, in addition to that in use.
	IsolationRevisions int `mapstructure:"isolation_revisions" yaml:"isolation_revisions"`

	// IsolationProxy is the way out of the profiles with the network proxy.
	IsolationProxy UpstreamProxy `mapstructure:"isolation_proxy" yaml:"isolation_proxy"`

	// Hooks are the scripts of the start and of the stop.
	Hooks HooksConfig `mapstructure:"hooks" yaml:"hooks"`

	// File is the absolute path of the configuration, empty without a file.
	File string `mapstructure:"-" yaml:"-"`

	files map[string]*ProfileFile // Read by Validate.
}

// MetricsConfig is the exporter for Prometheus.
type MetricsConfig struct {
	Enabled bool   `mapstructure:"enabled" yaml:"enabled"`
	Address string `mapstructure:"address" yaml:"address"`
	// TLSProfile is mandatory if the address isn't local.
	TLSProfile string `mapstructure:"tls_profile" yaml:"tls_profile"`
}

// TracingConfig is the exporter of the traces (OTLP over gRPC).
type TracingConfig struct {
	Endpoint    string  `mapstructure:"endpoint" yaml:"endpoint"` // host:port, empty: disabled.
	Insecure    bool    `mapstructure:"insecure" yaml:"insecure"`
	SampleRatio float64 `mapstructure:"sample_ratio" yaml:"sample_ratio"`
}

// PolicyConfig is a list of permissions (i.e. execution.start, filesystem.*).
// What isn't allowed is denied, and deny has the priority.
type PolicyConfig struct {
	Allow []string `mapstructure:"allow" yaml:"allow"`
	Deny  []string `mapstructure:"deny" yaml:"deny"`
	// Limits, optional, of every client of the policy.
	Limits *PolicyLimits `mapstructure:"limits" yaml:"limits,omitempty"`
}

// Permissions returns the permissions of a policy, all with an empty name.
func (c *Config) Permissions(name string) (*permission.Set, error) {
	if name == "" {
		return permission.Full(), nil
	}
	p := c.Policies[name]
	if p == nil {
		return nil, fmt.Errorf("the policy %q is not defined", name)
	}
	return permission.New(p.Allow, p.Deny)
}

type AgentConfig struct {
	Name       string `mapstructure:"name" yaml:"name"`
	StateDir   string `mapstructure:"state_dir" yaml:"state_dir"`
	RuntimeDir string `mapstructure:"runtime_dir" yaml:"runtime_dir"`
	// ListenerRecovery defines what to do if a listener fails at runtime:
	// restart (retry with a backoff) or exit (stop the daemon).
	ListenerRecovery string        `mapstructure:"listener_recovery" yaml:"listener_recovery"`
	ShutdownTimeout  time.Duration `mapstructure:"shutdown_timeout" yaml:"shutdown_timeout"`
}

type TransportsConfig struct {
	Vsock VsockConfig `mapstructure:"vsock" yaml:"vsock"`
	TCP   TCPConfig   `mapstructure:"tcp" yaml:"tcp"`
	Unix  UnixConfig  `mapstructure:"unix" yaml:"unix"`
}

type PlanePorts struct {
	Control uint32 `mapstructure:"control" yaml:"control"`
	Data    uint32 `mapstructure:"data" yaml:"data"`
	Events  uint32 `mapstructure:"events" yaml:"events"`
}

// AccessConfig is the authorization policy of a transport. The identities
// are the common names of the certificates or the uids (unix socket).
type AccessConfig struct {
	// Allowed clients. With the TLS transports an empty list admits every
	// certificate signed by the client CA; with the unix socket only root
	// and the user of the daemon.
	Allowed        []string `mapstructure:"allowed" yaml:"allowed"`
	Admins         []string `mapstructure:"admins" yaml:"admins"`
	MaxConnections int      `mapstructure:"max_connections" yaml:"max_connections"` // For every plane.
	// Policy of the clients without a specific one. Empty: all the operations.
	Policy string `mapstructure:"policy" yaml:"policy"`
	// DelegatedPolicy is the policy of the identities certified by
	// tls_profiles.<name>.delegation_ca.
	DelegatedPolicy string `mapstructure:"delegated_policy" yaml:"delegated_policy"`
	// Isolation is the profile of the workspaces created by the clients
	// without a specific one. Empty: no isolation.
	Isolation string `mapstructure:"isolation" yaml:"isolation"`
	// DelegatedIsolation is the profile of the delegated identities, default
	// Isolation.
	DelegatedIsolation string `mapstructure:"delegated_isolation" yaml:"delegated_isolation"`
	// IsolationAllowed are the other profiles that the clients can select.
	IsolationAllowed []string `mapstructure:"isolation_allowed" yaml:"isolation_allowed"`
	// Identities assigns a policy to a client. It's a list because the names
	// could contain dots and uppercase letters.
	Identities []IdentityPolicy `mapstructure:"identities" yaml:"identities"`
}

// IdentityPolicy is the policy and the isolation of a client. An empty value is
// that of the listener.
type IdentityPolicy struct {
	Name      string `mapstructure:"name" yaml:"name"`
	Policy    string `mapstructure:"policy" yaml:"policy"`
	Isolation string `mapstructure:"isolation" yaml:"isolation,omitempty"`
	// IsolationAllowed replaces the list of the listener. Without it, or with null,
	// the list is that of the listener; an empty one doesn't permit other profiles.
	IsolationAllowed *[]string `mapstructure:"isolation_allowed" yaml:"isolation_allowed,omitempty"`
}

type VsockConfig struct {
	Enabled    bool         `mapstructure:"enabled" yaml:"enabled"`
	Ports      PlanePorts   `mapstructure:"ports" yaml:"ports"`
	TLSProfile string       `mapstructure:"tls_profile" yaml:"tls_profile"`
	Access     AccessConfig `mapstructure:"access" yaml:"access"`
}

type TCPConfig struct {
	Enabled     bool         `mapstructure:"enabled" yaml:"enabled"`
	BindAddress string       `mapstructure:"bind_address" yaml:"bind_address"`
	Ports       PlanePorts   `mapstructure:"ports" yaml:"ports"`
	TLSProfile  string       `mapstructure:"tls_profile" yaml:"tls_profile"`
	Access      AccessConfig `mapstructure:"access" yaml:"access"`
}

type UnixSockets struct {
	Control string `mapstructure:"control" yaml:"control"`
	Data    string `mapstructure:"data" yaml:"data"`
	Events  string `mapstructure:"events" yaml:"events"`
}

type UnixConfig struct {
	Enabled   bool        `mapstructure:"enabled" yaml:"enabled"`
	Directory string      `mapstructure:"directory" yaml:"directory"`
	Sockets   UnixSockets `mapstructure:"sockets" yaml:"sockets"`
	Mode      string      `mapstructure:"mode" yaml:"mode"`
	Owner     string      `mapstructure:"owner" yaml:"owner"` // user[:group]
	// TLSProfile, optional, replaces the credentials of the process with the
	// mutual TLS. It's for the sockets reached through a forwarder.
	TLSProfile string       `mapstructure:"tls_profile" yaml:"tls_profile"`
	Access     AccessConfig `mapstructure:"access" yaml:"access"`
}

// TLSProfile is the TLS configuration of a transport. The mutual
// authentication is mandatory: the certificate is the identity of the client.
type TLSProfile struct {
	MutualAuth bool   `mapstructure:"mutual_auth" yaml:"mutual_auth"`
	Cert       string `mapstructure:"cert" yaml:"cert"`
	Key        string `mapstructure:"key" yaml:"key"`
	ClientCA   string `mapstructure:"client_ca" yaml:"client_ca"`
	// DelegationCA, optional, signs the certificates that a gateway creates
	// for its users. They are never administrators, and their identity is
	// delegated:<common name>, different from that of a direct client.
	DelegationCA string `mapstructure:"delegation_ca" yaml:"delegation_ca"`
}

type SessionsConfig struct {
	DefaultTTL       time.Duration `mapstructure:"default_ttl" yaml:"default_ttl"`
	AuthorizationTTL time.Duration `mapstructure:"authorization_ttl" yaml:"authorization_ttl"`
	MaxSessions      int           `mapstructure:"max_sessions" yaml:"max_sessions"`
}

type PlanesConfig struct {
	Control ControlPlaneConfig `mapstructure:"control" yaml:"control"`
	Data    DataPlaneConfig    `mapstructure:"data" yaml:"data"`
	Events  EventsPlaneConfig  `mapstructure:"events" yaml:"events"`
}

type ControlPlaneConfig struct {
	MaxConcurrentRequests int `mapstructure:"max_concurrent_requests" yaml:"max_concurrent_requests"`
	// ReservedRequests is the additional capacity available only for the
	// cancellation and health operations.
	ReservedRequests int           `mapstructure:"reserved_requests" yaml:"reserved_requests"`
	MaxWaiters       int           `mapstructure:"max_waiters" yaml:"max_waiters"`
	MaxWait          time.Duration `mapstructure:"max_wait" yaml:"max_wait"`
	MaxRequestSize   ByteSize      `mapstructure:"max_request_size" yaml:"max_request_size"`
	DefaultTimeout   time.Duration `mapstructure:"default_timeout" yaml:"default_timeout"`
}

type DataPlaneConfig struct {
	MaxConcurrentTransfers int           `mapstructure:"max_concurrent_transfers" yaml:"max_concurrent_transfers"`
	ChunkSize              ByteSize      `mapstructure:"chunk_size" yaml:"chunk_size"`
	MaxBufferPerTransfer   ByteSize      `mapstructure:"max_buffer_per_transfer" yaml:"max_buffer_per_transfer"`
	BandwidthLimit         ByteSize      `mapstructure:"bandwidth_limit" yaml:"bandwidth_limit"` // Bytes/s, 0: unlimited.
	IdleTimeout            time.Duration `mapstructure:"idle_timeout" yaml:"idle_timeout"`
	MaxDuration            time.Duration `mapstructure:"max_duration" yaml:"max_duration"`
	Compression            string        `mapstructure:"compression" yaml:"compression"`
	ArchiveBackend         string        `mapstructure:"archive_backend" yaml:"archive_backend"`
}

type EventsPlaneConfig struct {
	MaxSubscribers      int           `mapstructure:"max_subscribers" yaml:"max_subscribers"`
	MaxTerminalSessions int           `mapstructure:"max_terminal_sessions" yaml:"max_terminal_sessions"`
	QueueSize           int           `mapstructure:"queue_size" yaml:"queue_size"`
	ReplayEnabled       bool          `mapstructure:"replay_enabled" yaml:"replay_enabled"`
	HeartbeatInterval   time.Duration `mapstructure:"heartbeat_interval" yaml:"heartbeat_interval"`
	LogBandwidthLimit   ByteSize      `mapstructure:"log_bandwidth_limit" yaml:"log_bandwidth_limit"` // Bytes/s, 0: unlimited.
	// SlowConsumer defines what to do with the subscribers that lose
	// events: gap (report the gap) or disconnect.
	SlowConsumer string `mapstructure:"slow_consumer" yaml:"slow_consumer"`
}

// TransfersConfig contains the limits of the archives.
type TransfersConfig struct {
	MaxCompressedSize ByteSize      `mapstructure:"max_compressed_size" yaml:"max_compressed_size"`
	MaxExtractedSize  ByteSize      `mapstructure:"max_extracted_size" yaml:"max_extracted_size"`
	MaxFileSize       ByteSize      `mapstructure:"max_file_size" yaml:"max_file_size"`
	MaxEntries        int           `mapstructure:"max_entries" yaml:"max_entries"`
	MaxStagingSize    ByteSize      `mapstructure:"max_staging_size" yaml:"max_staging_size"` // All the transfers.
	Retention         time.Duration `mapstructure:"retention" yaml:"retention"`               // Status of the finished transfers.
}

type LoggingConfig struct {
	Level     string             `mapstructure:"level" yaml:"level"`
	Format    string             `mapstructure:"format" yaml:"format"`
	File      string             `mapstructure:"file" yaml:"file"`   // File of the logs, empty: standard output.
	Audit     string             `mapstructure:"audit" yaml:"audit"` // File of the audit log, empty: disabled.
	Execution ExecutionLogConfig `mapstructure:"execution" yaml:"execution"`
}

type ExecutionLogConfig struct {
	Retention           time.Duration `mapstructure:"retention" yaml:"retention"`
	MaxSizePerExecution ByteSize      `mapstructure:"max_size_per_execution" yaml:"max_size_per_execution"`
	MaxTotalSize        ByteSize      `mapstructure:"max_total_size" yaml:"max_total_size"`
	// SpoolToDisk stores the logs under state_dir, otherwise under
	// runtime_dir (normally a tmpfs).
	SpoolToDisk bool   `mapstructure:"spool_to_disk" yaml:"spool_to_disk"`
	LimitPolicy string `mapstructure:"limit_policy" yaml:"limit_policy"` // drop_oldest, drop_newest or terminate
}

type ExecutionConfig struct {
	MaxConcurrent int  `mapstructure:"max_concurrent" yaml:"max_concurrent"`
	AllowRoot     bool `mapstructure:"allow_root" yaml:"allow_root"`
	// User (user[:group], also numeric) of the processes. It's used only if
	// the daemon is executed by root.
	User           string        `mapstructure:"user" yaml:"user"`
	GracePeriod    time.Duration `mapstructure:"grace_period" yaml:"grace_period"`
	MaxDuration    time.Duration `mapstructure:"max_duration" yaml:"max_duration"` // 0: unlimited.
	OnSessionEnd   string        `mapstructure:"on_session_end" yaml:"on_session_end"`
	Path           string        `mapstructure:"path" yaml:"path"`
	CgroupParent   string        `mapstructure:"cgroup_parent" yaml:"cgroup_parent"` // Empty: disabled.
	MemoryLimit    ByteSize      `mapstructure:"memory_limit" yaml:"memory_limit"`
	CPULimitMillis uint32        `mapstructure:"cpu_limit_millis" yaml:"cpu_limit_millis"`
	PidsLimit      uint32        `mapstructure:"pids_limit" yaml:"pids_limit"`
	// Range of the users of the isolated workspaces: one for each.
	IsolationUIDStart uint32 `mapstructure:"isolation_uid_start" yaml:"isolation_uid_start"`
	IsolationUIDCount uint32 `mapstructure:"isolation_uid_count" yaml:"isolation_uid_count"`
	// Workspaces with a rootfs: each one has 65536 users, after the others.
	IsolationRootfsMax uint32 `mapstructure:"isolation_rootfs_max" yaml:"isolation_rootfs_max"`
}

type SecretsConfig struct {
	Backend    string        `mapstructure:"backend" yaml:"backend"`
	DefaultTTL time.Duration `mapstructure:"default_ttl" yaml:"default_ttl"`
	// MaxTTL refuses the secrets with a longer duration, 0: unlimited.
	MaxTTL        time.Duration `mapstructure:"max_ttl" yaml:"max_ttl"`
	MaxSize       ByteSize      `mapstructure:"max_size" yaml:"max_size"`
	MaxSecrets    int           `mapstructure:"max_secrets" yaml:"max_secrets"`
	CleanupOnExit bool          `mapstructure:"cleanup_on_exit" yaml:"cleanup_on_exit"`
}

// New creates the configuration with the default values and the environment
// variables (MOTTAINAI_PAWAANPU_AGENT__NAME for agent.name).
func New(v *viper.Viper) *Config {
	if v == nil {
		v = viper.New()
	}
	v.SetEnvPrefix(EnvPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "__"))
	v.AutomaticEnv()
	setDefaults(v)
	return &Config{Viper: v}
}

func setDefaults(v *viper.Viper) {
	for k, d := range map[string]interface{}{
		"agent.name":              "mottainai-pawaanpu",
		"agent.state_dir":         "/var/lib/mottainai-pawaanpu",
		"agent.runtime_dir":       "/run/mottainai-pawaanpu",
		"agent.listener_recovery": "restart",
		"agent.shutdown_timeout":  "20s",
		"hooks.timeout":           "1m",

		"transports.vsock.enabled":                true,
		"transports.vsock.ports.control":          5000,
		"transports.vsock.ports.data":             5001,
		"transports.vsock.ports.events":           5002,
		"transports.vsock.tls_profile":            "default-mtls",
		"transports.vsock.access.allowed":         []string{},
		"transports.vsock.access.admins":          []string{},
		"transports.vsock.access.max_connections": 64,

		"transports.tcp.enabled":                false,
		"transports.tcp.bind_address":           "0.0.0.0",
		"transports.tcp.ports.control":          8443,
		"transports.tcp.ports.data":             8444,
		"transports.tcp.ports.events":           8445,
		"transports.tcp.tls_profile":            "default-mtls",
		"transports.tcp.access.allowed":         []string{},
		"transports.tcp.access.admins":          []string{},
		"transports.tcp.access.max_connections": 64,

		"transports.unix.enabled":                true,
		"transports.unix.directory":              "",
		"transports.unix.sockets.control":        "control.sock",
		"transports.unix.sockets.data":           "data.sock",
		"transports.unix.sockets.events":         "events.sock",
		"transports.unix.mode":                   "0660",
		"transports.unix.owner":                  "",
		"transports.unix.tls_profile":            "",
		"transports.unix.access.allowed":         []string{},
		"transports.unix.access.admins":          []string{"0"},
		"transports.unix.access.max_connections": 64,

		"tls_profiles.default-mtls.mutual_auth":   true,
		"tls_profiles.default-mtls.cert":          "/etc/mottainai-pawaanpu/tls/server.crt",
		"tls_profiles.default-mtls.key":           "/etc/mottainai-pawaanpu/tls/server.key",
		"tls_profiles.default-mtls.client_ca":     "/etc/mottainai-pawaanpu/tls/ca.crt",
		"tls_profiles.default-mtls.delegation_ca": "",

		"limits.per_identity.max_sessions":        0,
		"limits.per_identity.max_executions":      0,
		"limits.per_identity.max_transfers":       0,
		"limits.per_identity.max_workspaces":      0,
		"limits.per_identity.max_secrets":         0,
		"limits.per_connection.handshake_timeout": "20s",
		"limits.per_connection.idle_timeout":      "0s",
		"workspaces.max_workspaces":               0,

		"sessions.default_ttl":       "1h",
		"sessions.authorization_ttl": "5m",
		"sessions.max_sessions":      32,

		"planes.control.max_concurrent_requests": 64,
		"planes.control.reserved_requests":       16,
		"planes.control.max_waiters":             256,
		"planes.control.max_wait":                "10m",
		"planes.control.max_request_size":        "4MiB",
		"planes.control.default_timeout":         "30s",

		"planes.data.max_concurrent_transfers": 4,
		"planes.data.chunk_size":               "256KiB",
		"planes.data.max_buffer_per_transfer":  "4MiB",
		"planes.data.bandwidth_limit":          0,
		"planes.data.idle_timeout":             "5m",
		"planes.data.max_duration":             "6h",
		"planes.data.compression":              "zstd",
		"planes.data.archive_backend":          "tar-formers",

		"planes.events.max_subscribers":       32,
		"planes.events.max_terminal_sessions": 16,
		"planes.events.queue_size":            4096,
		"planes.events.replay_enabled":        true,
		"planes.events.heartbeat_interval":    "15s",
		"planes.events.log_bandwidth_limit":   0,
		"planes.events.slow_consumer":         "gap",

		"transfers.max_compressed_size": "8GiB",
		"transfers.max_extracted_size":  "32GiB",
		"transfers.max_file_size":       "16GiB",
		"transfers.max_entries":         1000000,
		"transfers.max_staging_size":    "64GiB",
		"transfers.retention":           "1h",

		"logging.level":   "info",
		"logging.format":  "json",
		"logging.file":    "",
		"logging.audit":   "",
		"metrics.enabled": false, "metrics.address": "127.0.0.1:9464", "metrics.tls_profile": "",
		"tracing.endpoint": "", "tracing.insecure": false, "tracing.sample_ratio": 1.0,
		"logging.execution.retention":              "24h",
		"logging.execution.max_size_per_execution": "256MiB",
		"logging.execution.max_total_size":         "4GiB",
		"logging.execution.spool_to_disk":          true,
		"logging.execution.limit_policy":           "drop_oldest",

		"execution.max_concurrent":       16,
		"execution.allow_root":           false,
		"execution.user":                 "mottainai-pawaanpu",
		"execution.grace_period":         "10s",
		"execution.max_duration":         "0s",
		"execution.on_session_end":       "terminate",
		"execution.path":                 "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"execution.cgroup_parent":        "",
		"execution.isolation_uid_start":  1900000000,
		"execution.isolation_uid_count":  65536,
		"execution.isolation_rootfs_max": 1024,
		"execution.memory_limit":         0,
		"execution.cpu_limit_millis":     0,
		"execution.pids_limit":           0,

		"secrets.backend":         "tmpfs",
		"secrets.default_ttl":     "30m",
		"secrets.max_ttl":         "0s",
		"secrets.max_size":        "1MiB",
		"secrets.max_secrets":     256,
		"secrets.cleanup_on_exit": true,
	} {
		v.SetDefault(k, d)
	}
	for _, t := range []string{"vsock", "tcp", "unix"} {
		v.SetDefault("transports."+t+".access.policy", "")
		v.SetDefault("transports."+t+".access.delegated_policy", "")
		v.SetDefault("transports."+t+".access.isolation", "")
		v.SetDefault("transports."+t+".access.delegated_isolation", "")
		v.SetDefault("transports."+t+".access.isolation_allowed", []string{})
		v.SetDefault("transports."+t+".access.identities", []IdentityPolicy{})
	}
	v.SetDefault("listeners", []ListenerConfig{})
	v.SetDefault("policies", map[string]interface{}{})
	v.SetDefault("isolation_profiles", map[string]interface{}{})
	v.SetDefault("isolation_profiles_dir", ConfDir+"/profiles")
	v.SetDefault("isolation_management", false)
	v.SetDefault("isolation_revisions", 2)
	v.SetDefault("isolation_proxy.upstream", "")
	v.SetDefault("isolation_proxy.credentials_file", "")
	v.SetDefault("isolation_proxy.no_proxy", []string{})
}

// Load reads the file (if not empty) and validates the configuration.
func (c *Config) Load(file string) error {
	if file != "" {
		c.Viper.SetConfigFile(file)
		c.Viper.SetConfigType("yml")
		if err := c.Viper.ReadInConfig(); err != nil {
			return fmt.Errorf("error on read configuration %s: %w", file, err)
		}
		var err error
		if c.File, err = filepath.Abs(file); err != nil {
			return err
		}
	}
	// UnmarshalExact: a wrong key must not be silently ignored.
	err := c.Viper.UnmarshalExact(c, viper.DecodeHook(mapstructure.ComposeDecodeHookFunc(
		mapstructure.TextUnmarshallerHookFunc(),
		mapstructure.StringToTimeDurationHookFunc(),
		mapstructure.StringToSliceHookFunc(","),
	)))
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	if c.Transports.Unix.Directory == "" {
		c.Transports.Unix.Directory = c.Agent.RuntimeDir
	}
	for _, p := range c.IsolationProfiles {
		if p != nil {
			p.setDefaults()
		}
	}
	for i := range c.Listeners {
		c.Listeners[i].setDefaults()
	}
	return c.Validate()
}

// YAML returns the configuration in use, with the profiles of the directory.
func (c *Config) YAML() ([]byte, error) {
	p := *c
	p.IsolationProfiles = c.Profiles()
	return yaml.Marshal(&p)
}

var policyName = regexp.MustCompile(`^[a-z0-9_-]+$`)

// Validate checks the values that could make the daemon insecure or not
// working.
func (c *Config) Validate() error {
	var errs []error
	bad := func(format string, a ...interface{}) { errs = append(errs, fmt.Errorf(format, a...)) }
	oneOf := func(key, value string, values ...string) {
		for _, v := range values {
			if v == value {
				return
			}
		}
		bad("invalid %s %q: use one of %s", key, value, strings.Join(values, ", "))
	}
	positive := func(key string, value int64) {
		if value <= 0 {
			bad("%s must be greater than zero", key)
		}
	}

	for k, d := range map[string]string{
		"agent.state_dir": c.Agent.StateDir, "agent.runtime_dir": c.Agent.RuntimeDir} {
		if !filepath.IsAbs(d) || filepath.Clean(d) == "/" {
			bad("%s must be an absolute path different from /", k)
		}
	}

	for name := range c.Policies {
		if !policyName.MatchString(name) {
			bad("policies: invalid name %q", name)
		}
		if _, err := c.Permissions(name); err != nil {
			bad("policies.%s: %w", name, err)
		}
	}
	c.validateLimits(bad)
	c.validateIsolation(bad)
	c.validateListeners(func(err error) { errs = append(errs, err) })

	if c.Metrics.Enabled {
		host, _, err := net.SplitHostPort(c.Metrics.Address)
		if ip := net.ParseIP(host); err != nil {
			bad("invalid metrics.address %q", c.Metrics.Address)
		} else if c.Metrics.TLSProfile != "" {
			if c.TLSProfiles[c.Metrics.TLSProfile] == nil {
				bad("metrics: the TLS profile %q is not defined", c.Metrics.TLSProfile)
			}
		} else if ip == nil || !ip.IsLoopback() {
			bad("metrics: without tls_profile the address must be a local IP")
		}
	}
	if r := c.Tracing.SampleRatio; r < 0 || r > 1 {
		bad("tracing.sample_ratio must be between 0 and 1")
	}
	for name, p := range map[string]string{"file": c.Logging.File, "audit": c.Logging.Audit} {
		if p != "" && !filepath.IsAbs(p) {
			bad("logging.%s must be an absolute path", name)
		}
	}
	if c.Logging.File != "" && c.Logging.File == c.Logging.Audit {
		bad("logging.file and logging.audit must be different files")
	}

	oneOf("agent.listener_recovery", c.Agent.ListenerRecovery, "restart", "exit")
	oneOf("planes.data.compression", c.Planes.Data.Compression, "none", "gzip", "zstd")
	oneOf("planes.data.archive_backend", c.Planes.Data.ArchiveBackend, "tar-formers")
	oneOf("planes.events.slow_consumer", c.Planes.Events.SlowConsumer, "gap", "disconnect")
	oneOf("logging.level", c.Logging.Level, "debug", "info", "warn", "error")
	oneOf("logging.format", c.Logging.Format, "json", "text")
	oneOf("logging.execution.limit_policy", c.Logging.Execution.LimitPolicy, "drop_oldest", "drop_newest", "terminate")
	oneOf("execution.on_session_end", c.Execution.OnSessionEnd, "terminate", "keep")
	oneOf("secrets.backend", c.Secrets.Backend, "tmpfs")

	for k, n := range map[string]int64{
		"agent.shutdown_timeout":                 int64(c.Agent.ShutdownTimeout),
		"sessions.default_ttl":                   int64(c.Sessions.DefaultTTL),
		"sessions.authorization_ttl":             int64(c.Sessions.AuthorizationTTL),
		"sessions.max_sessions":                  int64(c.Sessions.MaxSessions),
		"planes.control.max_concurrent_requests": int64(c.Planes.Control.MaxConcurrentRequests),
		"planes.control.reserved_requests":       int64(c.Planes.Control.ReservedRequests),
		"planes.control.max_waiters":             int64(c.Planes.Control.MaxWaiters),
		"planes.control.max_wait":                int64(c.Planes.Control.MaxWait),
		"planes.control.max_request_size":        int64(c.Planes.Control.MaxRequestSize),
		"planes.control.default_timeout":         int64(c.Planes.Control.DefaultTimeout),
		"planes.data.max_concurrent_transfers":   int64(c.Planes.Data.MaxConcurrentTransfers),
		"planes.data.idle_timeout":               int64(c.Planes.Data.IdleTimeout),
		"planes.data.max_duration":               int64(c.Planes.Data.MaxDuration),
		"planes.events.max_subscribers":          int64(c.Planes.Events.MaxSubscribers),
		"planes.events.max_terminal_sessions":    int64(c.Planes.Events.MaxTerminalSessions),
		"planes.events.heartbeat_interval":       int64(c.Planes.Events.HeartbeatInterval),
		"transfers.max_compressed_size":          int64(c.Transfers.MaxCompressedSize),
		"transfers.max_extracted_size":           int64(c.Transfers.MaxExtractedSize),
		"transfers.max_file_size":                int64(c.Transfers.MaxFileSize),
		"transfers.max_entries":                  int64(c.Transfers.MaxEntries),
		"transfers.max_staging_size":             int64(c.Transfers.MaxStagingSize),
		"transfers.retention":                    int64(c.Transfers.Retention),
		"logging.execution.retention":            int64(c.Logging.Execution.Retention),
		"logging.execution.max_total_size":       int64(c.Logging.Execution.MaxTotalSize),
		"execution.max_concurrent":               int64(c.Execution.MaxConcurrent),
		"execution.grace_period":                 int64(c.Execution.GracePeriod),
		"secrets.default_ttl":                    int64(c.Secrets.DefaultTTL),
		"secrets.max_size":                       int64(c.Secrets.MaxSize),
		"secrets.max_secrets":                    int64(c.Secrets.MaxSecrets),
	} {
		positive(k, n)
	}
	d := c.Planes.Data
	if d.ChunkSize < 4<<10 || d.ChunkSize > 4<<20 {
		bad("planes.data.chunk_size must be between 4KiB and 4MiB")
	}
	if d.MaxBufferPerTransfer < d.ChunkSize || d.MaxBufferPerTransfer > 1<<30 {
		bad("planes.data.max_buffer_per_transfer must be between chunk_size and 1GiB")
	}
	if d.BandwidthLimit != 0 && d.BandwidthLimit < 1<<10 {
		bad("planes.data.bandwidth_limit must be 0 or at least 1KiB")
	}
	if n := c.Planes.Events.LogBandwidthLimit; n != 0 && n < 64<<10 {
		bad("planes.events.log_bandwidth_limit must be 0 or at least 64KiB")
	}
	if c.Planes.Events.QueueSize < 16 {
		bad("planes.events.queue_size must be at least 16")
	}
	if c.Logging.Execution.MaxSizePerExecution < 64<<10 {
		bad("logging.execution.max_size_per_execution must be at least 64KiB")
	}
	if p := c.Execution.CgroupParent; p != "" && !strings.HasPrefix(filepath.Clean(p), "/sys/fs/cgroup/") {
		bad("execution.cgroup_parent must be under /sys/fs/cgroup")
	}
	c.Hooks.validate(bad)
	return errors.Join(errs...)
}
