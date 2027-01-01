/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package config

import "time"

// LimitsConfig contains the limits of every client, in addition to those of the
// whole runtime: one client can't use all the resources of the others.
type LimitsConfig struct {
	PerIdentity   IdentityLimits   `mapstructure:"per_identity" yaml:"per_identity"`
	PerConnection ConnectionLimits `mapstructure:"per_connection" yaml:"per_connection"`
}

// IdentityLimits are the max resources of an identity, 0 without limits.
type IdentityLimits struct {
	MaxSessions   int `mapstructure:"max_sessions" yaml:"max_sessions"`
	MaxExecutions int `mapstructure:"max_executions" yaml:"max_executions"` // Running.
	MaxTransfers  int `mapstructure:"max_transfers" yaml:"max_transfers"`   // Prepared or in progress.
	MaxWorkspaces int `mapstructure:"max_workspaces" yaml:"max_workspaces"`
	MaxSecrets    int `mapstructure:"max_secrets" yaml:"max_secrets"` // Active.
}

// PolicyLimits replaces, for the clients of a policy, only the limits defined.
type PolicyLimits struct {
	MaxSessions   *int `mapstructure:"max_sessions" yaml:"max_sessions,omitempty"`
	MaxExecutions *int `mapstructure:"max_executions" yaml:"max_executions,omitempty"`
	MaxTransfers  *int `mapstructure:"max_transfers" yaml:"max_transfers,omitempty"`
	MaxWorkspaces *int `mapstructure:"max_workspaces" yaml:"max_workspaces,omitempty"`
	MaxSecrets    *int `mapstructure:"max_secrets" yaml:"max_secrets,omitempty"`
}

// ConnectionLimits are the limits of the connections of all the listeners.
type ConnectionLimits struct {
	// HandshakeTimeout is the max time for the handshake of TLS and HTTP/2.
	HandshakeTimeout time.Duration `mapstructure:"handshake_timeout" yaml:"handshake_timeout"`
	// IdleTimeout closes the connections without requests, 0: disabled. The
	// clients connect again with the next request.
	IdleTimeout time.Duration `mapstructure:"idle_timeout" yaml:"idle_timeout"`
}

// WorkspacesConfig contains the limits of the workspaces of all the clients.
type WorkspacesConfig struct {
	MaxWorkspaces int `mapstructure:"max_workspaces" yaml:"max_workspaces"` // 0: unlimited.
}

// IdentityLimits returns the limits of the clients with a policy, that could be
// empty.
func (c *Config) IdentityLimits(policy string) IdentityLimits {
	ans := c.Limits.PerIdentity
	p := c.Policies[policy]
	if p == nil || p.Limits == nil {
		return ans
	}
	l := p.Limits
	for _, x := range []struct{ to, from *int }{{&ans.MaxSessions, l.MaxSessions}, {&ans.MaxExecutions, l.MaxExecutions},
		{&ans.MaxTransfers, l.MaxTransfers}, {&ans.MaxWorkspaces, l.MaxWorkspaces}, {&ans.MaxSecrets, l.MaxSecrets}} {
		if x.from != nil {
			*x.to = *x.from
		}
	}
	return ans
}

func (l IdentityLimits) validate(key string, bad func(string, ...interface{})) {
	for k, n := range map[string]int{"max_sessions": l.MaxSessions, "max_executions": l.MaxExecutions, "max_transfers": l.MaxTransfers,
		"max_workspaces": l.MaxWorkspaces, "max_secrets": l.MaxSecrets} {
		if n < 0 {
			bad("%s.%s must be 0 (unlimited) or greater", key, k)
		}
	}
}

func (c *Config) validateLimits(bad func(string, ...interface{})) {
	c.Limits.PerIdentity.validate("limits.per_identity", bad)
	for name := range c.Policies {
		c.IdentityLimits(name).validate("policies."+name+".limits", bad)
	}
	if t := c.Limits.PerConnection.HandshakeTimeout; t < time.Second || t > 2*time.Minute {
		bad("limits.per_connection.handshake_timeout must be between 1s and 2m")
	}
	if t := c.Limits.PerConnection.IdleTimeout; t != 0 && t < time.Second {
		bad("limits.per_connection.idle_timeout must be 0 (disabled) or at least 1s")
	}
	if c.Workspaces.MaxWorkspaces < 0 {
		bad("workspaces.max_workspaces must be 0 (unlimited) or greater")
	}
	if t := c.Secrets.MaxTTL; t != 0 && t < c.Secrets.DefaultTTL {
		bad("secrets.max_ttl must be 0 (unlimited) or at least default_ttl (%s)", c.Secrets.DefaultTTL)
	}
}
