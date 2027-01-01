/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, content string) (*Config, error) {
	f := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(f, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	c := New(nil)
	return c, c.Load(f)
}

func TestRoundTrip(t *testing.T) {
	a := New(nil)
	if err := a.Load(""); err != nil {
		t.Fatal(err)
	}
	first, err := a.YAML()
	if err != nil {
		t.Fatal(err)
	}
	b, err := load(t, string(first))
	if err != nil {
		t.Fatal(err)
	}
	if second, _ := b.YAML(); string(first) != string(second) {
		t.Errorf("configuration modified:\n%s\n%s", first, second)
	}
}

func TestExampleHasTheDefaultValues(t *testing.T) {
	c, def := New(nil), New(nil)
	if err := def.Load(""); err != nil {
		t.Fatal(err)
	}
	if err := c.Load("../../configs/mottainai-pawaanpu.yml"); err != nil {
		t.Fatal(err)
	}
	x, _ := c.YAML()
	if y, _ := def.YAML(); string(x) != string(y) {
		t.Errorf("the example differs from the default values:\n%s", x)
	}
}

func TestEnvironment(t *testing.T) {
	t.Setenv("MOTTAINAI_PAWAANPU_SESSIONS__DEFAULT_TTL", "7m")
	t.Setenv("MOTTAINAI_PAWAANPU_TRANSPORTS__TCP__ACCESS__ALLOWED", "a,b")
	c, err := load(t, "sessions: {default_ttl: 1m}")
	if err != nil {
		t.Fatal(err)
	}
	if c.Sessions.DefaultTTL != 7*time.Minute || strings.Join(c.Transports.TCP.Access.Allowed, " ") != "a b" {
		t.Errorf("unexpected values %s %v", c.Sessions.DefaultTTL, c.Transports.TCP.Access.Allowed)
	}
}

func TestInvalid(t *testing.T) {
	for name, content := range map[string]string{
		"unknown key":        "planes: {dta: {chunk_size: 1MiB}}",
		"unknown nested key": "execution: {allow_rot: true}",
		"size":               "planes: {data: {chunk_size: many}}",
		"duration":           "sessions: {default_ttl: soon}",
		"mutual auth":        "tls_profiles: {default-mtls: {mutual_auth: false}}",
		"profile":            "transports: {vsock: {tls_profile: other}}",
		"no transports":      "transports: {vsock: {enabled: false}, unix: {enabled: false}}",
		"same port":          "transports: {vsock: {ports: {data: 5000}}}",
		"same socket":        "transports: {unix: {sockets: {data: control.sock}}}",
		"socket path":        "transports: {unix: {sockets: {data: ../x}}}",
		"root directory":     "agent: {state_dir: /}",
		"policy":             "execution: {on_session_end: ignore}",
		"cgroup":             "execution: {cgroup_parent: /tmp/x}",
		"negative limit":     "limits: {per_identity: {max_secrets: -1}}",
		"limit of a policy":  "policies: {ci: {allow: [workspace.*], limits: {max_sessions: -1}}}",
		"unknown limit":      "policies: {ci: {allow: [workspace.*], limits: {max_sesions: 1}}}",
		"handshake":          "limits: {per_connection: {handshake_timeout: 0s}}",
		"idle":               "limits: {per_connection: {idle_timeout: 1ms}}",
		"max ttl":            "secrets: {default_ttl: 1h, max_ttl: 30m}",
		"workspaces":         "workspaces: {max_workspaces: -1}",
	} {
		if _, err := load(t, content); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

const partnerProfile = "tls_profiles: {partner: {mutual_auth: true, cert: /c, key: /k, client_ca: /partner.crt}}\n"

func TestListeners(t *testing.T) {
	c, err := load(t, partnerProfile+`
policies: {build: {allow: [execution.*]}}
listeners:
  - {name: gateway, transport: tcp, bind_address: 127.0.0.1, ports: {control: 1, data: 2, events: 3}, access: {allowed: ["delegated:*"], policy: build}}
  - {name: other-address, transport: tcp, bind_address: 127.0.0.2, ports: {control: 1, data: 2, events: 3}}
  - {name: vm, transport: vsock, ports: {control: 1, data: 2, events: 3}, tls_profile: partner, namespace: partner}
  - {name: ci, transport: unix, directory: /run/ci}
`)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, l := range c.AllListeners() {
		names = append(names, l.Name)
	}
	if s := strings.Join(names, " "); s != "vsock unix gateway other-address vm ci" {
		t.Errorf("unexpected listeners %s", s)
	}
	l := c.Listeners
	if l[0].TLSProfile != "default-mtls" || l[0].Access.MaxConnections != 64 || l[3].TLSProfile != "" || l[3].Mode != "0660" || l[3].Sockets.Data != "data.sock" {
		t.Errorf("unexpected defaults %+v", l)
	}
	first, _ := c.YAML()
	again, err := load(t, string(first))
	if err != nil {
		t.Fatal(err)
	}
	if second, _ := again.YAML(); string(first) != string(second) {
		t.Errorf("configuration modified:\n%s\n%s", first, second)
	}
}

func TestInvalidListeners(t *testing.T) {
	const ports = "ports: {control: 1, data: 2, events: 3}"
	for name, v := range map[string]struct{ listeners, message string }{
		"no name":         {"{transport: tcp, " + ports + "}", "invalid name"},
		"name reserved":   {"{name: tcp, transport: tcp, " + ports + "}", "invalid name"},
		"duplicated":      {"{name: a, transport: vsock, " + ports + "}, {name: a, transport: unix, directory: /a}", "invalid name"},
		"transport":       {"{name: a, transport: udp}", "invalid value"},
		"no ports":        {"{name: a, transport: tcp}", "mandatory"},
		"same port":       {"{name: a, transport: tcp, " + ports + "}, {name: b, transport: tcp, bind_address: 127.0.0.1, " + ports + "}", "same address"},
		"vsock port":      {"{name: a, transport: vsock, ports: {control: 5002, data: 1, events: 2}}", "same address"},
		"same sockets":    {"{name: a, transport: unix, directory: /run/mottainai-pawaanpu/}", "same address"},
		"no directory":    {"{name: a, transport: unix}", "absolute"},
		"wrong options":   {"{name: a, transport: unix, directory: /a, " + ports + "}", "only for"},
		"policy":          {"{name: a, transport: unix, directory: /a, access: {policy: x}}", "not defined"},
		"profile":         {"{name: a, transport: tcp, tls_profile: x, " + ports + "}", "not defined"},
		"other CA":        {"{name: a, transport: tcp, tls_profile: partner, " + ports + "}", "define a namespace"},
		"namespace":       {"{name: a, transport: tcp, namespace: a/b, " + ports + "}", "namespace"},
		"unknown options": {"{name: a, transport: tcp, port: 1}", "port"},
	} {
		if _, err := load(t, partnerProfile+"listeners: ["+v.listeners+"]"); err == nil || !strings.Contains(err.Error(), v.message) {
			t.Errorf("%s: unexpected result %v", name, err)
		}
	}
}

func TestIdentityLimits(t *testing.T) {
	c, err := load(t, `
limits: {per_identity: {max_sessions: 4, max_workspaces: 10, max_executions: 2}}
policies:
  ci: {allow: [workspace.*], limits: {max_workspaces: 50, max_executions: 0}}
  plain: {allow: [workspace.*]}
`)
	if err != nil {
		t.Fatal(err)
	}
	def := IdentityLimits{MaxSessions: 4, MaxWorkspaces: 10, MaxExecutions: 2}
	for policy, want := range map[string]IdentityLimits{"": def, "plain": def, "ci": {MaxSessions: 4, MaxWorkspaces: 50}} {
		if got := c.IdentityLimits(policy); got != want {
			t.Errorf("policy %q: %+v instead of %+v", policy, got, want)
		}
	}
}
