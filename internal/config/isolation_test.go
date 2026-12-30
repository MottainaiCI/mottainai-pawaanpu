/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package config

import (
	"strings"
	"testing"
)

func TestIsolationProfiles(t *testing.T) {
	const base = "isolation_profiles:\n  p: "
	for name, x := range map[string]struct{ yaml, err string }{
		"default":         {base + "{mode: workspace}", ""},
		"proxy":           {base + `{network: proxy, proxy: {allow: ["*.debian.org", "a.b:8080"], allow_private: ["10.0.0.1:5000"]}}`, ""},
		"netns":           {base + `{network: "netns:ai"}`, ""},
		"proxy no hosts":  {base + "{network: proxy}", "the hosts are mandatory"},
		"hosts unused":    {base + "{proxy: {allow: [a.b]}}", "the hosts are mandatory"},
		"host":            {base + `{network: proxy, proxy: {allow: ["*"]}}`, "invalid host"},
		"port":            {base + `{network: proxy, proxy: {allow: ["a.b:x"]}}`, "invalid host"},
		"network":         {base + "{network: bridge}", "invalid value"},
		"netns path":      {base + `{network: "netns:../x"}`, "invalid name"},
		"netns parent":    {base + `{network: "netns:.."}`, "invalid name"},
		"mode":            {base + "{mode: vm}", "invalid value"},
		"none":            {base + "{mode: none}", "no limits defined"},
		"none with paths": {base + "{mode: none, read_only: [/srv]}", "only the limits"},
		"limits":          {base + "{limits: {pids: 64}}", "cgroup_parent is mandatory"},
		"root":            {base + "{read_only: [/]}", "invalid path"},
		"state":           {base + "{read_only: [/var/lib]}", "contains or is under"},
		"runtime":         {base + "{writable: [/run]}", "contains or is under"},
		"config":          {base + "{read_only: [/etc/mottainai-pawaanpu/tls]}", "contains or is under"},
		"proc":            {base + "{writable: [/proc/sys]}", "contains or is under"},
		"unknown key":     {base + "{seccomp: false}", "seccomp"},
		"undefined":       {"transports: {tcp: {enabled: true, access: {isolation: x}}}", "is not defined"},
		"undefined user":  {"transports: {tcp: {enabled: true, access: {identities: [{name: a, isolation: x}]}}}", "is not defined"},
		"empty identity":  {"transports: {tcp: {enabled: true, access: {identities: [{name: a}]}}}", "policy or isolation"},
		"rootfs":          {base + "{rootfs: /srv/arm64, root: true, arch: arm64}", ""},
		"rootfs relative": {base + "{rootfs: srv}", "must be absolute"},
		"rootfs host":     {base + "{rootfs: /}", "must be absolute"},
		"rootfs arch":     {base + "{rootfs: /srv/a, arch: aarch64}", "invalid value"},
		"root only":       {base + "{root: true}", "require a rootfs"},
		"rootfs none":     {base + "{mode: none, rootfs: /srv/a}", "only the limits"},
		"rootfs max":      {"execution: {isolation_rootfs_max: 100000}", "invalid range"},
		"undefined list":  {"transports: {tcp: {enabled: true, access: {isolation_allowed: [x]}}}", ""},
		"uid":             {"execution: {isolation_uid_start: 0}", "invalid range"},
		"revisions":       {"isolation_revisions: -1", "isn't between"},
		"upstream":        {`isolation_proxy: {upstream: "http://proxy.lan:3128", credentials_file: /etc/x, no_proxy: ["*.a.org", "b.org:8443", 10.0.0.0/8, "::1"]}`, ""},
		"upstream https":  {`isolation_proxy: {upstream: "https://proxy.lan:3128"}`, "use http://"},
		"upstream port":   {`isolation_proxy: {upstream: "http://proxy.lan"}`, "use http://"},
		"upstream user":   {`isolation_proxy: {upstream: "http://u:p@proxy.lan:3128"}`, "credentials_file"},
		"upstream file":   {`isolation_proxy: {upstream: "http://proxy.lan:3128", credentials_file: x}`, "must be absolute"},
		"upstream none":   {"isolation_proxy: {no_proxy: [a.org]}", "upstream is mandatory"},
		"no_proxy host":   {`isolation_proxy: {upstream: "http://proxy.lan:3128", no_proxy: [.a.org]}`, "invalid host"},
		"no_proxy net":    {`isolation_proxy: {upstream: "http://proxy.lan:3128", no_proxy: [10.0.0.1/8]}`, "invalid network"},
	} {
		c, err := load(t, x.yaml)
		if err == nil {
			err = c.Validate()
		}
		if x.err == "" && err != nil || x.err != "" && (err == nil || !strings.Contains(err.Error(), x.err)) {
			t.Errorf("%s: unexpected error %v", name, err)
		}
	}
}

func TestHostRule(t *testing.T) {
	for _, x := range []struct {
		rule, host, port string
		ok               bool
	}{
		{"a.org", "a.org", "443", true}, {"a.org", "a.org", "80", true}, {"a.org", "a.org", "22", false},
		{"a.org:22", "a.org", "22", true}, {"a.org:22", "a.org", "443", false}, {"a.org", "b.a.org", "443", false},
		{"*.a.org", "b.a.org", "443", true}, {"*.a.org", "a.org", "443", false}, {"*.a.org", "xa.org", "443", false},
		{"A.org", "a.org", "443", true}, {"[fd00::1]:80", "fd00::1", "80", true},
	} {
		r, err := ParseHostRule(x.rule)
		if err != nil || r.Match(x.host, x.port) != x.ok {
			t.Errorf("%s with %s:%s: %v", x.rule, x.host, x.port, err)
		}
	}
}

func TestDirectRule(t *testing.T) {
	for _, x := range []struct {
		rule, host, port string
		want             bool
	}{
		{"a.org", "a.org", "8443", true}, {"a.org", "b.a.org", "443", false}, {"a.org:80", "a.org", "443", false},
		{"*.a.org", "b.a.org", "1", true}, {"*.a.org", "a.org", "443", false},
		{"203.0.113.0/24", "203.0.113.9", "5", true}, {"203.0.113.0/24", "203.0.114.9", "5", false},
		{"203.0.113.0/24", "::ffff:203.0.113.9", "5", true}, {"203.0.113.0/24", "a.org", "5", false},
		{"2001:db8::/32", "2001:db8::1", "443", true}, {"203.0.113.1", "203.0.113.1", "443", true},
	} {
		r, err := ParseDirectRule(x.rule)
		if err != nil || r.Match(x.host, x.port) != x.want {
			t.Errorf("%s with %s:%s: unexpected result %v", x.rule, x.host, x.port, err)
		}
	}
}
