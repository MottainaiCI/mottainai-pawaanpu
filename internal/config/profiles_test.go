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
)

func TestProfileFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	const more = "isolation_profiles: {a: {network: host}, c: {mode: workspace}}\ntransports: {tcp: {enabled: true, access: {isolation: b, isolation_allowed: [a, future]}}}\nisolation_profiles_dir: "
	if _, err := load(t, more+dir); err == nil || !strings.Contains(err.Error(), `"b" is not defined`) {
		t.Errorf("unexpected error %v", err)
	}
	write("a.yml", "# Comment\nnetwork: proxy\nproxy: {allow: [a.org]}\n")
	write("b.yml", "rootfs: /srv/b\nroot: true\nlimits: {memory: 2GiB, pids: 64}\n")
	write(".b.yml.tmp", "x: y")
	write("notes.txt", "x: y")
	c, err := load(t, "execution: {cgroup_parent: /sys/fs/cgroup/p}\n"+more+dir)
	if err != nil {
		t.Fatal(err)
	}
	p := c.Profiles()
	if len(p) != 3 || p["a"].Network != "proxy" || p["b"].Mode != "workspace" || p["b"].Network != "none" || p["b"].Limits.Memory != 2<<30 {
		t.Errorf("unexpected profiles %+v", p)
	}
	if c.IsolationProfiles["a"].Network != "host" {
		t.Error("configuration modified")
	}
	if w := strings.Join(c.Warnings(), "\n"); strings.Count(w, "\n") != 1 || !strings.Contains(w, "a of the configuration is replaced") || !strings.Contains(w, "future") {
		t.Errorf("unexpected warnings %q", w)
	}
	if y, err := c.YAML(); err != nil || !strings.Contains(string(y), "rootfs: /srv/b") {
		t.Errorf("unexpected yaml %s %v", y, err)
	}
	for data, want := range map[string]string{
		"": "empty profile", "null": "empty profile", "netwrk: none": "netwrk", "network: bridge": "invalid value",
		"a: b: c": "yaml", "{}\n---\n{}": "one document", "limits: {memory: x}": "invalid size",
	} {
		write("d.yml", data)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "d.yml") {
			t.Errorf("%q: unexpected error %v", data, err)
		}
	}
	if err := os.Remove(filepath.Join(dir, "d.yml")); err != nil {
		t.Fatal(err)
	}
	write("UP.yml", "{}")
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "invalid name") {
		t.Errorf("unexpected error %v", err)
	}
}
