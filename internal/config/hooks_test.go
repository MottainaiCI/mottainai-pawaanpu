/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHooks(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string, mode os.FileMode) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f, mode); err != nil {
			t.Fatal(err)
		}
		return f
	}
	good := write("good", "#!/bin/sh\n", 0755)
	load := func(hooks string) (*Config, error) {
		c := New(nil)
		return c, c.Load(write("config.yml", "isolation_profiles_dir: "+dir+"/none\n"+hooks, 0600))
	}
	c, err := load(`isolation_profiles: {a: {network: "netns:build"}, b: {network: "netns:ai"}, c: {network: "netns:build"}, d: {network: none}}
hooks: {start: [{path: ` + good + `, timeout: 5m, on_error: continue}], stop: [{path: ` + good + `}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if h := c.Hooks; h.Timeout != time.Minute || h.Start[0].Timeout != 5*time.Minute || h.Stop[0].Path != good || c.File != filepath.Join(dir, "config.yml") {
		t.Errorf("unexpected hooks %+v of %s", h, c.File)
	}
	if n := c.Networks(); !slices.Equal(n, []string{"ai", "build"}) {
		t.Errorf("unexpected networks %v", n)
	}
	other := write("owner", "#!/bin/sh\n", 0755)
	cases := map[string]string{
		"hooks.start[0].path: the path must be absolute": "{start: [{path: good}]}",
		"no such file":                     "{start: [{path: " + good + "x}]}",
		"isn't an executable":              "{stop: [{path: " + write("plain", "", 0644) + "}]}",
		"modified by all":                  "{start: [{path: " + write("all", "", 0757) + "}]}",
		"modified by its group":            "{start: [{path: " + write("group", "", 0775) + "}]}",
		"hooks.start[1]: invalid on_error": "{start: [{path: " + good + "}, {path: " + good + ", on_error: x}]}",
		"only for the start":               "{stop: [{path: " + good + ", on_error: fail}]}",
		"timeout must be":                  "{timeout: 0s}",
		"invalid timeout":                  "{start: [{path: " + good + ", timeout: -1s}]}",
		"invalid configuration":            "{begin: []}",
	}
	if os.Getuid() == 0 {
		if err := os.Chown(other, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		cases["the owner of"] = "{start: [{path: " + other + "}]}"
	}
	for text, h := range cases {
		if _, err := load("hooks: " + h); err == nil || !strings.Contains(err.Error(), text) {
			t.Errorf("%s: unexpected error %v", h, err)
		}
	}
}
