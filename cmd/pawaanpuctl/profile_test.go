/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func ctl(args ...string) error {
	c := newRootCommand()
	c.SetArgs(args)
	return c.Execute()
}

func TestProfiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Chdir(dir)
	// They must not be saved, nor used with a profile.
	t.Setenv("PAWAANPU_GUEST", "other")
	t.Setenv("PAWAANPU_SERVER_NAME", "other")
	for _, f := range []string{"a.crt", "a.key", "ca.crt"} {
		if err := os.WriteFile(f, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	tls := []string{"--cert", "a.crt", "--key", "a.key", "--ca", "ca.crt"}
	create := func(args ...string) error { return ctl(append([]string{"profile", "create"}, args...)...) }

	for name, args := range map[string][]string{
		"name":          {"../x", "unix"},
		"no connection": {"x"},
		"endpoint":      {"x", "http:host"},
		"ports":         {"x", "unix", "--ports", "1"},
		"no tls":        {"x", "tcp:host"},
		"missing file":  {"x", "tcp:host", "--cert", "no.crt", "--key", "a.key", "--ca", "ca.crt"},
		"guest":         {"x", "unix", "--guest", "vm"},
		"twice":         {"x", "unix", "-e", "unix"},
	} {
		if create(args...) == nil {
			t.Errorf("%s: profile created", name)
		}
	}
	file := filepath.Join(dir, profilesPath)
	if _, err := os.Stat(file); err == nil {
		t.Fatal("file written by an invalid profile")
	}

	for _, args := range [][]string{
		append([]string{"Build1", "tcp:host1", "--ports", "1,2,3", "--server-name", "node1"}, tls...),
		append([]string{"host", "--host", "host1:8446"}, tls...),
		{"local", "unix:/run/x"},
	} {
		if err := create(args...); err != nil {
			t.Fatal(err)
		}
	}
	if create("local", "unix") == nil {
		t.Error("profile replaced without --force")
	}
	if err := create("local", "unix:/run/y", "--force"); err != nil {
		t.Error(err)
	}
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("unexpected file %v %v", fi, err)
	}

	use := func(path string, args ...string) (*options, error) {
		o := &options{}
		root := newRootCommandWith(o)
		cmd, _, err := root.Find(strings.Fields(path))
		if err != nil {
			t.Fatal(err)
		}
		var rerr error
		cmd.RunE, cmd.Args = func(*cobra.Command, []string) error { return nil }, nil
		root.SetArgs(append(strings.Fields(path), args...))
		rerr = root.Execute()
		return o, rerr
	}
	o, err := use("health", "-p", "Build1")
	if err != nil || o.endpoint != "tcp:host1" || o.ports != "1,2,3" || o.serverName != "node1" ||
		o.guest != "" || o.cert != filepath.Join(dir, "a.crt") {
		t.Errorf("unexpected options %+v %v", o, err)
	}
	// The options have the precedence.
	o, err = use("health", "-p", "Build1", "-e", "tcp:host2", "--key", "b.key")
	if err != nil || o.endpoint != "tcp:host2" || o.key != "b.key" || o.ports != "" || o.serverName != "" ||
		o.ca != filepath.Join(dir, "ca.crt") {
		t.Errorf("unexpected options %+v %v", o, err)
	}
	if _, err = use("health", "-p", "none"); err == nil {
		t.Error("unknown profile accepted")
	}
	if _, err = use("health", "-p", "host"); err == nil {
		t.Error("profile of a host used without a machine")
	}
	if o, err = use("health", "-p", "host", "--guest", "vm1"); err != nil || o.guest != "vm1" || o.host != "host1:8446" {
		t.Errorf("unexpected options %+v %v", o, err)
	}
	if o, err = use("guest list", "-p", "host"); err != nil || o.host != "host1:8446" {
		t.Errorf("unexpected options %+v %v", o, err)
	}
	t.Setenv("PAWAANPU_PROFILE", "local")
	if o, err = use("health"); err != nil || o.endpoint != "unix:/run/y" {
		t.Errorf("unexpected options %+v %v", o, err)
	}

	if ctl("profile", "remove", "local") != nil || ctl("profile", "remove", "local") == nil {
		t.Error("profile not removed")
	}
	if ctl("profile", "list") != nil {
		t.Error("list without the selected profile")
	}

	// A file written by hand.
	if err := os.WriteFile(file, []byte("profiles:\n  x: {endpoint: \"tcp:h\", cert: ~/a.crt, key: a.key}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if o, err = use("health", "-p", "x"); err != nil || o.cert != filepath.Join(dir, "a.crt") ||
		o.key != filepath.Join(filepath.Dir(file), "a.key") {
		t.Errorf("unexpected options %+v %v", o, err)
	}
	if err := os.WriteFile(file, []byte("profiles:\n  x: {endpont: unix}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = use("health", "-p", "x"); err == nil {
		t.Error("unknown field accepted")
	}
}
