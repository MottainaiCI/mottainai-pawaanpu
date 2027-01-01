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

	"gopkg.in/yaml.v3"
)

// A list absent is that of the listener, an empty one isn't.
func TestIdentityIsolationAllowed(t *testing.T) {
	for option, want := range map[string]*[]string{
		"":                            nil,
		", isolation_allowed: null":   nil,
		", isolation_allowed: []":     {},
		", isolation_allowed: ''":     {},
		", isolation_allowed: [b, c]": {"b", "c"},
	} {
		for _, listener := range []string{"transports: {tcp: {enabled: true, access: %}}", "listeners: [{name: x, transport: tcp, namespace: n, tls_profile: default-mtls, ports: {control: 1, data: 2, events: 3}, access: %}]"} {
			access := "{isolation: a, isolation_allowed: [b], identities: [{name: bob, isolation: a" + option + "}]}"
			file := filepath.Join(t.TempDir(), "config.yml")
			if err := os.WriteFile(file, []byte("isolation_profiles: {a: {mode: workspace}, b: {mode: workspace}, c: {mode: workspace}}\n"+
				strings.Replace(listener, "%", access, 1)+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			c := New(nil)
			if err := c.Load(file); err != nil {
				t.Errorf("%q: %v", option, err)
				continue
			}
			l := c.AllListeners()
			i := slices.IndexFunc(l, func(l *ListenerConfig) bool { return len(l.Access.Identities) == 1 })
			if i < 0 {
				t.Errorf("%q: identity not found", option)
				continue
			}
			check := func(when string, got *[]string) {
				if (got == nil) != (want == nil) || got != nil && !slices.Equal(*got, *want) {
					t.Errorf("%q: unexpected list %s: %v in place of %v", option, when, got, want)
				}
			}
			id := l[i].Access.Identities[0]
			check("loaded", id.IsolationAllowed)
			data, err := yaml.Marshal(id)
			if err != nil {
				t.Fatal(err)
			}
			id = IdentityPolicy{}
			if err := yaml.Unmarshal(data, &id); err != nil {
				t.Fatal(err)
			}
			check("written", id.IsolationAllowed)
		}
	}
}
