/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import "testing"

// The runtime published on a relay must be the TLS listener, not the local
// sockets.
func TestDefaultRuntime(t *testing.T) {
	root := newCommand()
	for name, want := range map[string]string{"reverse": "tcp:127.0.0.1", "forward": "unix:/run/mottainai-pawaanpu"} {
		c, _, err := root.Find([]string{name})
		if err != nil {
			t.Fatal(err)
		}
		if v := c.Flags().Lookup("runtime").Value.String(); v != want {
			t.Errorf("%s: unexpected runtime %s", name, v)
		}
	}
}
