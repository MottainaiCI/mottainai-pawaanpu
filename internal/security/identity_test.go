/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"context"
	"slices"
	"testing"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/unix"

	"google.golang.org/grpc/peer"
)

// The list of an identity replaces that of the listener also if it's empty.
func TestIsolationAllowed(t *testing.T) {
	access := config.AccessConfig{Allowed: []string{"1", "2", "3", "4"}, Isolation: "base", IsolationAllowed: []string{"build"},
		Identities: []config.IdentityPolicy{{Name: "1", Isolation: "base"}, {Name: "2", IsolationAllowed: &[]string{}},
			{Name: "3", IsolationAllowed: &[]string{"private"}}}}
	p, err := NewPolicy(config.New(nil), access, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	for uid, want := range map[uint32][]string{1: {"build"}, 2: {}, 3: {"private"}, 4: {"build"}} {
		id, err := p.Authenticate(peer.NewContext(context.Background(), &peer.Peer{AuthInfo: unix.AuthInfo{UID: uid}}))
		if err != nil {
			t.Fatal(err)
		}
		if !id.CanUse("base") || !id.Selectable("base") {
			t.Errorf("%d: its profile isn't available", uid)
		}
		for _, n := range []string{"build", "private"} {
			if ok := slices.Contains(want, n); id.CanUse(n) != ok || id.Selectable(n) != ok {
				t.Errorf("%d: profile %s: use %t, selectable %t in place of %t", uid, n, id.CanUse(n), id.Selectable(n), ok)
			}
		}
	}
}
