/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

// A change that can't be saved is refused: with an answer of success a member
// removed would return at the next start.
func TestNotSaved(t *testing.T) {
	dir, state := testutil.FakeQEMU(t), filepath.Join(t.TempDir(), "vms")
	l := newLab(t, persistentConfig(dir, state))
	ctx := testutil.Context(t)
	alice, bob := l.client("alice"), l.client("bob")
	g, err := alice.Create(ctx, host.Create{Flavor: "builder", Persistent: true, Members: []string{"bob"}})
	testutil.Must(t, err)
	id := g.ID
	_, err = alice.Wait(ctx, id)
	testutil.Must(t, err)
	small, err := alice.Create(ctx, host.Create{Flavor: "small", TTLSeconds: 600})
	testutil.Must(t, err)
	small, err = alice.Wait(ctx, small.ID)
	testutil.Must(t, err)

	// Also root can't write on a directory.
	block := []string{filepath.Join(state, "persistent", id, "machine.yml.tmp"), filepath.Join(state, small.ID, "machine.yml.tmp")}
	for _, f := range block {
		testutil.Must(t, os.Mkdir(f, 0700))
	}
	events := len(l.types(alice, ""))
	l.fails(alice.Unshare(ctx, id, "bob"), "INTERNAL")
	l.fails(alice.Share(ctx, id, "carol"), "INTERNAL")
	l.fails(alice.Action(ctx, id, "stop"), "INTERNAL")
	_, err = alice.Renew(ctx, small.ID, 2*time.Hour)
	l.fails(err, "INTERNAL")
	if n := len(l.types(alice, "")); n != events {
		t.Errorf("%d events of changes not done", n-events)
	}
	g, err = bob.Get(ctx, id, 0)
	testutil.Must(t, err)
	if g.State != host.Running || !slices.Equal(g.Members, []string{"bob"}) {
		t.Errorf("machine changed: %+v", g)
	}
	if n, _ := alice.Get(ctx, small.ID, 0); !n.ExpiresAt.Equal(*small.ExpiresAt) {
		t.Errorf("machine renewed until %s", n.ExpiresAt)
	}

	for _, f := range block {
		testutil.Must(t, os.Remove(f))
	}
	testutil.Must(t, alice.Unshare(ctx, id, "bob"))
	l.close()
	l.start()
	alice, bob = l.client("alice"), l.client("bob")
	_, err = alice.Wait(ctx, id)
	testutil.Must(t, err)
	_, err = bob.Get(ctx, id, 0)
	l.fails(err, "NOT_FOUND")
}
