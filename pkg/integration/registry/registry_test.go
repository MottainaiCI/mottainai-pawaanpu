/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package registry

import (
	"errors"
	"testing"
	"time"
)

func TestExpiration(t *testing.T) {
	r, now, changed := New(), time.Now(), 0
	r.now = func() time.Time { return now }
	r.OnChange(func(string) { changed++ })
	rt := Runtime{ID: "edge-1", Endpoint: Endpoint{Transport: "tcp", Host: "relay.example.org"}}
	register := func(who string) error { _, err := r.Register(who, rt, time.Minute); return err }
	if err := register("a"); err != nil {
		t.Fatal(err)
	}
	if err := register("b"); !errors.Is(err, ErrOwner) {
		t.Errorf("runtime of another registrar replaced: %v", err)
	}
	if err := r.Deregister("b", "edge-1"); err == nil {
		t.Error("runtime of another registrar removed")
	}
	now = now.Add(50 * time.Second)
	if err := register("a"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(50 * time.Second)
	if x, err := r.Get("edge-1"); err != nil || x.Status != StatusOnline {
		t.Errorf("heartbeat ignored: %v %v", x, err)
	}
	// Offline: visible, and the id is still reserved.
	now = now.Add(time.Minute)
	if x, err := r.Get("edge-1"); err != nil || x.Status == StatusOnline {
		t.Errorf("expired runtime online: %v %v", x, err)
	}
	if err := register("b"); !errors.Is(err, ErrOwner) {
		t.Errorf("offline runtime replaced: %v", err)
	}
	now = now.Add(retention + time.Minute)
	if len(r.List(nil)) != 0 || changed == 0 {
		t.Errorf("runtime not removed, %d changes", changed)
	}
	if err := register("b"); err != nil {
		t.Error(err)
	}
}
