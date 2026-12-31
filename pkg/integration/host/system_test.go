/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package host

import "testing"

func TestSystem(t *testing.T) {
	var none *System
	if none.CPU() != "" || none.Disk() != "" || none.Addresses() != nil {
		t.Error("unexpected values without the information")
	}
	load := 0.354
	s := &System{CPUs: 2, Load: &load, DiskTotal: 12 << 30, DiskAvailable: 9 << 30,
		Interfaces: []Interface{{Name: "eth0", Uplink: true, Addresses: []string{"2001:db8::1/64"}}}}
	if s.CPU() != "0.35/2" || s.Disk() != "3.0/12.0 GiB" {
		t.Errorf("unexpected values %s %s", s.CPU(), s.Disk())
	}
	if a := s.Addresses(); len(a) != 1 || a[0] != "2001:db8::1" {
		t.Errorf("unexpected addresses %v", a)
	}
	s.Load = nil // A previous version of the daemon.
	if s.CPU() != "2" {
		t.Errorf("unexpected CPU %s", s.CPU())
	}
	s.DiskAvailable = 20 << 30 // Declared by the machine.
	if s.Disk() != "0.0/12.0 GiB" {
		t.Errorf("unexpected disk %s", s.Disk())
	}
}
