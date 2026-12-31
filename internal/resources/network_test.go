/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package resources

import (
	"net/netip"
	"testing"
)

func TestDefaultRoutes(t *testing.T) {
	// A node of ovn-kubernetes: its address is on the bridge, not on the card.
	v4 := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"br-ex\t00000000\t01004D0A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"cni0\t0001F40A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" +
		"tun0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n"
	const zero = "00000000000000000000000000000000"
	v6 := zero + " 00 " + zero + " 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth1\n" +
		zero + " 00 " + zero + " 00 " + zero + " ffffffff 00000001 00000000 00200200       lo\n"
	r := defaultRoutes(v4, v6)
	if len(r) != 2 || !r["br-ex"] || !r["eth1"] {
		t.Errorf("unexpected interfaces %v", r)
	}
	if r := defaultRoutes("", ""); len(r) != 0 {
		t.Errorf("unexpected interfaces %v", r)
	}
}

func TestInterfaces(t *testing.T) {
	for _, i := range Interfaces() {
		if i.Name == "lo" || len(i.Addresses) == 0 {
			t.Errorf("unexpected interface %+v", i)
		}
		for _, a := range i.Addresses {
			if p, err := netip.ParsePrefix(a); err != nil || p.Addr().IsLinkLocalUnicast() || p.Addr().IsLoopback() {
				t.Errorf("unexpected address %s: %v", a, err)
			}
		}
	}
}
