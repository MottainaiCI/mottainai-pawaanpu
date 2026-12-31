/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
)

func TestDeclaredInterfaces(t *testing.T) {
	l := []*controlpb.NetworkInterface{
		{Name: "eth0", Uplink: true, Addresses: []string{"10.77.0.11/24", "2001:db8::1/64", "fe80::1/64", "127.0.0.1/8", "bad\x1b[2J"}},
		{Name: "eth1", Uplink: true, Addresses: []string{"10.0.2.15/24", "fec0::5054:ff:fe12:3456/64"}},
		{Name: "\x1b[31mred", Uplink: true, Addresses: []string{"192.0.2.1/24"}},
		{Name: "cni0", Addresses: []string{"10.244.1.1/24"}},
		{Name: "empty"}, nil,
	}
	eth0 := host.Interface{Name: "eth0", Uplink: true, Addresses: []string{"10.77.0.11/24", "2001:db8::1/64"}}
	cni0 := host.Interface{Name: "cni0", Addresses: []string{"10.244.1.1/24"}}
	if r := interfaces(l, true); !reflect.DeepEqual(r, []host.Interface{eth0, cni0}) {
		t.Errorf("unexpected interfaces %+v", r)
	}
	// Without the network of QEMU, that address is a normal one.
	r := interfaces(l, false)
	if len(r) != 3 || r[1].Addresses[0] != "10.0.2.15/24" {
		t.Errorf("unexpected interfaces %+v", r)
	}
	if a := (&host.System{Interfaces: r}).Addresses(); strings.Join(a, " ") != "10.77.0.11 10.0.2.15" {
		t.Errorf("unexpected addresses %v", a)
	}

	many := []*controlpb.NetworkInterface{}
	for i := range 200 {
		n := &controlpb.NetworkInterface{Name: fmt.Sprint("eth", i)}
		for j := range 100 {
			n.Addresses = append(n.Addresses, fmt.Sprintf("192.0.2.%d/24", j))
		}
		many = append(many, n)
	}
	if r := interfaces(many, false); len(r) != maxInterfaces || len(r[0].Addresses) != maxAddresses {
		t.Errorf("unexpected number of interfaces %d", len(r))
	}
}
