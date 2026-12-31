/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package resources

import (
	"net"
	"os"
	"path/filepath"
	"strings"
)

// Interface is a network interface with its addresses.
type Interface struct {
	Name      string
	Addresses []string
	Uplink    bool // A card, or the interface of a default route.
}

// Interfaces returns the active interfaces with an address. The loopback and the
// link-local addresses are excluded.
func Interfaces() []Interface {
	l, err := net.Interfaces()
	if err != nil {
		return nil
	}
	v4, _ := os.ReadFile("/proc/net/route")
	v6, _ := os.ReadFile("/proc/net/ipv6_route")
	routes := defaultRoutes(string(v4), string(v6))
	var ans []Interface
	for _, i := range l {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := i.Addrs()
		if err != nil {
			continue
		}
		r := Interface{Name: i.Name, Uplink: routes[i.Name]}
		for _, a := range addresses {
			if n, ok := a.(*net.IPNet); ok && n.IP.IsGlobalUnicast() {
				r.Addresses = append(r.Addresses, n.String())
			}
		}
		if len(r.Addresses) == 0 {
			continue
		}
		if _, err := os.Stat(filepath.Join("/sys/class/net", i.Name, "device")); err == nil {
			r.Uplink = true
		}
		ans = append(ans, r)
	}
	return ans
}

// defaultRoutes returns the interfaces of the default routes, from the files
// route and ipv6_route of /proc/net.
func defaultRoutes(v4, v6 string) map[string]bool {
	const zero = "00000000000000000000000000000000"
	ans := map[string]bool{}
	for _, l := range strings.Split(v4, "\n") {
		// Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		if f := strings.Fields(l); len(f) > 7 && f[1] == "00000000" && f[7] == "00000000" {
			ans[f[0]] = true
		}
	}
	for _, l := range strings.Split(v6, "\n") {
		// Destination, prefix, source, prefix, gateway, ..., interface. The
		// default route without a gateway on lo is the one that refuses.
		if f := strings.Fields(l); len(f) > 9 && f[0] == zero && f[1] == "00" && f[9] != "lo" {
			ans[f[9]] = true
		}
	}
	return ans
}
