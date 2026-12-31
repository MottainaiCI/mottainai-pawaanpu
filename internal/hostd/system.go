/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"context"
	"math"
	"net/netip"
	"regexp"
	"sync"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/vm"
)

const (
	// systemAge is how long the information of a machine isn't read again.
	systemAge = 10 * time.Second
	// readTimeout is how much a machine can delay the list.
	readTimeout   = 2 * time.Second
	maxInterfaces = 64
	maxAddresses  = 16
	// readerName is the identity of the host in the log of the machines.
	readerName = "pawaanpu-hostd"
)

var (
	interfaceName = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,15}$`)
	// The networks that QEMU creates for a machine with network user: the
	// addresses are always the same, and nobody can reach them.
	userNetworks = []netip.Prefix{netip.MustParsePrefix("10.0.2.0/24"), netip.MustParsePrefix("fec0::/64")}
)

// system is the last information of a machine.
type system struct {
	vm       *vm.Machine // After a restart it isn't valid.
	read     time.Time
	declared *host.System // Never modified.
}

// readSystems updates the information of the machines that a user sees. The host
// doesn't have credentials for the guests of the discovery.
func (h *Host) readSystems(ctx context.Context, user string) {
	type request struct {
		m    *machine
		vm   *vm.Machine
		user bool
	}
	var l []request
	h.mu.Lock()
	for id, g := range h.guests {
		m := g.machine
		if m == nil || m.vm == nil || !g.running() || !g.healthy {
			continue
		}
		if _, visible := h.cfg.Manage.allowed(user, id); !visible && m.owner != user && !m.member(user) {
			continue
		}
		if m.system.vm == m.vm && time.Since(m.system.read) < systemAge {
			continue
		}
		if m.system.vm != m.vm {
			m.system.declared = nil
		}
		// Another list in the meantime uses the previous values.
		m.system.vm, m.system.read = m.vm, time.Now()
		l = append(l, request{m, m.vm, m.qemu.Network == "user"})
	}
	h.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	var wg sync.WaitGroup
	for _, r := range l {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := systemInfo(ctx, r.vm)
			if err != nil {
				h.log.Debug("information of the machine not available", "guest", r.vm.Name, "error", err)
				return
			}
			declared := &host.System{CPUs: s.Cpus, MemoryTotal: s.MemoryTotal, MemoryAvailable: s.MemoryAvailable,
				DiskTotal: s.DiskTotal, DiskAvailable: s.DiskAvailable, Interfaces: interfaces(s.Interfaces, r.user)}
			if n := s.GetLoad(); s.Load != nil && !math.IsNaN(n) && !math.IsInf(n, 0) { // Not valid in JSON.
				declared.Load = &n
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			if r.m.system.vm == r.vm {
				r.m.system.declared, r.m.system.read = declared, time.Now()
			}
		}()
	}
	wg.Wait()
}

// systemInfo asks a machine for its information.
func systemInfo(ctx context.Context, m *vm.Machine) (*controlpb.GetSystemInfoResponse, error) {
	c, err := m.ClientTLS(readerName)
	if err != nil {
		return nil, err
	}
	r, err := pawaanpu.Dial(ctx, m.Endpoint, pawaanpu.Options{TLS: c, ClientName: readerName, Timeout: readTimeout})
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return r.Runtime.SystemInfo(ctx)
}

// interfaces verifies those that a machine declares: who controls the machine also controls
// them, and they arrive to the terminal of other users.
func interfaces(l []*controlpb.NetworkInterface, user bool) []host.Interface {
	var ans []host.Interface
	for _, i := range l {
		if len(ans) == maxInterfaces {
			break
		}
		if !interfaceName.MatchString(i.GetName()) {
			continue
		}
		r := host.Interface{Name: i.Name, Uplink: i.Uplink}
		for _, a := range i.Addresses {
			p, err := netip.ParsePrefix(a)
			if err != nil || !p.Addr().IsGlobalUnicast() || len(r.Addresses) == maxAddresses {
				continue
			}
			if user && (userNetworks[0].Contains(p.Addr()) || userNetworks[1].Contains(p.Addr())) {
				continue
			}
			r.Addresses = append(r.Addresses, p.String())
		}
		if len(r.Addresses) > 0 {
			ans = append(ans, r)
		}
	}
	return ans
}
