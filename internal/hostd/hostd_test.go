/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/forward"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	"github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

func newHost(t *testing.T, cfg Config) *Host {
	cfg.Public = forward.Config{Address: "127.0.0.1", MaxConnections: 50, MaxConnectionsPerRuntime: 20}
	h, err := Start(cfg, slog.New(slog.DiscardHandler))
	testutil.Must(t, err)
	t.Cleanup(h.Public().Close)
	return h
}

func dialHost(t *testing.T, h *Host, rt *testutil.Runtime, name string) (*pawaanpu.Client, error) {
	o := rt.Options("alice")
	o.TLS.ServerName, o.Timeout = name, 3*time.Second
	p := h.Public()
	c, err := pawaanpu.Dial(testutil.Context(t), pawaanpu.Endpoint{Transport: "tcp", Host: "127.0.0.1", Ports: pawaanpu.PlanePorts{
		Control: p.Port("control"), Data: p.Port("data"), Events: p.Port("events")}}, o)
	if err == nil {
		t.Cleanup(func() { c.Close() })
	}
	return c, err
}

func tcpEndpoint(rt *testutil.Runtime) registry.Endpoint {
	return registry.Endpoint{Transport: "tcp", Host: "127.0.0.1", Ports: registry.Ports(rt.Ports)}
}

// The guests are reachable with their id, also through the unix sockets with
// TLS, and the runtime authenticates the original client.
func TestGuests(t *testing.T) {
	one := testutil.StartNamed(t, "vm-1", nil, func(c *config.Config) { c.Transports.Unix.TLSProfile = "default-mtls" })
	two := testutil.StartNamed(t, "vm-2", one, nil)
	h := newHost(t, Config{Guests: []Guest{
		{ID: "vm-1", Endpoint: registry.Endpoint{Transport: "unix", Directory: filepath.Join(one.Dir, "run")}},
		{ID: "vm-2", Endpoint: tcpEndpoint(two)},
		// The CID was reassigned: the certificate is that of another guest.
		{ID: "vm-3", Endpoint: tcpEndpoint(two)},
		{ID: "vm-4", Endpoint: registry.Endpoint{Transport: "tcp", Host: "127.0.0.1", Ports: registry.Ports{Control: 1, Data: 1, Events: 1}}}}})
	for name, rt := range map[string]*testutil.Runtime{"vm-1": one, "vm-2": two} {
		c, err := dialHost(t, h, one, name)
		testutil.Must(t, err)
		i, err := c.Runtime.Info(testutil.Context(t))
		testutil.Must(t, err)
		if i.InstanceId != rt.Agent.Core().InstanceID || c.Session().Session.Identity.Name != "cert:alice" {
			t.Errorf("%s: wrong runtime or identity", name)
		}
		ws := testutil.Workspace(t, c)
		if out, _ := testutil.Output(t, c, testutil.Shell(t, c, ws, "echo ok").ID); out != "ok\n" {
			t.Errorf("unexpected output %q", out)
		}
	}
	for _, name := range []string{"vm-3", "vm-4", "vm-5"} {
		if _, err := dialHost(t, h, one, name); err == nil {
			t.Errorf("connected to %s", name)
		}
	}
	h.Check(testutil.Context(t))
	l, _ := h.State()
	for _, g := range l {
		if healthy := g.ID != "vm-4"; g.Healthy != healthy {
			t.Errorf("unexpected state of %s: %v", g.ID, g)
		}
	}
}

func TestDiscovery(t *testing.T) {
	rt := testutil.StartNamed(t, "vm-1", nil, nil)
	file := filepath.Join(t.TempDir(), "guests.json")
	cfg := Config{Guests: []Guest{{ID: "static", Endpoint: tcpEndpoint(rt)}}}
	cfg.Discovery = []Discovery{{Name: "cat", Command: []string{"cat", file}}}
	h := newHost(t, cfg)
	set := func(s string) error {
		testutil.Must(t, os.WriteFile(file, []byte(s), 0644))
		return h.Discover(testutil.Context(t))
	}
	ids := func() (s string) {
		l, _ := h.State()
		for _, g := range l {
			s += g.ID + " "
		}
		return
	}
	testutil.Must(t, set(`[{"id":"vm-1","labels":{"os":"macaroni"},"endpoint":{"transport":"vsock","cid":7}},{"id":"static","endpoint":{"transport":"vsock","cid":9}}]`))
	if ids() != "static vm-1 " || h.guests["static"].Endpoint.CID == 9 {
		t.Errorf("unexpected guests %s", ids())
	}
	// Any error leaves the known guests.
	for _, s := range []string{`{`, `[{"id":"../x","endpoint":{"transport":"vsock","cid":7}}]`, `[{"id":"a","endpoint":{"transport":"vsock"}}]`,
		`[{"id":"a","endpoint":{"transport":"unix","directory":"x"}}]`, `[{"id":"a","endpoint":{"transport":"vsock","cid":7}},{"id":"a","endpoint":{"transport":"vsock","cid":8}}]`} {
		if err := set(s); err == nil || ids() != "static vm-1 " {
			t.Errorf("%s: %v, %s", s, err, ids())
		}
	}
	testutil.Must(t, os.Remove(file))
	if h.Discover(testutil.Context(t)) == nil {
		t.Error("the failure of the command is ignored")
	}
	testutil.Must(t, set(`[]`))
	if ids() != "static " {
		t.Errorf("guest not removed: %s", ids())
	}
	if _, e := h.State(); e != "" {
		t.Errorf("unexpected error %s", e)
	}
}

func TestConfig(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "c.yml")
	testutil.Must(t, os.WriteFile(f, []byte("guest: []\n"), 0644))
	if err := Run(testutil.Context(t), f, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "guest") {
		t.Errorf("unknown option accepted: %v", err)
	}
}
