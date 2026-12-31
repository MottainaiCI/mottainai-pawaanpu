/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/forward"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/hostd"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/mcp"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/identity"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/vm"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// The persistent machines need the permission of the host and the option of the
// server. The machines can be shared between the users of the same server.
func TestPersistentMachines(t *testing.T) {
	dir := FakeQEMU(t)
	ca, key := Delegation(t)
	rt := Start(t, nil)
	cert, certKey := rt.ServerFiles()
	flavor := func() *hostd.Flavor {
		return &hostd.Flavor{Type: "qemu", QEMU: &vm.QEMU{Image: vm.Image{Path: filepath.Join(dir, "base.img")}, Format: "raw", Accel: "tcg", Transport: "tcp",
			Qemu: filepath.Join(dir, "qemu")}}
	}
	h, err := hostd.Start(hostd.Config{StateDir: t.TempDir(), Public: forward.Config{Address: "127.0.0.1", MaxConnections: 50, MaxConnectionsPerRuntime: 20},
		Flavors: map[string]*hostd.Flavor{"small": flavor(), "builder": flavor()}, VMs: hostd.VMs{StateDir: filepath.Join(t.TempDir(), "vms")},
		Manage: hostd.Manage{Address: "127.0.0.1:0", Cert: cert, Key: certKey, ClientCA: rt.CA(), DelegationCA: ca, Access: []hostd.ManageRule{
			{Users: []string{"alice"}, Persistent: []string{"builder"}},
			{Users: []string{"alice", "delegated:token:*"}, Flavors: []string{"small"}}}}}, slog.New(slog.DiscardHandler))
	Must(t, err)
	t.Cleanup(h.Close)
	addr, stop, err := h.StartManage()
	Must(t, err)
	t.Cleanup(stop)
	server := func(persistent bool) func(cfg *mcp.Config) {
		return func(cfg *mcp.Config) {
			cfg.Hosts, cfg.Runtimes, cfg.PersistentVMs = []mcp.Host{{Name: "host1", Address: addr}}, nil, persistent
		}
	}
	full, _ := local(t, rt, server(true))
	c, _ := local(t, rt, server(false))
	schema := func(c *client) string {
		l, err := c.ListTools(Context(t), nil)
		Must(t, err)
		for _, x := range l.Tools {
			if x.Name == "vm_create" {
				return fmt.Sprint(x.InputSchema)
			}
		}
		return ""
	}
	if strings.Contains(schema(c), "persistent") || !strings.Contains(schema(full), "persistent") {
		t.Error("unexpected options of vm_create")
	}
	if n := c.names(); slices.Contains(n, "vm_drain") || slices.Contains(n, "vm_power") {
		t.Errorf("unexpected tools %v", n)
	}
	if l := c.must("vm_flavors", object{}); l["total"] != 1.0 {
		t.Errorf("unexpected flavors %v", l)
	}
	if l := full.must("vm_flavors", object{}); l["total"] != 2.0 {
		t.Errorf("unexpected flavors %v", l)
	}
	if _, e := c.machine("vm_create", object{"flavor": "builder", "persistent": true}); e == "" {
		t.Error("persistent machine created")
	}
	if _, e := full.machine("vm_create", object{"flavor": "small", "persistent": true}); !strings.HasPrefix(e, "PERMISSION_DENIED") {
		t.Errorf("unexpected error %s", e)
	}
	m := full.must("vm_create", object{"flavor": "builder", "persistent": true})
	id := m["runtime_id"].(string)
	if m["persistent"] != true || m["expires_at"] != nil {
		t.Errorf("unexpected machine %v", m)
	}
	// Without the option it can be used but not modified.
	c.must("vm_list", object{})
	ws := c.must("workspace_create", object{"runtime_id": id})["id"]
	if _, e := c.machine("vm_destroy", object{"runtime_id": id}); !strings.HasPrefix(e, "PERMISSION_DENIED") {
		t.Errorf("unexpected error %s", e)
	}
	if m := full.must("vm_drain", object{"runtime_id": id}); m["state"] != "drain" {
		t.Errorf("unexpected machine %v", m)
	}
	if _, e := c.machine("workspace_create", object{"runtime_id": id}); !strings.HasPrefix(e, "FAILED_PRECONDITION") || !strings.Contains(e, "drain") {
		t.Errorf("unexpected error %s", e)
	}
	c.must("file_write", object{"runtime_id": id, "workspace_id": ws, "path": "f", "content": "in progress"})
	full.must("vm_undrain", object{"runtime_id": id})
	c.must("workspace_create", object{"runtime_id": id})
	if m := full.must("vm_power", object{"runtime_id": id, "action": "reboot"}); m["state"] != "running" {
		t.Errorf("unexpected machine %v", m)
	}
	// The first request after the restart could use the old connection.
	Eventually(t, "the connection after the restart", func() bool {
		_, e := c.machine("workspace_create", object{"runtime_id": id})
		return e == ""
	})
	full.must("vm_power", object{"runtime_id": id, "action": "stop"})
	if m := c.must("vm_status", object{"runtime_id": id}); m["state"] != "stopped" {
		t.Errorf("unexpected machine %v", m)
	}
	full.must("vm_destroy", object{"runtime_id": id})
	if m := c.must("vm_status", object{"runtime_id": id}); m["state"] != "removed" || m["reason"] != "destroyed by alice" {
		t.Errorf("unexpected machine %v", m)
	}
	if l := c.must("vm_list", object{}); l["total"] != 0.0 || !strings.Contains(fmt.Sprint(l["removed"]), id) {
		t.Errorf("unexpected machines %v", l)
	}

	// Two users of the same remote server on the same machine.
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	cfg := newConfig(rt)
	server(false)(&cfg)
	cfg.Delegation.CA, cfg.Delegation.Key = ca, key
	cfg.HTTP.Authentication.Tokens = []identity.Token{{Name: "ann", SHA256: hash("a")}, {Name: "ben", SHA256: hash("b")}, {Name: "carl", SHA256: hash("c")}}
	cfg.Access = integration.Access{{Users: []string{"token:*"}, Runtimes: []string{"*"}, Allow: []string{"*"}}}
	s, err := mcp.New(cfg, false, slog.New(slog.DiscardHandler))
	Must(t, err)
	t.Cleanup(s.Close)
	handler, err := s.Handler()
	Must(t, err)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	dial := func(token string) *client {
		return connect(t, &sdk.StreamableClientTransport{Endpoint: srv.URL + "/mcp", DisableStandaloneSSE: true,
			HTTPClient: &http.Client{Transport: &bearer{token, http.DefaultTransport}}})
	}
	ann, ben, carl := dial("a"), dial("b"), dial("c")
	id = c.must("vm_create", object{"flavor": "small"})["runtime_id"].(string)
	aliceCert, aliceKey := rt.Files("alice")
	tc, err := pki.ClientTLS(aliceCert, aliceKey, rt.CA(), "")
	Must(t, err)
	alice, err := host.New(addr, tc)
	Must(t, err)
	t.Cleanup(alice.Close)
	for _, u := range []string{"ann", "ben"} {
		Must(t, alice.Share(Context(t), id, "delegated:token:"+u))
	}
	for _, x := range []*client{ann, ben} {
		if m := x.must("vm_status", object{"runtime_id": id}); m["shared_by"] != "alice" {
			t.Errorf("unexpected machine %v", m)
		}
		x.must("workspace_create", object{"runtime_id": id})
		if _, e := x.machine("vm_destroy", object{"runtime_id": id}); !strings.HasPrefix(e, "PERMISSION_DENIED") {
			t.Errorf("unexpected error %s", e)
		}
	}
	if _, e := carl.machine("workspace_create", object{"runtime_id": id}); !strings.HasPrefix(e, "NOT_FOUND") {
		t.Errorf("machine accessible to another user: %s", e)
	}
	Must(t, alice.Unshare(Context(t), id, "delegated:token:ann"))
	ann.must("vm_list", object{})
	if _, e := ann.machine("workspace_create", object{"runtime_id": id}); !strings.HasPrefix(e, "NOT_FOUND") {
		t.Errorf("machine accessible after its removal: %s", e)
	}
	ben.must("workspace_create", object{"runtime_id": id})
	c.must("vm_destroy", object{"runtime_id": id})
	Machines(t, dir)
}
