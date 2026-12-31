/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/identity"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/vm"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// machine calls a tool with the id of the runtime.
func (c *client) machine(name string, args object) (object, string) {
	c.Helper()
	r, err := c.CallTool(Context(c), &sdk.CallToolParams{Name: name, Arguments: args})
	Must(c, err)
	if r.IsError {
		return nil, r.Content[0].(*sdk.TextContent).Text
	}
	data, err := json.Marshal(r.StructuredContent)
	Must(c, err)
	ans := object{}
	Must(c, json.Unmarshal(data, &ans))
	return ans, ""
}

func (c *client) must(name string, args object) object {
	c.Helper()
	ans, e := c.machine(name, args)
	if e != "" {
		c.Fatalf("%s: %s", name, e)
	}
	return ans
}

// The AI client creates a machine, works on it with the other tools and
// destroys it.
func TestMachines(t *testing.T) {
	dir := FakeQEMU(t)
	ca, key := Delegation(t)
	rt := Start(t, nil)
	cert, certKey := rt.ServerFiles()
	h, err := hostd.Start(hostd.Config{StateDir: t.TempDir(), Public: forward.Config{Address: "127.0.0.1", MaxConnections: 50, MaxConnectionsPerRuntime: 20},
		Flavors: map[string]*hostd.Flavor{"small": {Type: "qemu", Description: "Alpine", QEMU: &vm.QEMU{Image: vm.Image{Path: filepath.Join(dir, "base.img")},
			Format: "raw", Accel: "tcg", Transport: "tcp", Qemu: filepath.Join(dir, "qemu")}}},
		VMs: hostd.VMs{StateDir: filepath.Join(t.TempDir(), "vms")},
		Manage: hostd.Manage{Address: "127.0.0.1:0", Cert: cert, Key: certKey, ClientCA: rt.CA(), DelegationCA: ca, Access: []hostd.ManageRule{
			{Users: []string{"alice", "delegated:token:*"}, Flavors: []string{"small"}}}}}, slog.New(slog.DiscardHandler))
	Must(t, err)
	t.Cleanup(h.Close)
	addr, stop, err := h.StartManage()
	Must(t, err)
	t.Cleanup(stop)
	hosts := func(cfg *mcp.Config) { cfg.Hosts, cfg.Runtimes = []mcp.Host{{Name: "host1", Address: addr}}, nil }

	c, log := local(t, rt, hosts)
	if l := c.must("vm_flavors", object{}); l["total"] != 1.0 {
		t.Fatalf("unexpected flavors %v", l)
	}
	m := c.must("vm_create", object{"flavor": "small", "ttl_minutes": 5})
	id, _ := m["runtime_id"].(string)
	if m["state"] != "running" || !strings.HasPrefix(id, "small-") {
		t.Fatalf("unexpected machine %v", m)
	}
	use := func(c *client) {
		t.Helper()
		ws := c.must("workspace_create", object{"runtime_id": id})
		c.must("file_write", object{"runtime_id": id, "workspace_id": ws["id"], "path": "f", "content": "inside"})
		e := c.must("exec_start", object{"runtime_id": id, "workspace_id": ws["id"], "command": []string{"cat", "f"}})
		c.must("exec_wait", object{"runtime_id": id, "execution_id": e["execution_id"]})
		if l := c.must("exec_logs", object{"runtime_id": id, "execution_id": e["execution_id"]}); !strings.Contains(fmt.Sprint(l), "inside") {
			t.Errorf("unexpected output %v", l)
		}
	}
	use(c)
	// Another server of the same user, i.e. after a restart.
	again, _ := local(t, rt, hosts)
	use(again)
	if l := again.must("runtime_list", object{}); l["total"] != 1.0 {
		t.Errorf("unexpected runtimes %v", l)
	}
	if _, e := c.machine("vm_create", object{"flavor": "none"}); !strings.HasPrefix(e, "NOT_FOUND") {
		t.Errorf("unexpected error %s", e)
	}
	c.must("vm_renew", object{"runtime_id": id, "ttl_minutes": 10})

	// Remote users: every one sees only its machines.
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	cfg := newConfig(rt)
	hosts(&cfg)
	cfg.Delegation.CA, cfg.Delegation.Key = ca, key
	cfg.HTTP.Authentication.Tokens = []identity.Token{{Name: "ann", SHA256: hash("a")}, {Name: "ben", SHA256: hash("b")}, {Name: "viewer", SHA256: hash("v")}}
	cfg.Access = integration.Access{{Users: []string{"token:ann", "token:ben"}, Runtimes: []string{"*"}, Allow: []string{"*"}},
		{Users: []string{"token:viewer"}, Runtimes: []string{"*"}, Allow: []string{"runtime.read"}}}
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
	ann, ben, viewer := dial("a"), dial("b"), dial("v")
	if n := viewer.names(); slices.Contains(n, "vm_create") || !slices.Contains(n, "vm_list") {
		t.Errorf("unexpected tools %v", n)
	}
	for _, x := range []*client{ann, ben} {
		if _, e := x.machine("vm_destroy", object{"runtime_id": id}); !strings.HasPrefix(e, "NOT_FOUND") {
			t.Errorf("machine of another user: %s", e)
		}
	}
	local := id
	id = ann.must("vm_create", object{"flavor": "small"})["runtime_id"].(string)
	use(ann)
	if l := ben.must("runtime_list", object{}); l["total"] != 0.0 {
		t.Errorf("machine visible to another user %v", l)
	}
	if _, e := ben.machine("workspace_create", object{"runtime_id": id}); !strings.HasPrefix(e, "NOT_FOUND") {
		t.Errorf("machine of another user: %s", e)
	}
	ann.must("vm_destroy", object{"runtime_id": id})
	c.must("vm_destroy", object{"runtime_id": local})
	if _, e := c.machine("workspace_create", object{"runtime_id": local}); !strings.HasPrefix(e, "NOT_FOUND") {
		t.Errorf("unexpected error %s", e)
	}
	if l := c.must("vm_list", object{}); l["total"] != 0.0 {
		t.Errorf("unexpected machines %v", l)
	}
	if n := Machines(t, dir); n != 2 {
		t.Errorf("unexpected machines %d", n)
	}
	for _, s := range []string{`"operation":"vm_create"`, `"runtime":"` + local + `"`} {
		if !strings.Contains(log.String(), s) {
			t.Errorf("%s not found in the log", s)
		}
	}
}
