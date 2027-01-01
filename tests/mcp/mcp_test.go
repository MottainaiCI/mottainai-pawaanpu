/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package mcp contains the tests of the MCP server with a real runtime.
package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/mcp"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/identity"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type object = map[string]any

type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *logBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type client struct {
	*testing.T
	*sdk.ClientSession
}

func newConfig(rt *Runtime) mcp.Config {
	return mcp.Config{Config: integration.Config{RuntimeCA: rt.CA(), Runtimes: []registry.Runtime{{ID: "vm1",
		Endpoint: registry.Endpoint{Transport: "tcp", Host: "127.0.0.1", Ports: registry.Ports(rt.Ports), ServerName: "127.0.0.1"}}}}}
}

func connect(t *testing.T, tr sdk.Transport) *client {
	s, err := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "1"}, nil).Connect(Context(t), tr, nil)
	Must(t, err)
	t.Cleanup(func() { s.Close() })
	return &client{t, s}
}

// local starts a server with the STDIO configuration.
func local(t *testing.T, rt *Runtime, modify func(*mcp.Config)) (*client, *logBuffer) {
	cfg, log := newConfig(rt), &logBuffer{}
	cfg.Local.Cert, cfg.Local.Key = rt.Files("alice")
	if modify != nil {
		modify(&cfg)
	}
	s, err := mcp.New(cfg, true, slog.New(slog.NewJSONHandler(log, nil)))
	Must(t, err)
	t.Cleanup(s.Close)
	a, b := sdk.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.ForUser(&identity.User{Name: "local"}).Run(ctx, a)
	return connect(t, b), log
}

func (c *client) tool(name string, args object) (object, string) {
	c.Helper()
	if name != "runtime_list" {
		args["runtime_id"] = "vm1"
	}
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

func (c *client) ok(name string, args object) object {
	c.Helper()
	ans, e := c.tool(name, args)
	if e != "" {
		c.Fatalf("%s: %s", name, e)
	}
	return ans
}

func (c *client) fails(name string, args object, code string) string {
	c.Helper()
	_, e := c.tool(name, args)
	if !strings.HasPrefix(e, code) {
		c.Errorf("%s: %q instead of %s", name, e, code)
	}
	return e
}

func (c *client) names() (ans []string) {
	l, err := c.ListTools(Context(c), nil)
	Must(c, err)
	for _, t := range l.Tools {
		ans = append(ans, t.Name)
	}
	return
}

func TestLifecycle(t *testing.T) {
	rt := Start(t, nil)
	c, log := local(t, rt, nil)
	names := c.names()
	for _, n := range strings.Fields(`runtime_list runtime_info runtime_health runtime_capabilities workspace_create workspace_list
		workspace_info workspace_destroy workspace_usage exec_start exec_status exec_wait exec_cancel exec_signal exec_list exec_logs
		file_list file_read file_write file_patch file_search file_stat file_remove file_checksum transfer_status transfer_cancel
		secret_list_references secret_attach secret_detach secret_status secret_revoke`) {
		if !slices.Contains(names, n) {
			t.Errorf("tool %s not available", n)
		}
	}
	if slices.Contains(names, "archive_upload") {
		t.Error("archive_upload available without directories and gateway")
	}
	if l := c.ok("runtime_list", object{}); l["total"] != 1.0 || strings.Contains(fmt.Sprint(l), "127.0.0.1") {
		t.Errorf("unexpected list %v", l)
	}
	c.ok("runtime_info", object{})
	c.ok("runtime_health", object{})
	ws := c.ok("workspace_create", object{"name": "w"})["id"].(string)

	c.ok("file_write", object{"workspace_id": ws, "path": "run.sh", "content": "#!/bin/sh\necho one\necho two\n", "executable": true})
	c.fails("file_patch", object{"workspace_id": ws, "path": "run.sh", "old_text": "echo", "new_text": "x"}, "INVALID_ARGUMENT: old_text is present 2 times")
	c.ok("file_patch", object{"workspace_id": ws, "path": "run.sh", "old_text": "echo two", "new_text": "sleep 0.5; echo due; exit 4"})
	if s := c.ok("file_stat", object{"workspace_id": ws, "path": "run.sh"}); s["mode"] != "0755" {
		t.Errorf("mode modified: %v", s)
	}
	if r := c.ok("file_read", object{"workspace_id": ws, "path": "run.sh"}); !strings.Contains(r["content"].(string), "echo due") || r["eof"] != true {
		t.Errorf("unexpected content %v", r)
	}
	c.fails("file_read", object{"workspace_id": ws, "path": "../../../etc/passwd"}, "INVALID_ARGUMENT")

	x := c.ok("exec_start", object{"workspace_id": ws, "command": []string{"./run.sh"}})
	if x["state"] != "running" {
		t.Errorf("unexpected state %v", x)
	}
	id := x["execution_id"]
	w := object{"done": false}
	for w["done"] != true {
		w = c.ok("exec_wait", object{"execution_id": id, "timeout_seconds": 1})
	}
	if w["exit_code"] != 4.0 || w["state"] != "exited" {
		t.Errorf("unexpected result %v", w)
	}
	if l := c.ok("exec_logs", object{"execution_id": id}); l["output"] != "one\ndue\n" {
		t.Errorf("unexpected output %v", l)
	}
	x = c.ok("exec_start", object{"workspace_id": ws, "command": []string{"sleep", "60"}})
	c.ok("exec_cancel", object{"execution_id": x["execution_id"]})
	if w = c.ok("exec_wait", object{"execution_id": x["execution_id"]}); w["state"] != "cancelled" {
		t.Errorf("unexpected state %v", w)
	}

	// Resources and prompts.
	r, err := c.ReadResource(Context(t), &sdk.ReadResourceParams{URI: fmt.Sprintf("pawaanpu://runtimes/vm1/executions/%s/logs", id)})
	Must(t, err)
	if !strings.Contains(r.Contents[0].Text, `one\ndue`) {
		t.Errorf("unexpected resource %s", r.Contents[0].Text)
	}
	r, err = c.ReadResource(Context(t), &sdk.ReadResourceParams{URI: fmt.Sprintf("pawaanpu://runtimes/vm1/executions/%s/logs?offset=19", id)})
	if err != nil || strings.Contains(r.Contents[0].Text, "one") {
		t.Errorf("offset not used: %v", err)
	}
	for _, u := range []string{"pawaanpu://runtimes/vm1", "pawaanpu://runtimes/vm1/capabilities", "pawaanpu://runtimes/vm1/workspaces/" + ws} {
		if _, err := c.ReadResource(Context(t), &sdk.ReadResourceParams{URI: u}); err != nil {
			t.Errorf("%s: %s", u, err)
		}
	}
	for _, u := range []string{"pawaanpu://runtimes/vm2", "pawaanpu://runtimes/vm1/files/etc/passwd", "file:///etc/passwd"} {
		if _, err := c.ReadResource(Context(t), &sdk.ReadResourceParams{URI: u}); err == nil {
			t.Errorf("%s readable", u)
		}
	}
	p, err := c.GetPrompt(Context(t), &sdk.GetPromptParams{Name: "debug_failed_execution", Arguments: map[string]string{"runtime_id": "vm1", "execution_id": "e1"}})
	Must(t, err)
	if m := p.Messages[0].Content.(*sdk.TextContent).Text; !strings.Contains(m, "e1") || strings.Contains(m, "{") {
		t.Errorf("unexpected prompt %s", m)
	}
	l, err := c.ListPrompts(Context(t), nil)
	if err != nil || len(l.Prompts) != 8 {
		t.Errorf("unexpected prompts %v", err)
	}
	c.ok("workspace_destroy", object{"workspace_id": ws, "force": true})
	if s := log.String(); !strings.Contains(s, `"operation":"exec_start"`) || strings.Contains(s, "echo due") {
		t.Error("unexpected audit")
	}
}

func TestOutputLimits(t *testing.T) {
	rt := Start(t, nil)
	c, _ := local(t, rt, func(c *mcp.Config) { c.Limits.OutputBytes, c.Limits.WriteBytes, c.Limits.Items = 1000, 2000, 5 })
	ws := c.ok("workspace_create", object{})["id"].(string)
	x := c.ok("exec_start", object{"workspace_id": ws, "command": []string{"sh", "-c",
		"seq 1 5000; head -c 100000 /dev/zero | tr '\\0' 'è' > /dev/null; printf 'a\\0b' > bin; seq 1 5000 > text; for i in 1 2 3 4 5 6 7 8; do touch f$i; done; echo last"}})["execution_id"]
	c.ok("exec_wait", object{"execution_id": x})
	l := c.ok("exec_logs", object{"execution_id": x, "max_bytes": 1 << 30})
	if o := l["output"].(string); len(o) > 1000 || !strings.HasSuffix(o, "last\n") || l["skipped"] != true || l["eof"] != true {
		t.Errorf("unexpected tail (%d bytes) %v", len(o), l)
	}
	// All the output, a page at a time.
	all, offset := "", 0.0
	for i := 0; ; i++ {
		l = c.ok("exec_logs", object{"execution_id": x, "offset": offset})
		all, offset = all+l["output"].(string), l["next_offset"].(float64)
		if l["truncated"] == true {
			break // Records bigger than the limit.
		}
		if l["eof"] == true {
			if !strings.HasPrefix(all, "1\n2\n") || !strings.HasSuffix(all, "5000\nlast\n") {
				t.Errorf("incomplete output, %d bytes", len(all))
			}
			break
		}
		if i > 100 {
			t.Fatal("endless output")
		}
	}
	if r := c.ok("file_read", object{"workspace_id": ws, "path": "bin"}); r["binary"] != true || r["content"] != nil {
		t.Errorf("binary content returned: %v", r)
	}
	r := c.ok("file_read", object{"workspace_id": ws, "path": "text", "offset": 10})
	if s := r["content"].(string); len(s) != 1000 || !strings.HasPrefix(s, "6\n7\n") || r["eof"] == true {
		t.Errorf("unexpected content %v", r)
	}
	if e := c.ok("file_list", object{"workspace_id": ws}); len(e["entries"].([]any)) != 5 || e["total"] != 10.0 || e["truncated"] != true {
		t.Errorf("unexpected entries %v", e)
	}
	c.fails("file_write", object{"workspace_id": ws, "path": "x", "content": strings.Repeat("x", 3000)}, "INVALID_ARGUMENT")
}

func TestSecrets(t *testing.T) {
	rt := Start(t, nil)
	c, log := local(t, rt, nil)
	s, err := rt.Client("alice").Secrets.Inject(Context(t), "token", []byte("s3cr3t-value"), time.Minute)
	Must(t, err)
	ws := c.ok("workspace_create", object{})["id"].(string)
	x := c.ok("exec_start", object{"workspace_id": ws, "command": []string{"sh", "-c", "echo ${#T}; sleep 2"}, "secret_env": object{"T": s.ID}})
	c.ok("secret_attach", object{"secret_id": s.ID, "execution_id": x["execution_id"], "file": "t"})
	all := fmt.Sprint(c.ok("secret_list_references", object{}), c.ok("secret_status", object{"secret_id": s.ID}))
	c.ok("secret_detach", object{"secret_id": s.ID, "execution_id": x["execution_id"]})
	c.ok("exec_cancel", object{"execution_id": x["execution_id"]})
	c.ok("secret_revoke", object{"secret_id": s.ID})
	if !strings.Contains(all, s.ID) || strings.Contains(all+log.String(), "s3cr3t") {
		t.Errorf("unexpected references %s", all)
	}
	// The secrets of the others can't be used.
	other, err := rt.Client("bob").Secrets.Inject(Context(t), "token", []byte("x"), time.Minute)
	Must(t, err)
	c.fails("exec_start", object{"workspace_id": ws, "command": []string{"env"}, "secret_env": object{"T": other.ID}}, "NOT_FOUND")
	for _, n := range c.names() {
		if strings.Contains(n, "inject") || strings.Contains(n, "secret_read") {
			t.Errorf("tool %s with secret values", n)
		}
	}
}

func TestArchives(t *testing.T) {
	rt := Start(t, nil)
	dir := t.TempDir()
	Must(t, os.MkdirAll(filepath.Join(dir, "project"), 0755))
	Must(t, os.WriteFile(filepath.Join(dir, "project", "big"), bytes.Repeat([]byte("x"), 5<<20), 0644))
	Must(t, os.Symlink("/etc", filepath.Join(dir, "etc")))
	c, _ := local(t, rt, func(c *mcp.Config) {
		c.Local.Roots = []mcp.Root{{Name: "work", Path: dir}, {Name: "ro", Path: dir, ReadOnly: true}}
	})
	ws := c.ok("workspace_create", object{})["id"].(string)
	wait := func(id any) {
		t.Helper()
		Eventually(t, "transfer", func() bool {
			return c.ok("transfer_status", object{"transfer_id": id})["state"] == "TRANSFER_STATE_COMPLETED"
		})
	}
	wait(c.ok("archive_upload", object{"workspace_id": ws, "source": "work:project", "destination": "src"})["transfer_id"])
	wait(c.ok("archive_fetch", object{"workspace_id": ws, "source": "src", "destination": "work:new/out"})["transfer_id"])
	Eventually(t, "files", func() bool {
		i, err := os.Stat(filepath.Join(dir, "new/out/big"))
		return err == nil && i.Size() == 5<<20
	})
	// On existing directories the files are merged.
	Must(t, os.WriteFile(filepath.Join(dir, "new/out/mine"), []byte("x"), 0600))
	Must(t, os.Remove(filepath.Join(dir, "new/out/big")))
	for _, d := range []string{"work:new/out", "work"} {
		wait(c.ok("archive_fetch", object{"workspace_id": ws, "source": "src", "destination": d})["transfer_id"])
	}
	Eventually(t, "merge", func() bool {
		for _, n := range []string{"new/out/big", "new/out/mine", "big", "project/big"} {
			if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
				return false
			}
		}
		l, _ := filepath.Glob(filepath.Join(dir, "new", ".pawaanpu-*"))
		m, _ := filepath.Glob(filepath.Join(dir, ".pawaanpu-*"))
		return len(l)+len(m) == 0
	})
	for _, s := range []string{"work:../x", "work:/etc", "work:etc", "other:x", "/etc", "ro:out"} {
		c.fails("archive_fetch", object{"workspace_id": ws, "destination": s}, "INVALID_ARGUMENT")
	}
	c.fails("archive_upload", object{"workspace_id": ws, "source": "work:etc"}, "INVALID_ARGUMENT")
}

type bearer struct {
	token string
	base  http.RoundTripper
}

func (b *bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

// Remote clients: every one has its tools and its identity on the runtime.
func TestHTTP(t *testing.T) {
	ca, key := Delegation(t)
	rt := Start(t, func(c *config.Config) { c.TLSProfiles["default-mtls"].DelegationCA = ca })
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	cfg := newConfig(rt)
	cfg.Delegation.CA, cfg.Delegation.Key, cfg.GatewayURL = ca, key, "https://gateway.example"
	cfg.HTTP.Authentication.Tokens = []identity.Token{{Name: "alice", SHA256: hash("a")}, {Name: "bob", SHA256: hash("b")}, {Name: "viewer", SHA256: hash("v")}}
	cfg.Access = integration.Access{{Users: []string{"token:alice", "token:bob"}, Runtimes: []string{"vm1"}, Allow: []string{"*"}, Deny: []string{"secrets.*"}},
		{Users: []string{"token:viewer"}, Runtimes: []string{"vm1"}, Allow: []string{"runtime.read", "execution.read"}}}
	cfg.Tools = []string{"runtime_*", "workspace_*", "exec_*", "archive_*", "secret_*"}
	s, err := mcp.New(cfg, false, slog.New(slog.DiscardHandler))
	Must(t, err)
	defer s.Close()
	h, err := s.Handler()
	Must(t, err)
	srv := httptest.NewServer(h)
	defer srv.Close()
	dial := func(token string) *client {
		return connect(t, &sdk.StreamableClientTransport{Endpoint: srv.URL + "/mcp", DisableStandaloneSSE: true,
			HTTPClient: &http.Client{Transport: &bearer{token, http.DefaultTransport}}})
	}
	alice, bob, viewer := dial("a"), dial("b"), dial("v")
	ws := alice.ok("workspace_create", object{})
	if ws["owner"] != "delegated:token:alice" {
		t.Errorf("unexpected owner %v", ws)
	}
	bob.fails("workspace_info", object{"workspace_id": ws["id"]}, "NOT_FOUND")
	if n := alice.names(); slices.Contains(n, "file_read") || slices.Contains(n, "secret_attach") || !slices.Contains(n, "exec_start") {
		t.Errorf("unexpected tools %v", n)
	}
	n := viewer.names()
	slices.Sort(n)
	if strings.Join(n, " ") != "exec_list exec_status exec_wait runtime_capabilities runtime_health runtime_info runtime_list" {
		t.Errorf("unexpected tools %v", n)
	}
	// A tool not listed can't be called.
	if r, err := viewer.CallTool(Context(t), &sdk.CallToolParams{Name: "exec_start", Arguments: object{"runtime_id": "vm1",
		"workspace_id": ws["id"], "command": []string{"id"}}}); err == nil && !r.IsError {
		t.Error("tool not permitted executed")
	}
	alice.fails("exec_start", object{"workspace_id": ws["id"], "command": []string{"id"}, "secret_env": object{"A": "sec-1"}}, "PERMISSION_DENIED")
	if r := fmt.Sprint(alice.ok("archive_fetch", object{"workspace_id": ws["id"], "source": "out"})); !strings.Contains(r, "https://gateway.example/api/v1/runtimes/vm1/transfers") {
		t.Errorf("unexpected reference %s", r)
	}
	for _, token := range []string{"", "x"} {
		req, err := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader("{}"))
		Must(t, err)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		Must(t, err)
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Errorf("unexpected status %d", resp.StatusCode)
		}
	}
	cfg.Local.Roots = []mcp.Root{{Name: "x", Path: t.TempDir()}}
	if _, err := mcp.New(cfg, false, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("local directories available for the remote clients")
	}
}

// The policy of the runtime can't be bypassed by the MCP server.
func TestRuntimePolicy(t *testing.T) {
	rt := Start(t, func(c *config.Config) {
		c.Policies = map[string]*config.PolicyConfig{"nofiles": {Allow: []string{"*"}, Deny: []string{"filesystem.*"}}}
		c.Transports.TCP.Access.Policy = "nofiles"
	})
	c, _ := local(t, rt, nil)
	ws := c.ok("workspace_create", object{})["id"]
	c.fails("file_list", object{"workspace_id": ws}, "PERMISSION_DENIED")
}
