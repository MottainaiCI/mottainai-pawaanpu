/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package gateway contains the tests of the REST gateway with a real runtime.
package gateway

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/gateway"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/identity"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"github.com/coder/websocket"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type buffer struct {
	mu chan struct{}
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu <- struct{}{}
	defer func() { <-b.mu }()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu <- struct{}{}
	defer func() { <-b.mu }()
	return b.b.String()
}

type env struct {
	*testing.T
	rt  *Runtime
	url string
	log *buffer
	s   *gateway.Server
}

func hash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// start creates a runtime (vm1) and a gateway with two users, alice and bob,
// and the user limited, that can only read.
func start(t *testing.T, runtime func(*config.Config), modify func(*env, *gateway.Config)) *env {
	ca, key := Delegation(t)
	e := &env{T: t, log: &buffer{mu: make(chan struct{}, 1)}}
	e.rt = Start(t, func(c *config.Config) {
		p := c.TLSProfiles["default-mtls"]
		p.DelegationCA = ca
		if runtime != nil {
			runtime(c)
		}
	})
	cert, k := e.rt.Files("server")
	cfg := gateway.Config{Address: "127.0.0.1:0", Cert: cert, Key: k,
		Authentication: identity.Config{ClientCA: e.rt.CA(), Tokens: []identity.Token{
			{Name: "alice", SHA256: hash("alice-token"), Groups: []string{"dev"}}, {Name: "bob", SHA256: hash("bob-token"), Groups: []string{"dev"}},
			{Name: "limited", SHA256: hash("limited-token")}, {Name: "nobody", SHA256: hash("nobody-token")},
			{Name: "old", SHA256: hash("old-token"), Expires: time.Now().Add(-time.Hour)}}},
		Config: integration.Config{RuntimeCA: e.rt.CA(),
			Runtimes: []registry.Runtime{{ID: "vm1", Labels: map[string]string{"os": "macaroni"},
				Endpoint: registry.Endpoint{Transport: "tcp", Host: "127.0.0.1", Ports: registry.Ports(e.rt.Ports), ServerName: "127.0.0.1"}}},
			Access: integration.Access{{Groups: []string{"token:dev"}, Runtimes: []string{"*"}, Allow: []string{"*"}},
				{Users: []string{"token:limited"}, Runtimes: []string{"vm1"}, Allow: []string{"runtime.read", "workspace.read"}}}}}
	cfg.Delegation.CA, cfg.Delegation.Key = ca, key
	if modify != nil {
		modify(e, &cfg)
	}
	var err error
	e.s, err = gateway.Start(cfg, slog.New(slog.NewJSONHandler(e.log, nil)))
	Must(t, err)
	t.Cleanup(e.s.Close)
	e.url = "https://" + e.s.Address()
	return e
}

func (e *env) client(certs ...tls.Certificate) *http.Client {
	data, err := os.ReadFile(e.rt.CA())
	Must(e, err)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(data)
	t := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: certs}}
	e.Cleanup(t.CloseIdleConnections)
	return &http.Client{Transport: t}
}

func (e *env) do(user, method, path string, body io.Reader, headers ...string) *http.Response {
	e.Helper()
	req, err := http.NewRequestWithContext(Context(e), method, e.url+path, body)
	Must(e, err)
	if user != "" {
		req.Header.Set("Authorization", "Bearer "+user+"-token")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := e.client().Do(req)
	Must(e, err)
	e.Cleanup(func() { resp.Body.Close() })
	return resp
}

type object = map[string]interface{}

// call executes a JSON request on vm1 and verifies the status.
func (e *env) call(user, method, path string, body interface{}, status int, headers ...string) object {
	e.Helper()
	var in io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		Must(e, err)
		in = bytes.NewReader(data)
	}
	resp := e.do(user, method, "/api/v1/runtimes/vm1"+path, in, headers...)
	data, err := io.ReadAll(resp.Body)
	Must(e, err)
	if resp.StatusCode != status {
		e.Fatalf("%s %s: status %d instead of %d: %s", method, path, resp.StatusCode, status, data)
	}
	ans := object{}
	if len(data) > 0 {
		Must(e, json.Unmarshal(data, &ans))
	}
	return ans
}

func (e *env) workspace(user string) string {
	e.Helper()
	return e.call(user, "POST", "/workspaces", object{"name": "test"}, 201)["id"].(string)
}

func (e *env) shell(user, ws, script string) string {
	e.Helper()
	return e.call(user, "POST", "/executions", object{"workspace_id": ws, "command": []string{"sh", "-c", script}}, 202)["id"].(string)
}

func archive(t *testing.T, files map[string]string) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for n, c := range files {
		Must(t, w.WriteHeader(&tar.Header{Name: n, Mode: 0644, Size: int64(len(c)), Typeflag: tar.TypeReg}))
		_, err := io.WriteString(w, c)
		Must(t, err)
	}
	Must(t, w.Close())
	return b.Bytes()
}

// The complete workflow of a build with only HTTP.
func TestWorkflow(t *testing.T) {
	e := start(t, nil, nil)
	resp := e.do("alice", "GET", "/api/v1/runtimes?label.os=macaroni", nil)
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"id":"vm1"`) || strings.Contains(string(data), "127.0.0.1") {
		t.Errorf("unexpected runtimes %s", data)
	}
	e.call("alice", "GET", "/health", nil, 200)
	if c := e.call("alice", "GET", "/capabilities", nil, 200); c["protocol_version"] == "" {
		t.Error("capabilities not available")
	}
	rt := e.call("alice", "GET", "", nil, 200)
	if rt["status"] != "online" || rt["info"].(object)["instance_id"] != e.rt.Agent.Core().InstanceID {
		t.Errorf("unexpected runtime %v", rt)
	}
	ws := e.workspace("alice")
	if o := e.call("alice", "GET", "/workspaces/"+ws, nil, 200)["owner"]; o != "delegated:token:alice" {
		t.Errorf("unexpected owner %v", o)
	}
	session := e.call("alice", "POST", "/sessions", nil, 201)["id"].(string)
	files := "/workspaces/" + ws + "/files"
	resp = e.do("alice", "PUT", "/api/v1/runtimes/vm1"+files+"/content?path=build.sh&mode=493", strings.NewReader("#!/bin/sh\nmkdir out; echo done > out/result\n"))
	if resp.StatusCode != 204 {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}
	x := e.call("alice", "POST", "/executions", object{"workspace_id": ws, "command": []string{"./build.sh"}}, 202)["id"].(string)
	// The end of the session doesn't stop the execution.
	e.call("alice", "DELETE", "/sessions/"+session, nil, 204)
	if w := e.call("alice", "GET", "/executions/"+x+"/wait", nil, 200); w["exit_code"] != 0.0 {
		t.Errorf("build failed: %v", w)
	}
	e.call("alice", "POST", files+"/rename", object{"source": "out/result", "destination": "out/final"}, 204)
	e.call("alice", "POST", files+"/directories", object{"path": "a/b"}, 204)
	if l := e.call("alice", "GET", files+"/search?pattern=fin*", nil, 200)["entries"].([]interface{}); len(l) != 1 {
		t.Errorf("unexpected entries %v", l)
	}
	if c := e.call("alice", "GET", files+"/checksum?path=out/final", nil, 200); c["sha256"] != hash("done\n") {
		t.Errorf("unexpected checksum %v", c)
	}
	e.call("alice", "GET", files+"/stat?path=../../etc/passwd", nil, 400)
	e.call("alice", "DELETE", files+"?path=out&recursive=true", nil, 204)
	e.call("alice", "PATCH", "/workspaces/"+ws, object{"set_labels": object{"k": "v"}}, 200)
	e.call("alice", "GET", "/workspaces/"+ws+"/usage", nil, 200)
	e.call("alice", "DELETE", "/workspaces/"+ws, nil, 204)
	e.call("alice", "GET", "/workspaces/"+ws, nil, 404)
}

func TestTransfers(t *testing.T) {
	e := start(t, nil, nil)
	ws := e.workspace("alice")
	tr := e.call("alice", "POST", "/transfers", object{"direction": "upload", "workspace_id": ws, "path": "src"}, 201)
	id := tr["id"].(string)
	// The transfers of the others don't exist.
	e.call("bob", "GET", "/transfers/"+id, nil, 404)
	big := strings.Repeat("pawaanpu", 1<<20) // 8 MiB
	resp := e.do("alice", "PUT", tr["content_url"].(string), bytes.NewReader(archive(t, map[string]string{"a": "hello", "big": big})))
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(data), `"state":"completed"`) {
		t.Fatalf("upload failed: %d %s", resp.StatusCode, data)
	}
	// Only once.
	if resp := e.do("alice", "PUT", tr["content_url"].(string), strings.NewReader("")); resp.StatusCode != 409 {
		t.Errorf("content accepted twice: %d", resp.StatusCode)
	}
	resp = e.do("alice", "GET", "/api/v1/runtimes/vm1/workspaces/"+ws+"/files/content?path=src/big", nil)
	if data, err := io.ReadAll(resp.Body); err != nil || string(data) != big {
		t.Errorf("content different, %d bytes, %v", len(data), err)
	}
	tr = e.call("alice", "POST", "/transfers", object{"direction": "fetch", "workspace_id": ws, "path": "src"}, 201)
	resp = e.do("alice", "GET", tr["content_url"].(string), nil)
	if resp.StatusCode != 200 {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}
	r, found := tar.NewReader(resp.Body), 0
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		Must(t, err)
		if h.Typeflag == tar.TypeReg {
			found++
		}
	}
	if found != 2 {
		t.Errorf("%d files", found)
	}
	// An error before the content has its status.
	tr = e.call("alice", "POST", "/transfers", object{"direction": "fetch", "workspace_id": ws, "path": "missing"}, 201)
	if resp = e.do("alice", "GET", tr["content_url"].(string), nil); resp.StatusCode != 404 {
		t.Errorf("unexpected status %d", resp.StatusCode)
	}
	if s := e.call("alice", "GET", "/transfers/"+tr["id"].(string), nil, 200); s["state"] != "failed" {
		t.Errorf("unexpected state %v", s)
	}
	// An interrupted upload doesn't publish anything.
	tr = e.call("alice", "POST", "/transfers", object{"direction": "upload", "workspace_id": ws, "path": "partial", "policy": "fail_if_exists"}, 201)
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(Context(t))
	req, err := http.NewRequestWithContext(ctx, "PUT", e.url+tr["content_url"].(string), pr)
	Must(t, err)
	req.Header.Set("Authorization", "Bearer alice-token")
	go func() {
		pw.Write(archive(t, map[string]string{"a": big})[:4<<20])
		cancel()
		// The client waits for the end of the body also if it's cancelled.
		pw.CloseWithError(context.Canceled)
	}()
	if _, err := e.client().Do(req); err == nil {
		t.Error("interrupted request completed")
	}
	Eventually(t, "transfer failed", func() bool {
		return e.call("alice", "GET", "/transfers/"+tr["id"].(string), nil, 200)["state"] == "failed"
	})
	e.call("alice", "GET", "/workspaces/"+ws+"/files/stat?path=partial", nil, 404)
	// Cancellation before the content.
	tr = e.call("alice", "POST", "/transfers", object{"direction": "upload", "workspace_id": ws}, 201)
	if s := e.call("alice", "DELETE", "/transfers/"+tr["id"].(string), nil, 202); s["state"] != "cancelled" {
		t.Errorf("unexpected state %v", s)
	}
}

func TestExecutions(t *testing.T) {
	e := start(t, nil, nil)
	ws := e.workspace("alice")
	sec := e.call("alice", "POST", "/secrets", object{"name": "token", "value": base64.StdEncoding.EncodeToString([]byte("s3cr3t-value"))}, 201)
	x := e.call("alice", "POST", "/executions", object{"workspace_id": ws, "env": object{"A": "1"},
		"command": []string{"sh", "-c", `echo "$A ${#T}"; for i in 1 2 3; do echo $i; sleep 0.2; done; exit 3`},
		"secrets": []object{{"secret_id": sec["id"], "env": "T"}}}, 202)
	id := x["id"].(string)
	e.call("bob", "GET", "/executions/"+id, nil, 404)
	e.call("alice", "GET", "/executions/"+id+"/wait?timeout=50ms", nil, 202)
	if w := e.call("alice", "GET", "/executions/"+id+"/wait", nil, 200); w["exit_code"] != 3.0 {
		t.Errorf("unexpected result %v", w)
	}
	resp := e.do("alice", "GET", "/api/v1/runtimes/vm1/executions/"+id+"/logs", nil, "Accept", "text/plain")
	if out, _ := io.ReadAll(resp.Body); string(out) != "1 12\n1\n2\n3\n" {
		t.Errorf("unexpected output %q", out)
	}
	p := e.call("alice", "GET", "/executions/"+id+"/logs", nil, 200)
	if p = e.call("alice", "GET", "/executions/"+id+"/logs?offset="+p["next_offset"].(string), nil, 200); p["eof"] != true {
		t.Errorf("unexpected page %v", p)
	}
	// SSE, interrupted and resumed.
	id = e.shell("alice", ws, "for i in 1 2 3 4 5 6; do echo $i; sleep 0.1; done")
	out, last := "", ""
	read := func(max int) (end bool) {
		headers := []string{"Accept", "text/event-stream"}
		if last != "" {
			headers = append(headers, "Last-Event-ID", last)
		}
		resp := e.do("alice", "GET", "/api/v1/runtimes/vm1/executions/"+id+"/logs", nil, headers...)
		defer resp.Body.Close()
		s := bufio.NewScanner(resp.Body)
		for s.Scan() {
			switch k, v, _ := strings.Cut(s.Text(), ": "); k {
			case "id":
				last = v
			case "event":
				end = v == "end"
			case "data":
				var m struct{ Chunk *struct{ Data []byte } }
				Must(t, json.Unmarshal([]byte(v), &m))
				if m.Chunk != nil {
					out += string(m.Chunk.Data)
				}
				if max--; max == 0 || end {
					return
				}
			}
		}
		return
	}
	if read(2) {
		t.Error("stream finished too early")
	}
	if !read(0) || out != "1\n2\n3\n4\n5\n6\n" {
		t.Errorf("unexpected output %q", out)
	}
	// Cancellation and signals.
	id = e.shell("alice", ws, "sleep 60")
	e.call("alice", "DELETE", "/executions/"+id, nil, 202)
	if w := e.call("alice", "GET", "/executions/"+id+"/wait", nil, 200); w["state"] != "EXECUTION_STATE_CANCELLED" {
		t.Errorf("unexpected state %v", w)
	}
	e.call("alice", "DELETE", "/workspaces/"+ws+"?force=true", nil, 204)
	if l := e.log.String(); strings.Contains(l, "s3cr3t") || strings.Contains(l, "alice-token") ||
		!strings.Contains(l, `"user":"token:alice"`) {
		t.Error("secrets on the log, or users not available")
	}
}

// The errors of the body of a secret don't contain its value.
func TestSecretErrors(t *testing.T) {
	e := start(t, nil, nil)
	a := e.call("alice", "POST", "/secrets", object{"name": "x", "value": "not base64 s3cr3t!"}, 400)
	if strings.Contains(fmt.Sprint(a), "s3cr3t") {
		t.Errorf("value on the error: %v", a)
	}
}

func TestEvents(t *testing.T) {
	e := start(t, nil, nil)
	resp := e.do("alice", "GET", "/api/v1/runtimes/vm1/events?type=workspace.*", nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("unexpected answer %d", resp.StatusCode)
	}
	ws := e.workspace("alice")
	e.workspace("bob") // Not visible.
	next := func(s *bufio.Scanner) (id, data string) {
		for s.Scan() {
			if k, v, _ := strings.Cut(s.Text(), ": "); k == "id" {
				id = v
			} else if k == "data" {
				return id, v
			}
		}
		t.Fatal("stream interrupted")
		return
	}
	s := bufio.NewScanner(resp.Body)
	id, data := next(s)
	if !strings.Contains(data, ws) {
		t.Errorf("unexpected event %s", data)
	}
	resp.Body.Close()
	other := e.workspace("alice")
	resp = e.do("alice", "GET", "/api/v1/runtimes/vm1/events?type=workspace.*", nil, "Last-Event-ID", id)
	if _, data = next(bufio.NewScanner(resp.Body)); !strings.Contains(data, other) {
		t.Errorf("event lost or duplicated: %s", data)
	}
}

func TestTerminal(t *testing.T) {
	e := start(t, nil, nil)
	ws := e.workspace("alice")
	id := e.call("alice", "POST", "/executions", object{"workspace_id": ws, "tty": true, "stdin": true,
		"command": []string{"sh"}, "terminal_size": object{"rows": 24, "cols": 80}}, 202)["id"].(string)
	url := "wss" + strings.TrimPrefix(e.url, "https") + "/api/v1/runtimes/vm1/executions/" + id + "/terminal"
	dial := func(headers http.Header) (*websocket.Conn, *http.Response, error) {
		headers.Set("Authorization", "Bearer alice-token")
		return websocket.Dial(Context(t), url, &websocket.DialOptions{HTTPClient: e.client(), HTTPHeader: headers,
			Subprotocols: []string{"pawaanpu.terminal.v1"}})
	}
	// A page of another site can't use the credentials of the browser.
	if _, resp, err := dial(http.Header{"Origin": {"https://evil.example"}}); err == nil || resp.StatusCode != 403 {
		t.Errorf("other origin accepted: %v", err)
	}
	c, _, err := dial(http.Header{})
	Must(t, err)
	defer c.CloseNow()
	ctx := Context(t)
	Must(t, c.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","rows":33,"cols":99}`)))
	Must(t, c.Write(ctx, websocket.MessageBinary, []byte("stty size; exit 7\n")))
	out := ""
	for {
		kind, data, err := c.Read(ctx)
		Must(t, err)
		if kind == websocket.MessageBinary {
			if data[0] != 3 {
				t.Errorf("unexpected stream %d", data[0])
			}
			out += string(data[1:])
			continue
		}
		if !strings.Contains(string(data), `"exit_code":7`) || !strings.Contains(out, "33 99") {
			t.Errorf("unexpected end %s, output %q", data, out)
		}
		break
	}
}

func TestAuthorization(t *testing.T) {
	e := start(t, nil, nil)
	for _, u := range []string{"", "wrong", "old"} {
		if a := e.call(u, "GET", "/workspaces", nil, 401); strings.Contains(fmt.Sprint(a), "expired") {
			t.Error("the error contains the details")
		}
	}
	// Without a rule the runtime doesn't exist.
	e.call("nobody", "GET", "", nil, 404)
	e.call("nobody", "GET", "/workspaces", nil, 404)
	e.call("limited", "GET", "/workspaces", nil, 200)
	e.call("limited", "POST", "/workspaces", object{}, 403)
	ws := e.workspace("alice")
	e.call("limited", "POST", "/transfers", object{"direction": "fetch", "workspace_id": ws}, 403)
	e.call("bob", "GET", "/workspaces/"+ws, nil, 404)
	e.call("bob", "GET", "/workspaces/"+ws+"/files", nil, 404)
	// Client certificate.
	cert, key := e.rt.Files("carol")
	pair, err := tls.LoadX509KeyPair(cert, key)
	Must(t, err)
	resp, err := e.client(pair).Get(e.url + "/api/v1/runtimes")
	Must(t, err)
	defer resp.Body.Close()
	if data, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || strings.Contains(string(data), "vm1") {
		t.Errorf("unexpected answer %d %s", resp.StatusCode, data)
	}
	// Bodies.
	e.call("alice", "POST", "/workspaces", object{"name": strings.Repeat("x", 2<<20)}, 413)
	e.call("alice", "POST", "/workspaces", object{"unknown": 1}, 400)
	e.call("alice", "POST", "/workspaces", object{"name": "x"}, 415, "Content-Type", "text/plain")
	e.call("alice", "POST", "/workspaces", object{"name": "x"}, 403, "Sec-Fetch-Site", "cross-site")
	// Idempotency.
	a := e.call("alice", "POST", "/workspaces", object{"name": "x"}, 201, "Idempotency-Key", "k1")
	if b := e.call("alice", "POST", "/workspaces", object{"name": "x"}, 201, "Idempotency-Key", "k1"); a["id"] != b["id"] {
		t.Error("workspace duplicated")
	}
}

// The policy of the runtime is enforced also if the gateway permits everything.
func TestRuntimePolicy(t *testing.T) {
	e := start(t, func(c *config.Config) {
		c.Policies = map[string]*config.PolicyConfig{"read": {Allow: []string{"runtime.read", "workspace.read"}}}
		c.Transports.TCP.Access.DelegatedPolicy = "read"
	}, nil)
	e.call("alice", "GET", "/workspaces", nil, 200)
	e.call("alice", "POST", "/workspaces", object{}, 403)
}

func TestLimits(t *testing.T) {
	e := start(t, nil, func(_ *env, c *gateway.Config) { c.Limits.UserEvents = 1 })
	first := e.do("alice", "GET", "/api/v1/runtimes/vm1/events", nil)
	if first.StatusCode != 200 {
		t.Fatal(first.Status)
	}
	if r := e.do("alice", "GET", "/api/v1/runtimes/vm1/events", nil); r.StatusCode != 429 {
		t.Errorf("limit not applied: %d", r.StatusCode)
	}
	// The other planes and the other users aren't limited.
	e.workspace("alice")
	if r := e.do("bob", "GET", "/api/v1/runtimes/vm1/events", nil); r.StatusCode != 200 {
		t.Errorf("unexpected status %d", r.StatusCode)
	}
}

func TestOIDC(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	Must(t, err)
	mux := http.NewServeMux()
	idp := httptest.NewServer(mux)
	defer idp.Close()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(object{"issuer": idp.URL, "jwks_uri": idp.URL + "/keys"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	e := start(t, nil, func(_ *env, c *gateway.Config) {
		c.Authentication.OIDC = []identity.OIDC{{Issuer: idp.URL, Audience: "pawaanpu", RequiredScopes: []string{"runtime"}}}
		c.Access = append(c.Access, &integration.Rule{Groups: []string{"oidc:builders"}, Runtimes: []string{"vm1"}, Allow: []string{"workspace.*", "runtime.read"}})
	})
	token := func(k *rsa.PrivateKey, claims object) string {
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
		Must(t, err)
		all := object{"iss": idp.URL, "aud": "pawaanpu", "sub": "org/dave", "exp": time.Now().Add(time.Hour).Unix(),
			"scope": "openid runtime", "groups": []string{"builders"}}
		for n, v := range claims {
			all[n] = v
		}
		ans, err := jwt.Signed(s).Claims(all).Serialize()
		Must(t, err)
		return "Bearer " + ans
	}
	if w := e.call("", "POST", "/workspaces", object{}, 201, "Authorization", token(key, nil)); w["owner"] != "delegated:oidc:org/dave" {
		t.Errorf("unexpected owner %v", w["owner"])
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	Must(t, err)
	for name, tk := range map[string]string{
		"signature": token(other, nil), "audience": token(key, object{"aud": "x"}), "issuer": token(key, object{"iss": "https://x"}),
		"expired": token(key, object{"exp": time.Now().Add(-time.Hour).Unix()}), "scope": token(key, object{"scope": "openid"}),
	} {
		t.Run(name, func(t *testing.T) { e.call("", "GET", "/workspaces", nil, 401, "Authorization", tk) })
	}
	e.call("", "GET", "/workspaces", nil, 404, "Authorization", token(key, object{"groups": []string{"others"}}))
	// The streams end with the token.
	resp := e.do("", "GET", "/api/v1/runtimes/vm1/workspaces", nil, "Authorization", token(key, object{"exp": time.Now().Add(2 * time.Second).Unix()}))
	if resp.StatusCode != 200 {
		t.Errorf("unexpected status %d", resp.StatusCode)
	}
}

// Dynamic registration of a runtime.
func TestRegistration(t *testing.T) {
	e := start(t, nil, func(e *env, c *gateway.Config) {
		c.Registrars = []gateway.Registrar{{Users: []string{"mtls:relay-*"}, Runtimes: []string{"build-*", "vm1"}}}
	})
	two := StartNamed(t, "build-1", e.rt, func(c *config.Config) {
		c.TLSProfiles["default-mtls"].DelegationCA = e.rt.Agent.Core().Config.TLSProfiles["default-mtls"].DelegationCA
	})
	announce := func(name, id string, rt *Runtime) (context.CancelFunc, chan struct{}) {
		cert, key := e.rt.Files(name)
		a, err := registry.NewAnnouncer(registry.AnnounceConfig{URL: e.url, Cert: cert, Key: key, CA: e.rt.CA(), Host: "localhost"},
			func() []registry.Runtime {
				return []registry.Runtime{{ID: id, Labels: map[string]string{"location": "dc1"},
					Endpoint: registry.Endpoint{Transport: "tcp", Host: "localhost", Ports: registry.Ports(rt.Ports)}}}
			}, slog.New(slog.DiscardHandler))
		Must(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { a.Run(ctx); close(done) }()
		t.Cleanup(cancel)
		return cancel, done
	}
	path := "/api/v1/runtimes/build-1/workspaces"
	stop, done := announce("relay-1", "build-1", two)
	Eventually(t, "registration", func() bool { return e.do("alice", "GET", path, nil).StatusCode == 200 })
	// Neither a static runtime nor that of another registrar can be replaced.
	count := func(s string) int { return strings.Count(e.log.String(), s) }
	announce("relay-2", "build-1", e.rt)
	Eventually(t, "conflict", func() bool { return count(`"status":409`) == 1 })
	announce("relay-3", "vm1", two)
	Eventually(t, "conflict", func() bool { return count(`"status":409`) == 2 })
	announce("intruder", "build-7", two)
	Eventually(t, "refused", func() bool { return count(`"status":403`) == 1 })
	stop()
	<-done
	if s := e.do("alice", "GET", path, nil).StatusCode; s != 404 {
		t.Errorf("runtime still registered: %d", s)
	}
}

func TestIsolationProfiles(t *testing.T) {
	e := start(t, func(c *config.Config) {
		c.IsolationManagement = true
		p := &config.IsolationProfile{Mode: "workspace", Network: "none"}
		c.IsolationProfiles = map[string]*config.IsolationProfile{"build": p, "private": p}
		c.Transports.TCP.Access.IsolationAllowed = []string{"build"}
		c.Transports.TCP.Access.Admins = []string{"admin"}
	}, nil)
	_, err := e.rt.Client("admin").Isolation.Drain(Context(t), "build", nil)
	Must(t, err)
	l := e.call("alice", "GET", "/isolation-profiles", nil, 200)["profiles"].([]interface{})
	if len(l) != 1 || l[0].(object)["name"] != "build" || l[0].(object)["state"] != "PROFILE_STATE_DRAIN" {
		t.Errorf("unexpected profiles %v", l)
	}
	e.call("limited", "GET", "/isolation-profiles", nil, 403)
	if a := e.call("alice", "POST", "/workspaces", object{"isolation": "build"}, 409); !strings.Contains(fmt.Sprint(a), "in drain") {
		t.Errorf("unexpected answer %v", a)
	}
}

func TestSecretOfWorkspace(t *testing.T) {
	e := start(t, func(c *config.Config) {
		two := 2
		c.Policies = map[string]*config.PolicyConfig{"web": {Allow: []string{"*"}, Limits: &config.PolicyLimits{MaxWorkspaces: &two}}}
		c.Transports.TCP.Access.DelegatedPolicy = "web"
	}, nil)
	ws := e.workspace("alice")
	body := object{"name": "token", "value": []byte("first"), "workspace_id": ws, "ttl": "60s"}
	s := e.call("alice", "POST", "/secrets", body, 201)
	e.call("alice", "POST", "/secrets", body, 409)
	body["value"], body["replace"] = []byte("second"), true
	if n := e.call("alice", "POST", "/secrets", body, 200); n["id"] != s["id"] || n["workspace_id"] != ws {
		t.Errorf("unexpected secret %v", n)
	}
	id := e.call("alice", "POST", "/executions", object{"workspace_id": ws, "command": []string{"sh", "-c", "test $T = second"},
		"secrets": []object{{"secret_id": s["id"], "env": "T"}}}, 202)["id"].(string)
	if x := e.call("alice", "GET", "/executions/"+id+"/wait", nil, 200); x["exit_code"] != nil && x["exit_code"] != 0.0 {
		t.Errorf("unexpected execution %v", x)
	}
	// Every user of the gateway has its own limits.
	e.workspace("alice")
	if r := fmt.Sprint(e.call("alice", "POST", "/workspaces", object{}, 429)); !strings.Contains(r, "max_workspaces is 2") {
		t.Errorf("unexpected error %s", r)
	}
	e.workspace("bob")
}
