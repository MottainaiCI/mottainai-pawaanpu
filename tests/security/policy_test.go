/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// policies is the example discussed for the hypervisor and for the remote
// clients: the first ones manage everything, the others only execute.
func policies(c *config.Config) {
	c.Policies = map[string]*config.PolicyConfig{
		"hypervisor-management": {Allow: []string{"execution.*", "filesystem.*", "archive.*", "secrets.*", "workspace.*"}},
		"remote-execution": {Allow: []string{"workspace.create", "workspace.read", "execution.*", "filesystem.read", "archive.fetch"},
			Deny: []string{"secrets.*"}},
	}
	c.Transports.TCP.Access.Policy = "remote-execution"
	c.Transports.TCP.Access.Identities = []config.IdentityPolicy{{Name: "Hyper.example.org", Policy: "hypervisor-management"}}
}

func refused(t *testing.T, what string, err error) {
	t.Helper()
	if status.Code(err) != codes.PermissionDenied || pawaanpu.Reason(err) != commonpb.ErrorReason_ERROR_REASON_POLICY {
		t.Errorf("%s: expected a refusal of the policy, got %v", what, err)
	}
}

func TestPolicy(t *testing.T) {
	audit := filepath.Join(t.TempDir(), "audit.log")
	r := Start(t, func(c *config.Config) { policies(c); c.Logging.Audit = audit })
	remote, hyper, ctx := r.Client("alice"), r.Client("Hyper.example.org"), Context(t)
	ws := Workspace(t, remote)

	e := Shell(t, remote, ws, "echo ok > file; echo done")
	if out, code := Output(t, remote, e.ID); out != "done\n" || code != 0 {
		t.Fatalf("unexpected result %q %d", out, code)
	}
	Must(t, remote.Files.Read(ctx, ws, "file", new(strings.Builder)))
	Must(t, remote.Archives.Fetch(ctx, ws, ".", filepath.Join(t.TempDir(), "out")))

	src := t.TempDir()
	refused(t, "archive upload", remote.Archives.Upload(ctx, ws, src, "x"))
	refused(t, "file upload", remote.Files.Write(ctx, ws, "x", strings.NewReader("x")))
	refused(t, "mkdir", remote.Filesystem.Mkdir(ctx, ws, "d", 0))
	_, err := remote.Secrets.Inject(ctx, "s", []byte("top-secret"), 0)
	refused(t, "secret", err)
	_, err = remote.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"true"},
		SecretEnv: map[string]string{"X": "sec-any"}})
	refused(t, "secret of an execution", err)
	refused(t, "destroy", remote.Workspaces.Destroy(ctx, ws, true))
	_, err = remote.Events.Subscribe(ctx, nil, nil)
	refused(t, "events", err)
	_, err = remote.Runtime.Info(ctx)
	refused(t, "info", err)

	// The policy of an identity replaces that of the transport.
	hws := Workspace(t, hyper)
	Must(t, hyper.Archives.Upload(ctx, hws, src, "x"))
	_, err = hyper.Secrets.Inject(ctx, "s", []byte("top-secret"), 0)
	Must(t, err)
	if p := strings.Join(hyper.Session().Session.Identity.Permissions, " "); !strings.Contains(p, "secrets.inject") || strings.Contains(p, "events.") {
		t.Errorf("unexpected permissions %q", p)
	}
	// The policies don't change the owner of the resources.
	if _, err := hyper.Workspaces.Get(ctx, ws); !pawaanpu.IsNotFound(err) {
		t.Errorf("workspace of another client visible: %v", err)
	}

	data, err := os.ReadFile(audit)
	Must(t, err)
	if strings.Contains(string(data), "top-secret") || strings.Contains(string(data), "echo ok") {
		t.Error("the audit log contains the content of the requests")
	}
	started, denied := false, false
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var rec struct {
			Client, Method, Code string
			Resources            map[string]string
		}
		Must(t, json.Unmarshal([]byte(l), &rec))
		if rec.Client != "cert:alice" {
			continue
		}
		started = started || strings.HasSuffix(rec.Method, "/Start") && rec.Resources["execution"] == e.ID && rec.Resources["workspace"] == ws
		denied = denied || strings.HasSuffix(rec.Method, "/DestroyWorkspace") && rec.Code == "PermissionDenied" && rec.Resources["workspace"] == ws
	}
	if !started || !denied {
		t.Errorf("records not found on the audit log:\n%s", data)
	}
}

// A session opened on a transport without restrictions doesn't bypass the
// policy of another transport.
func TestPolicyOfTheListener(t *testing.T) {
	r := Start(t, func(c *config.Config) {
		policies(c)
		c.Transports.Unix.TLSProfile = "default-mtls"
	})
	o := r.Options("alice")
	c := r.Dial(r.Unix(), o) // No policy on the unix sockets.
	ws := Workspace(t, c)
	Must(t, c.Workspaces.Destroy(Context(t), ws, false))
	if c.Session().Session.Identity.Name != "cert:alice" {
		t.Errorf("unexpected identity %v", c.Session().Session.Identity)
	}
	refused(t, "destroy", r.Client("alice").Workspaces.Destroy(Context(t), ws, false))
	// Without a certificate the socket isn't usable.
	if _, err := pawaanpu.Dial(Context(t), r.Unix(), pawaanpu.Options{Timeout: 2 * time.Second}); err == nil {
		t.Error("connection without TLS accepted")
	}
}

// The certificates of a gateway can't impersonate the direct clients.
func TestDelegation(t *testing.T) {
	gateway, err := pki.NewCA("gateway", time.Hour)
	Must(t, err)
	dir := t.TempDir()
	cert, _, err := gateway.PEM()
	Must(t, err)
	Must(t, os.WriteFile(filepath.Join(dir, "gw.crt"), cert, 0644))
	r := Start(t, func(c *config.Config) {
		policies(c)
		c.TLSProfiles["default-mtls"].DelegationCA = filepath.Join(dir, "gw.crt")
		c.Transports.TCP.Access = config.AccessConfig{MaxConnections: 64, Admins: []string{"root", "delegated:root"},
			Allowed: []string{"alice", "delegated:*"}, DelegatedPolicy: "remote-execution"}
	})
	delegated := func(name string) pawaanpu.Options {
		c, k, err := gateway.Issue(name, nil, false, time.Hour)
		Must(t, err)
		crt, key := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		Must(t, pki.WriteFiles(crt, key, c, k))
		tls, err := pawaanpu.ClientTLS(crt, key, filepath.Join(r.Dir, "ca.crt"), "")
		Must(t, err)
		return pawaanpu.Options{TLS: tls}
	}
	direct := r.Client("alice")
	ws := Workspace(t, direct)
	c := r.Dial(r.TCP(), delegated("alice"))
	if n := c.Session().Session.Identity.Name; n != "delegated:alice" {
		t.Errorf("unexpected identity %s", n)
	}
	if _, err := c.Workspaces.Get(Context(t), ws); !pawaanpu.IsNotFound(err) {
		t.Errorf("workspace of the direct client visible: %v", err)
	}
	refused(t, "destroy", c.Workspaces.Destroy(Context(t), Workspace(t, c), false))
	if r.Dial(r.TCP(), delegated("root")).Session().Session.Identity.Admin {
		t.Error("delegated identity with administrative privileges")
	}
	// The prefix can't be obtained with a direct certificate.
	if _, err := pawaanpu.Dial(Context(t), r.TCP(), r.Options("delegated:alice")); err == nil {
		t.Error("reserved name accepted")
	}
}
