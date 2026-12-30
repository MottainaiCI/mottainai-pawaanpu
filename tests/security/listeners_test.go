/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/client/connection"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func freePorts(t *testing.T) (p config.PlanePorts) {
	t.Helper()
	for _, v := range []*uint32{&p.Control, &p.Data, &p.Events} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		Must(t, err)
		defer l.Close()
		*v = uint32(l.Addr().(*net.TCPAddr).Port)
	}
	return p
}

// A partner with its own CA, the internal clients and a local tool use the same
// runtime with different listeners.
func TestMultipleListeners(t *testing.T) {
	dir := t.TempDir()
	ca, err := pki.NewCA("partner", time.Hour)
	Must(t, err)
	pem, _, err := ca.PEM()
	Must(t, err)
	partnerCA := filepath.Join(dir, "partner.crt")
	Must(t, os.WriteFile(partnerCA, pem, 0644))
	ports, sockets := freePorts(t), filepath.Join(dir, "ci")
	uid := strconv.Itoa(os.Getuid())
	r := Start(t, func(c *config.Config) {
		c.Policies = map[string]*config.PolicyConfig{"viewer": {Allow: []string{"runtime.*", "workspace.*", "execution.read"}}}
		p := *c.TLSProfiles["default-mtls"]
		p.ClientCA = partnerCA
		c.TLSProfiles["partner"] = &p
		c.Transports.TCP.Access.Admins = []string{"root"}
		c.Listeners = []config.ListenerConfig{
			{Name: "partner", Transport: "tcp", BindAddress: "127.0.0.1", Ports: ports, TLSProfile: "partner", Namespace: "partner",
				Access: config.AccessConfig{MaxConnections: 8, Policy: "viewer", Admins: []string{"root"}}},
			{Name: "ci", Transport: "unix", Directory: sockets, Mode: "0600", Namespace: "ci",
				Sockets: config.UnixSockets{Control: "control.sock", Data: "data.sock", Events: "events.sock"},
				Access:  config.AccessConfig{MaxConnections: 8, Allowed: []string{uid}}},
		}
	})
	ctx := Context(t)
	options := func(name string) pawaanpu.Options {
		cert, key, err := ca.Issue(name, nil, false, time.Hour)
		Must(t, err)
		out := t.TempDir()
		c, k := filepath.Join(out, "client.crt"), filepath.Join(out, "client.key")
		Must(t, pki.WriteFiles(c, k, cert, key))
		tls, err := pawaanpu.ClientTLS(c, k, r.CA(), "")
		Must(t, err)
		return pawaanpu.Options{TLS: tls, Timeout: 5 * time.Second}
	}
	partner := pawaanpu.Endpoint{Transport: "tcp", Host: "127.0.0.1", Ports: pawaanpu.PlanePorts(ports)}
	internal, external, admin := r.Client("alice"), r.Dial(partner, options("alice")), r.Dial(partner, options("root"))

	if n := external.Session().Session.Identity.Name; n != "partner/cert:alice" {
		t.Errorf("unexpected identity %s", n)
	}
	for _, e := range external.Session().Endpoints {
		if _, p, _ := net.SplitHostPort(e.Address); p != strconv.Itoa(int(ports.Control)) && p != strconv.Itoa(int(ports.Data)) && p != strconv.Itoa(int(ports.Events)) {
			t.Errorf("address of another listener: %s", e.Address)
		}
	}
	// The same name of another CA is a different client.
	mine, theirs := Workspace(t, internal), Workspace(t, external)
	for _, c := range []*pawaanpu.Client{external, admin} {
		if _, err := c.Workspaces.Get(ctx, mine); !pawaanpu.IsNotFound(err) {
			t.Errorf("workspace of another namespace visible: %v", err)
		}
	}
	if _, err := internal.Workspaces.Get(ctx, theirs); !pawaanpu.IsNotFound(err) {
		t.Errorf("workspace of a namespace visible: %v", err)
	}
	// The administrator of the namespace manages only it, the other everything.
	for _, c := range []*pawaanpu.Client{admin, r.Client("root")} {
		if _, err := c.Workspaces.Get(ctx, theirs); err != nil {
			t.Error(err)
		}
	}
	if err := admin.Logs.Runtime(ctx, false, func(string) error { return nil }); status.Code(err) != codes.PermissionDenied {
		t.Errorf("log of the runtime available to a partner: %v", err)
	}
	// Its policy.
	_, err = external.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: theirs, Command: []string{"true"}})
	refused(t, "start", err)
	// The state of the other listeners is private.
	h, err := external.Runtime.Health(ctx)
	Must(t, err)
	if len(h.Listeners) != 3 || h.Listeners[0].Name != "partner" {
		t.Errorf("unexpected listeners %v", h.Listeners)
	}
	if h, err = internal.Runtime.Health(ctx); err != nil || len(h.Listeners) != 12 {
		t.Errorf("unexpected listeners %v %v", h, err)
	}
	// Every CA is valid only for its listener.
	o := r.Options("alice")
	o.Timeout, o.ReconnectTimeout = 2*time.Second, time.Second
	if _, err := pawaanpu.Dial(ctx, partner, o); err == nil {
		t.Error("internal client admitted on the listener of the partner")
	}
	if _, err := pawaanpu.Dial(ctx, r.TCP(), options("alice")); err == nil {
		t.Error("partner admitted on the internal listener")
	}

	// A session can't be used from another namespace, with the same process.
	local := r.Dial(r.Unix(), pawaanpu.Options{})
	s := local.Session()
	conn, err := connection.Open(pawaanpu.Endpoint{Transport: "unix", Directory: sockets}, connection.Options{})
	Must(t, err)
	defer conn.Close()
	client := controlpb.NewWorkspaceServiceClient(conn.Control)
	if _, err = client.ListWorkspaces(metadata.AppendToOutgoingContext(ctx, protocol.MetadataSession, s.Session.Id,
		protocol.MetadataToken, s.Tokens[0].Token), &controlpb.ListWorkspacesRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("session of another namespace: %v", err)
	}
}
