/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func code(t *testing.T, what string, err error, c codes.Code) {
	t.Helper()
	if status.Code(err) != c {
		t.Errorf("%s: unexpected error %v", what, err)
	}
}

func serialOf(t *testing.T, r *Runtime, name string) *big.Int {
	file, _ := r.Files(name)
	data, err := os.ReadFile(file)
	Must(t, err)
	b, _ := pem.Decode(data)
	c, err := x509.ParseCertificate(b.Bytes)
	Must(t, err)
	return c.SerialNumber
}

// The handshake verifies the certificate only once: a connection already open
// must not continue after its end.
func TestCertificateExpiration(t *testing.T) {
	r := Start(t, nil)
	other := r.Client("alice")
	const life = 3 * time.Second
	start := time.Now()
	r.IssueFor("bob", false, life)
	o := r.Options("bob")
	o.ReconnectTimeout = time.Second
	c := r.Dial(r.TCP(), o)
	if e := c.Session().Session.ExpiresAt.AsTime(); e.After(start.Add(life + time.Second)) {
		t.Errorf("the session lasts until %s", e)
	}
	ws := Workspace(t, c)
	e := Shell(t, c, ws, "sleep 60")
	ended := make(chan time.Duration, 1)
	go func() { _, _ = c.Execution.Wait(Context(t), e.ID); ended <- time.Since(start) }()
	select {
	case d := <-ended:
		if d < life-time.Second {
			t.Errorf("request interrupted after %s", d)
		}
	case <-time.After(life + 20*time.Second):
		t.Error("request in progress after the end of the certificate")
	}
	if _, err := c.Workspaces.List(Context(t)); err == nil {
		t.Error("certificate expired accepted")
	}
	Eventually(t, "the end of the execution", func() bool { return r.Agent.Core().Executions.Running() == 0 })
	_, err := other.Workspaces.List(Context(t))
	Must(t, err)

	// The client reads the files again: with a new certificate it continues alone.
	r.IssueFor("bob", false, time.Hour)
	Eventually(t, "the new certificate", func() bool { _, err := c.Workspaces.Get(Context(t), ws); return err == nil })
}

func TestCertificateRevocation(t *testing.T) {
	r := Start(t, nil)
	alice, bob, ca := r.Client("alice"), r.Client("bob"), r.CertificateAuthority()
	ctx := Context(t)
	ws := Workspace(t, bob)
	keep, err := bob.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: ws, Command: []string{"sleep", "60"}, SessionPolicy: controlpb.SessionPolicy_SESSION_POLICY_KEEP})
	Must(t, err)
	mine := Shell(t, alice, Workspace(t, alice), "sleep 60")
	list := func(ca *pki.CA, n int64, names ...string) []byte {
		l := []*big.Int{}
		for _, s := range names {
			l = append(l, serialOf(t, r, s))
		}
		crl, err := ca.Revoke(n, l, names...)
		Must(t, err)
		return crl
	}

	// Who isn't the CA can't revoke, also with a list that looks the same.
	impostor, err := pki.NewCA("test CA", time.Hour)
	Must(t, err)
	good := list(ca, 5, "bob")
	changed := append([]byte{}, good...)
	changed[len(changed)-1] ^= 1
	for name, crl := range map[string][]byte{"empty": nil, "garbage": []byte("x"), "other CA": list(impostor, 9, "alice"), "changed": changed} {
		_, err := bob.Runtime.UpdateRevocationList(ctx, crl)
		code(t, name, err, codes.PermissionDenied)
	}
	_, err = r.Dial(r.Unix(), pawaanpu.Options{}).Runtime.UpdateRevocationList(ctx, good) // Without a certificate.
	code(t, "unix", err, codes.PermissionDenied)
	_, err = bob.Workspaces.List(ctx)
	Must(t, err)

	ans, err := alice.Runtime.UpdateRevocationList(ctx, good)
	Must(t, err)
	if ans.Sessions != 1 || ans.Executions != 1 {
		t.Errorf("unexpected answer %v", ans)
	}
	_, err = bob.Workspaces.List(ctx)
	code(t, "connection open", err, codes.Unauthenticated)
	if _, err := pawaanpu.Dial(ctx, r.TCP(), r.Options("bob")); err == nil {
		t.Error("new connection accepted")
	}
	Eventually(t, "the end of "+keep.ID, func() bool { return r.Agent.Core().Executions.Running() == 1 })
	if e, err := alice.Execution.Status(ctx, mine.ID); err != nil || e.State != controlpb.ExecutionState_EXECUTION_STATE_RUNNING {
		t.Errorf("execution of another user interrupted: %v %v", e, err)
	}

	// An old list would admit bob again.
	for _, n := range []int64{4, 5} {
		_, err = alice.Runtime.UpdateRevocationList(ctx, list(ca, n))
		code(t, "old list", err, codes.FailedPrecondition)
	}
	// It remains after a restart, and a new certificate is accepted.
	r.Stop()
	r.StartAgent(nil)
	if _, err := pawaanpu.Dial(ctx, r.TCP(), r.Options("bob")); err == nil {
		t.Error("certificate accepted after a restart")
	}
	r.IssueFor("bob", false, time.Hour)
	_, err = r.Client("bob").Workspaces.List(ctx)
	Must(t, err)
}

// The list decides whose executions end, and only where its CA identifies the clients.
func TestRevocationListUsers(t *testing.T) {
	dir := t.TempDir()
	partner, err := pki.NewCA("partner", time.Hour)
	Must(t, err)
	data, _, err := partner.PEM()
	Must(t, err)
	partnerCA := filepath.Join(dir, "partner.crt")
	Must(t, os.WriteFile(partnerCA, data, 0644))
	// The namespace team has the same CA of the common listener.
	ports, team := freePorts(t), freePorts(t)
	r := Start(t, func(c *config.Config) {
		p := *c.TLSProfiles["default-mtls"]
		p.ClientCA = partnerCA
		c.TLSProfiles["partner"] = &p
		c.Listeners = []config.ListenerConfig{
			{Name: "partner", Transport: "tcp", BindAddress: "127.0.0.1", Ports: ports, TLSProfile: "partner", Namespace: "partner",
				Access: config.AccessConfig{MaxConnections: 8}},
			{Name: "team", Transport: "tcp", BindAddress: "127.0.0.1", Ports: team, TLSProfile: "default-mtls", Namespace: "team",
				Access: config.AccessConfig{MaxConnections: 8}},
		}
	})
	ctx := Context(t)
	external := func(name string) *pawaanpu.Client {
		cert, key, err := partner.Issue(name, nil, false, time.Hour)
		Must(t, err)
		c, k := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		Must(t, pki.WriteFiles(c, k, cert, key))
		tls, err := pawaanpu.ClientTLS(c, k, r.CA(), "")
		Must(t, err)
		return r.Dial(pawaanpu.Endpoint{Transport: "tcp", Host: "127.0.0.1", Ports: pawaanpu.PlanePorts(ports)}, pawaanpu.Options{TLS: tls})
	}
	bob, teamBob := r.Client("bob"), r.Dial(pawaanpu.Endpoint{Transport: "tcp", Host: "127.0.0.1", Ports: pawaanpu.PlanePorts(team)}, r.Options("bob"))
	clients := map[string]*pawaanpu.Client{"bob": bob, "team/bob": teamBob, "partner/bob": external("bob"), "carol": r.Client("carol")}
	ids := map[string]string{}
	for n, c := range clients {
		e, err := c.Execution.Start(ctx, pawaanpu.ExecutionOptions{WorkspaceID: Workspace(t, c), Command: []string{"sleep", "60"}, SessionPolicy: controlpb.SessionPolicy_SESSION_POLICY_KEEP})
		Must(t, err)
		ids[n] = e.ID
	}
	running := func(want ...string) {
		t.Helper()
		for n, c := range clients {
			state := func() controlpb.ExecutionState {
				e, err := c.Execution.Status(ctx, ids[n])
				Must(t, err)
				return e.State
			}
			if !slices.Contains(want, n) { // The process ends after the answer.
				Eventually(t, "the end of "+n, func() bool { return state() == controlpb.ExecutionState_EXECUTION_STATE_CANCELLED })
			} else if s := state(); s != controlpb.ExecutionState_EXECUTION_STATE_RUNNING {
				t.Errorf("%s: %s", n, s)
			}
		}
	}
	update := func(c *pawaanpu.Client, ca *pki.CA, n int64, executions uint32, users ...string) {
		t.Helper()
		crl, err := ca.Revoke(n, []*big.Int{big.NewInt(77)}, users...) // Nobody's certificate: the clients continue.
		Must(t, err)
		ans, err := c.Runtime.UpdateRevocationList(ctx, crl)
		Must(t, err)
		if ans.Executions != executions || ans.Sessions != 0 {
			t.Errorf("list %d: %v", n, ans)
		}
	}
	// A list without users, and one of another CA with a name that it doesn't manage here.
	update(r.Client("eve"), r.CertificateAuthority(), 1, 0)
	running("bob", "team/bob", "partner/bob", "carol")
	update(external("eve"), partner, 1, 1, "bob", "carol")
	running("bob", "team/bob", "carol")
	// The CA of two listeners.
	update(r.Client("eve"), r.CertificateAuthority(), 2, 2, "bob")
	running("carol")
}

func TestRevokedUsers(t *testing.T) {
	ca, err := pki.NewCA("test", time.Hour)
	Must(t, err)
	for _, want := range [][]string{nil, {"bob"}, {"alice", "città", "a,b"}} {
		der, err := ca.Revoke(1, []*big.Int{big.NewInt(1)}, want...)
		Must(t, err)
		l, err := x509.ParseRevocationList(der)
		Must(t, err)
		if got, err := pki.RevokedUsers(l); err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %q %v", want, got, err)
		}
	}
}
