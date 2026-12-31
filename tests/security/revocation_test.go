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
	"testing"
	"time"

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
		crl, err := ca.Revoke(n, l)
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
		_, err := bob.Runtime.UpdateRevocationList(ctx, crl, "alice")
		code(t, name, err, codes.PermissionDenied)
	}
	_, err = r.Dial(r.Unix(), pawaanpu.Options{}).Runtime.UpdateRevocationList(ctx, good, "bob") // Without a certificate.
	code(t, "unix", err, codes.PermissionDenied)
	_, err = bob.Workspaces.List(ctx)
	Must(t, err)

	ans, err := alice.Runtime.UpdateRevocationList(ctx, good, "bob")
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
		_, err = alice.Runtime.UpdateRevocationList(ctx, list(ca, n), "bob")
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
