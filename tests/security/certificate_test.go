/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"google.golang.org/grpc/codes"
)

// The certificate of the server is extended without a restart, but only by its CA and
// for the same key and names.
func TestServerCertificateRenewal(t *testing.T) {
	r := Start(t, nil)
	c, ca, ctx := r.Client("bob"), r.CertificateAuthority(), Context(t)
	path := ""
	for _, p := range r.Agent.Core().Config.TLSProfiles {
		if p.Cert != "" {
			path = p.Cert
		}
	}
	l, err := pki.LoadCertificates(path)
	Must(t, err)
	old := l[0]
	name := old.Subject.CommonName
	names := append([]string{}, old.DNSNames...)
	for _, ip := range old.IPAddresses {
		names = append(names, ip.String())
	}
	impostor, err := pki.NewCA("test CA", 3*time.Hour)
	Must(t, err)
	sign := func(ca *pki.CA, key any, name string, hosts []string, server bool, d time.Duration) []byte {
		der, err := ca.Sign(key, name, hosts, server, d)
		Must(t, err)
		return der
	}
	const life = 2 * time.Hour
	for what, der := range map[string][]byte{
		"empty": nil, "garbage": []byte("x"),
		"other CA":    sign(impostor, old.PublicKey, name, names, true, life),
		"other key":   sign(ca, impostor.Cert.PublicKey, name, names, true, life),
		"other name":  sign(ca, old.PublicKey, "x", names, true, life),
		"other hosts": sign(ca, old.PublicKey, name, append(names, "bank.example"), true, life),
		"client":      sign(ca, old.PublicKey, name, names, false, life),
		"expired":     sign(ca, old.PublicKey, name, names, true, -time.Second),
	} {
		_, err := c.Runtime.UpdateCertificate(ctx, der)
		code(t, what, err, codes.PermissionDenied)
	}
	good := sign(ca, old.PublicKey, name, names, true, life)
	_, err = r.Dial(r.Unix(), pawaanpu.Options{}).Runtime.UpdateCertificate(ctx, good)
	code(t, "unix", err, codes.PermissionDenied)

	served := func() *x509.Certificate {
		conn, err := tls.Dial("tcp", net.JoinHostPort(r.TCP().Host, strconv.Itoa(int(r.TCP().Ports.Control))), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // Only to read it.
		Must(t, err)
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0]
	}
	if !served().Equal(old) {
		t.Error("certificate changed by a request refused")
	}
	info, err := os.Stat(path)
	Must(t, err)
	session := c.Session().Session.Id
	ans, err := c.Runtime.UpdateCertificate(ctx, good)
	Must(t, err)
	if e := served().NotAfter; !e.After(old.NotAfter) || !ans.ExpiresAt.AsTime().Equal(e) {
		t.Errorf("the certificate expires on %s, answer %s", e, ans.ExpiresAt.AsTime())
	}
	if i, _ := os.Stat(path); i.Mode() != info.Mode() {
		t.Errorf("unexpected mode %s", i.Mode())
	}
	// One that ends before changes nothing.
	short, err := c.Runtime.UpdateCertificate(ctx, sign(ca, old.PublicKey, name, names, true, time.Minute))
	if err != nil || !short.ExpiresAt.AsTime().Equal(served().NotAfter) {
		t.Errorf("%v %v", short, err)
	}
	if _, err := c.Workspaces.List(ctx); err != nil || c.Session().Session.Id != session {
		t.Errorf("the client was disconnected: %v", err)
	}
	r.Client("alice")
}
