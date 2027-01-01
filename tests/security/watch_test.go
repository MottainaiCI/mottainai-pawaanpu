/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/gateway"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

// The services warn before the end of the certificate that they serve.
func TestCertificateWarning(t *testing.T) {
	const day = 24 * time.Hour
	dir := t.TempDir()
	log := slog.New(slog.DiscardHandler)
	path := func(n string) string { return filepath.Join(dir, n) }
	ca, err := pki.NewCA("test", 1000*day)
	Must(t, err)
	data, _, err := ca.PEM()
	Must(t, err)
	Must(t, os.WriteFile(path("ca.crt"), data, 0600))
	issue := func(validity time.Duration) {
		cert, key, err := ca.Issue("x", []string{"x"}, true, validity)
		Must(t, err)
		Must(t, os.WriteFile(path("x.crt"), cert, 0600))
		Must(t, os.WriteFile(path("x.key"), key, 0600))
	}
	for _, c := range []struct {
		validity, after time.Duration
		want            string // Empty without a warning.
	}{
		{365 * day, 0, ""},
		{365 * day, 334 * day, ""},
		{365 * day, 336 * day, "expires on"},
		{365 * day, 365 * day, "expired on"},
		{45 * day, 29 * day, ""},
		{45 * day, 31 * day, "expires on"},
		// Of a temporary machine.
		{8 * time.Hour, 7 * time.Hour, ""},
		{30*day + 5*time.Minute, 29 * day, ""},
		{8 * time.Hour, 9 * time.Hour, "expired on"},
	} {
		issue(c.validity)
		now := time.Now().Add(c.after)
		daemon, err := pki.ServerTLS(path("x.crt"), path("x.key"), path("ca.crt"))
		Must(t, err)
		web, err := gateway.TLSConfig(path("x.crt"), path("x.key"), "", log)
		Must(t, err)
		d, w := security.CertificateWarning("x.crt", daemon, now), security.CertificateWarning("x.crt", web, now)
		if (d == "") != (c.want == "") || !strings.Contains(d, c.want) || (w == "") != (c.want == "") || !strings.Contains(w, c.want) {
			t.Errorf("%s after %s: %q, %q", c.validity, c.after, d, w)
		}
		if c.want == "" {
			continue
		}
		// Both read the new file without a restart.
		issue(3 * 365 * day)
		if d, w := security.CertificateWarning("x.crt", daemon, now), security.CertificateWarning("x.crt", web, now); d != "" || w != "" {
			t.Errorf("replaced: %q, %q", d, w)
		}
	}
	daemon, err := pki.ServerTLS(path("x.crt"), path("x.key"), path("ca.crt"))
	Must(t, err)
	Must(t, os.Remove(path("x.key")))
	if m := security.CertificateWarning("x.crt", daemon, time.Now()); !strings.Contains(m, "can't be used") {
		t.Errorf("without key: %q", m)
	}
}

// The gateway and the MCP server read the certificate at every connection. While the files
// aren't valid they use the last good one.
func TestWebCertificateReplacement(t *testing.T) {
	dir, out := t.TempDir(), &bytes.Buffer{}
	crt, key := filepath.Join(dir, "x.crt"), filepath.Join(dir, "x.key")
	ca, err := pki.NewCA("test", time.Hour)
	Must(t, err)
	issue := func(name string) (cert, key []byte) {
		cert, key, err := ca.Issue(name, []string{name}, true, time.Hour)
		Must(t, err)
		return cert, key
	}
	c1, k1 := issue("one")
	c2, k2 := issue("two")
	Must(t, os.WriteFile(crt, c1, 0600))
	Must(t, os.WriteFile(key, k1, 0600))
	c, err := gateway.TLSConfig(crt, key, "", slog.New(slog.NewTextHandler(out, nil)))
	Must(t, err)
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.Listener = tls.NewListener(s.Listener, c)
	s.Start()
	defer s.Close()
	served := func(want string) {
		t.Helper()
		conn, err := tls.Dial("tcp", s.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // Only to read it.
		Must(t, err)
		defer conn.Close()
		if n := conn.ConnectionState().PeerCertificates[0].Subject.CommonName; n != want {
			t.Errorf("served %s, expected %s", n, want)
		}
	}
	served("one")
	Must(t, os.WriteFile(key, k2, 0600)) // The certificate isn't yet copied.
	served("one")
	served("one")
	Must(t, os.WriteFile(crt, c2, 0600))
	served("two")
	Must(t, os.Remove(crt))
	served("two")
	if n := strings.Count(out.String(), "can't be read"); n != 2 || strings.Count(out.String(), "valid again") != 1 {
		t.Errorf("log:\n%s", out)
	}
	if _, err := gateway.TLSConfig(crt, key, "", slog.New(slog.DiscardHandler)); err == nil {
		t.Error("started without a certificate")
	}
}

// A renewal keeps everything except the duration.
func TestRenewCertificate(t *testing.T) {
	const day = 24 * time.Hour
	ca, err := pki.NewCA("test", 100*day)
	Must(t, err)
	parse := func(der []byte, err error) *x509.Certificate {
		t.Helper()
		Must(t, err)
		c, err := x509.ParseCertificate(der)
		Must(t, err)
		return c
	}
	for _, server := range []bool{true, false} {
		old := parse(ca.Sign(ca.Cert.PublicKey, "x", []string{"x.example", "192.0.2.1"}, server, 10*day))
		c := parse(ca.Renew(old, 0))
		if !security.SameServer(old, c) || !slices.Equal(old.ExtKeyUsage, c.ExtKeyUsage) || c.SerialNumber.Cmp(old.SerialNumber) == 0 {
			t.Errorf("server %t: different", server)
		}
		Must(t, c.CheckSignatureFrom(ca.Cert))
		if d := c.NotAfter.Sub(c.NotBefore) - old.NotAfter.Sub(old.NotBefore); d.Abs() > time.Second {
			t.Errorf("duration changed of %s", d)
		}
		if c := parse(ca.Renew(old, 20*day)); time.Until(c.NotAfter) < 19*day {
			t.Error("validity ignored")
		}
		if c := parse(ca.Renew(old, 200*day)); !c.NotAfter.Equal(ca.Cert.NotAfter) {
			t.Error("it ends after the CA")
		}
		other, err := pki.NewCA("test", 100*day)
		Must(t, err)
		if _, err := other.Renew(old, 0); err == nil {
			t.Error("renewed by another CA")
		}
	}
	if _, err := ca.Renew(ca.Cert, 0); err == nil {
		t.Error("CA renewed")
	}
}
