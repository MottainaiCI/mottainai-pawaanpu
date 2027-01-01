/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"os"
	"path/filepath"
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
		web, err := gateway.TLSConfig(path("x.crt"), path("x.key"), "")
		Must(t, err)
		d, w := security.CertificateWarning("x.crt", daemon, now), security.CertificateWarning("x.crt", web, now)
		if (d == "") != (c.want == "") || !strings.Contains(d, c.want) || (w == "") != (c.want == "") || !strings.Contains(w, c.want) {
			t.Errorf("%s after %s: %q, %q", c.validity, c.after, d, w)
		}
		if c.want == "" {
			continue
		}
		if strings.Contains(d, "restart") || !strings.Contains(w, "restart") {
			t.Errorf("restart: %q, %q", d, w)
		}
		// Only who reads the file again is fine after the replacement.
		issue(3 * 365 * day)
		if d := security.CertificateWarning("x.crt", daemon, now); d != "" {
			t.Errorf("replaced: %q", d)
		}
		if security.CertificateWarning("x.crt", web, now) == "" {
			t.Error("the old certificate is still served")
		}
	}
	daemon, err := pki.ServerTLS(path("x.crt"), path("x.key"), path("ca.crt"))
	Must(t, err)
	Must(t, os.Remove(path("x.key")))
	if m := security.CertificateWarning("x.crt", daemon, time.Now()); !strings.Contains(m, "can't be used") {
		t.Errorf("without key: %q", m)
	}
}
