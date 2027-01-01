/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"
)

const (
	// The warning starts here, or in the last third of a shorter certificate.
	warnExpiration = 30 * 24 * time.Hour
	// Who uses a shorter certificate renews it by itself, i.e. pawaanpu-hostd for its
	// temporary machines: it's reported only if it's expired.
	minValidity = 31 * 24 * time.Hour

	watchInterval = time.Hour
	repeatWarning = 24 * time.Hour
)

// WatchCertificate reports, until the end of ctx, that the certificate of a listener is
// near its expiration or expired: immediately, then once a day. It verifies what the
// clients receive.
func WatchCertificate(ctx context.Context, file string, c *tls.Config, warn func(message string)) {
	go func() {
		t := time.NewTicker(watchInterval)
		defer t.Stop()
		last, sent := "", time.Time{}
		for {
			now := time.Now()
			m := CertificateWarning(file, c, now)
			if m != "" && (m != last || now.Sub(sent) >= repeatWarning) {
				warn(m)
				sent = now
			}
			last = m
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// CertificateWarning returns the message about the certificate of a listener, empty if
// there is nothing to do.
func CertificateWarning(file string, c *tls.Config, now time.Time) string {
	cert, err := c.GetCertificate(&tls.ClientHelloInfo{}) // Read at every connection.
	if err != nil {
		return fmt.Sprintf("the certificate %s can't be used, the new connections fail: %s", file, err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Sprintf("the certificate %s isn't valid: %s", file, err)
	}
	date := leaf.NotAfter.UTC().Format(time.DateOnly)
	if !now.Before(leaf.NotAfter) {
		return fmt.Sprintf("the certificate %s expired on %s, the clients refuse it: replace it", file, date)
	}
	validity := leaf.NotAfter.Sub(leaf.NotBefore)
	if validity < minValidity || leaf.NotAfter.Sub(now) >= min(warnExpiration, validity/3) {
		return ""
	}
	return fmt.Sprintf("the certificate %s expires on %s: replace it", file, date)
}
