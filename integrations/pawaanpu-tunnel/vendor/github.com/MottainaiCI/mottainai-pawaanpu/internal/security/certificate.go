/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"slices"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
)

// ErrServerCertificate is returned for a certificate that can't replace that in use.
var ErrServerCertificate = errors.New("the certificate isn't a renewal, by the same CA, of that of the server")

// RenewServerCertificate extends the validity of the certificate of the server. The
// CA must have issued the current one and the certificate of the client; the key and
// the names remain the same. An older certificate changes nothing. It returns the end
// of the validity in use.
func RenewServerCertificate(id *Identity, files []string, der []byte) (time.Time, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil || len(id.chain) < 2 {
		return time.Time{}, ErrServerCertificate
	}
	ca, now := id.chain[1], time.Now()
	if c.CheckSignatureFrom(ca) != nil || c.IsCA || now.Before(c.NotBefore) || !now.Before(c.NotAfter) ||
		!slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return time.Time{}, ErrServerCertificate
	}
	expires := time.Time{}
	for _, f := range files {
		l, err := pki.LoadCertificates(f)
		if err != nil {
			return time.Time{}, err
		}
		old := l[0]
		if old.CheckSignatureFrom(ca) != nil || !SameServer(old, c) {
			continue // Of another listener.
		}
		if !c.NotAfter.After(old.NotAfter) {
			expires = old.NotAfter
			continue
		}
		if err := replaceCertificate(f, c); err != nil {
			return time.Time{}, err
		}
		expires = c.NotAfter
	}
	if expires.IsZero() {
		return expires, ErrServerCertificate
	}
	return expires, nil
}

// SameServer returns true if two certificates have the same key and the same names.
func SameServer(a, b *x509.Certificate) bool {
	return bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo) && bytes.Equal(a.RawSubject, b.RawSubject) &&
		slices.Equal(a.DNSNames, b.DNSNames) && slices.EqualFunc(a.IPAddresses, b.IPAddresses, net.IP.Equal)
}

// replaceCertificate changes a file read by every new connection.
func replaceCertificate(file string, c *x509.Certificate) error {
	info, err := os.Stat(file)
	if err != nil {
		return err
	}
	tmp := file + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return err
	}
	_, err = f.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(tmp, file)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}
