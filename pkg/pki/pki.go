/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package pki creates the certificates for the development, the tests and
// the small installations. It doesn't replace a real certification authority.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

// DefaultServerName is the DNS name of the certificate of the runtime,
// verified by the clients of the vsock transport.
const DefaultServerName = "mottainai-pawaanpu"

// CA is a certification authority.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// NewCA creates a certification authority.
func NewCA(name string, validity time.Duration) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	t := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(validity),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key}, nil
}

// LoadCA reads a CA created with WriteFiles.
func LoadCA(certFile, keyFile string) (*CA, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: only the ECDSA keys are supported", keyFile)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key}, nil
}

// Issue creates a certificate for a server (with hosts) or a client. It
// returns the PEM of the certificate and of the key.
func (ca *CA) Issue(name string, hosts []string, server bool, validity time.Duration) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := ca.Sign(&key.PublicKey, name, hosts, server, validity)
	if err != nil {
		return nil, nil, err
	}
	return encode(der, key)
}

// Sign creates a certificate, as DER, for an existing key.
func (ca *CA) Sign(key crypto.PublicKey, name string, hosts []string, server bool, validity time.Duration) ([]byte, error) {
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	t := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(validity),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		for _, h := range hosts {
			if ip := net.ParseIP(h); ip != nil {
				t.IPAddresses = append(t.IPAddresses, ip)
			} else {
				t.DNSNames = append(t.DNSNames, h)
			}
		}
	}
	return x509.CreateCertificate(rand.Reader, t, ca.Cert, key, ca.Key)
}

// Renew creates a certificate, as DER, like an existing one: same key, names and use. The
// duration is that of the old certificate if validity is zero. It never ends after the CA.
func (ca *CA) Renew(old *x509.Certificate, validity time.Duration) ([]byte, error) {
	if old.IsCA {
		return nil, errors.New("it's the certificate of a CA")
	}
	if err := old.CheckSignatureFrom(ca.Cert); err != nil {
		return nil, fmt.Errorf("it wasn't issued by this CA: %w", err)
	}
	if !time.Now().Before(ca.Cert.NotAfter) {
		return nil, fmt.Errorf("the CA expired on %s", ca.Cert.NotAfter.UTC().Format(time.DateOnly))
	}
	if validity < 0 {
		return nil, errors.New("the validity must be positive")
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	start := time.Now().Add(-5 * time.Minute)
	end := start.Add(old.NotAfter.Sub(old.NotBefore))
	if validity != 0 {
		end = time.Now().Add(validity)
	}
	if end.After(ca.Cert.NotAfter) {
		end = ca.Cert.NotAfter
	}
	t := &x509.Certificate{
		SerialNumber: sn, RawSubject: old.RawSubject, NotBefore: start, NotAfter: end,
		KeyUsage: old.KeyUsage, ExtKeyUsage: old.ExtKeyUsage, UnknownExtKeyUsage: old.UnknownExtKeyUsage,
		DNSNames: old.DNSNames, IPAddresses: old.IPAddresses, EmailAddresses: old.EmailAddresses, URIs: old.URIs,
	}
	return x509.CreateCertificate(rand.Reader, t, ca.Cert, old.PublicKey, ca.Key)
}

// revokedUsers is the extension of a list with the common names of the users removed, as
// a sequence of strings. The other programs ignore it: it isn't critical.
var revokedUsers = asn1.ObjectIdentifier{2, 25, 1718237204, 1}

// Revoke creates the list, as DER, of the certificates of the CA that aren't valid
// anymore. The number must increase at each new list. users, optional, are the common
// names whose executions must end too.
func (ca *CA) Revoke(number int64, serials []*big.Int, users ...string) ([]byte, error) {
	now := time.Now()
	l := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now.Add(-5 * time.Minute), NextUpdate: ca.Cert.NotAfter}
	for _, s := range serials {
		l.RevokedCertificateEntries = append(l.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: now})
	}
	if len(users) > 0 {
		v, err := asn1.Marshal(users)
		if err != nil {
			return nil, err
		}
		l.ExtraExtensions = []pkix.Extension{{Id: revokedUsers, Value: v}}
	}
	return x509.CreateRevocationList(rand.Reader, l, ca.Cert, ca.Key)
}

// RevokedUsers returns the names of the users of a list created with Revoke. The
// signature of the list must be already verified.
func RevokedUsers(l *x509.RevocationList) ([]string, error) {
	for _, e := range l.Extensions {
		if !e.Id.Equal(revokedUsers) {
			continue
		}
		users := []string{}
		if rest, err := asn1.Unmarshal(e.Value, &users); err != nil || len(rest) > 0 {
			return nil, errors.New("invalid users of the revocation list")
		}
		return users, nil
	}
	return nil, nil
}

// PEM returns the certificate and the key of the CA.
func (ca *CA) PEM() ([]byte, []byte, error) { return encode(ca.Cert.Raw, ca.Key) }

func encode(der []byte, key *ecdsa.PrivateKey) ([]byte, []byte, error) {
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), nil
}

// WriteFiles writes the certificate and the key (mode 0600). The existing
// files are never overwritten.
func WriteFiles(certFile, keyFile string, cert, key []byte) error {
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{{keyFile, key, 0600}, {certFile, cert, 0644}} {
		w, err := os.OpenFile(f.name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, f.mode)
		if err != nil {
			return err
		}
		_, err = w.Write(f.data)
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// ReplaceCertificate changes the file of a certificate with a single operation: who
// reads it at the same time finds the old or the new one. The permissions remain.
func ReplaceCertificate(file string, c *x509.Certificate) error {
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

// LoadCertificates reads all the certificates of a PEM file.
func LoadCertificates(file string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	ans := []*x509.Certificate{}
	for {
		var b *pem.Block
		if b, data = pem.Decode(data); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		ans = append(ans, c)
	}
	if len(ans) == 0 {
		return nil, fmt.Errorf("no certificates found on %s", file)
	}
	return ans, nil
}

func tlsConfig(cert, key, ca string) (*tls.Config, *x509.CertPool, error) {
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		return nil, nil, fmt.Errorf("error on load certificate %s: %w", cert, err)
	}
	data, err := os.ReadFile(ca)
	if err != nil {
		return nil, nil, fmt.Errorf("error on load CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, nil, fmt.Errorf("no certificates found on %s", ca)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13}, pool, nil
}

// ServerTLS returns the configuration of a listener. The certificate is read
// for every connection: it could be renewed without a restart.
func ServerTLS(cert, key, clientCA string, otherCAs ...*x509.Certificate) (*tls.Config, error) {
	c, pool, err := tlsConfig(cert, key, clientCA)
	if err != nil {
		return nil, err
	}
	for _, ca := range otherCAs {
		pool.AddCert(ca)
	}
	c.ClientAuth, c.ClientCAs = tls.RequireAndVerifyClientCert, pool
	c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		p, err := tls.LoadX509KeyPair(cert, key)
		return &p, err
	}
	return c, nil
}

// ClientTLS returns the configuration of a client.
func ClientTLS(cert, key, serverCA, serverName string) (*tls.Config, error) {
	c, pool, err := tlsConfig(cert, key, serverCA)
	if err != nil {
		return nil, err
	}
	c.RootCAs, c.ServerName = pool, serverName
	c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		p, err := tls.LoadX509KeyPair(cert, key)
		return &p, err
	}
	return c, nil
}

// LoadPool reads a file with one or more CAs.
func LoadPool(file string) (*x509.CertPool, error) {
	certs, err := LoadCertificates(file)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, nil
}
