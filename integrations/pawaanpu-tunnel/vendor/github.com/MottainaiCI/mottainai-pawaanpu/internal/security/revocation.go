/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
)

// maxRevocationList is the maximum size of a list, about 50000 certificates.
const maxRevocationList = 2 << 20

var (
	// ErrRevocationList is returned for a list not signed by the CA of the client.
	ErrRevocationList = errors.New("the list isn't signed by the CA of the certificate in use")
	// ErrOldRevocationList is returned for a list already replaced.
	ErrOldRevocationList = errors.New("the list isn't newer than the current one")
)

type revocationList struct {
	number  *big.Int
	serials map[string]bool
}

// Revocations contains the certificates revoked by their CA. The signature of
// the CA is the only authorization required to change them.
type Revocations struct {
	dir string

	mu    sync.RWMutex
	lists map[string]*revocationList // By CA.
	// namespaces where a CA decides who the clients are, by CA.
	namespaces map[string][]string
}

// Trust records the CAs that identify the clients of a listener, in its namespace.
func (r *Revocations) Trust(namespace string, cas []*x509.Certificate) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ca := range cas {
		if n := issuerID(ca); !slices.Contains(r.namespaces[n], namespace) {
			r.namespaces[n] = append(r.namespaces[n], namespace)
		}
	}
}

// owners returns the identities, in all the listeners, of the users of a chain of CAs.
func (r *Revocations) owners(chain []*x509.Certificate, users []string) map[string]bool {
	ans := map[string]bool{}
	for _, ca := range chain {
		for _, ns := range r.namespaces[issuerID(ca)] {
			for _, u := range users {
				ans[certOwner(ns, u)] = true
			}
		}
	}
	return ans
}

// NewRevocations loads the lists of a previous execution. They are private of the
// daemon, and already verified.
func NewRevocations(dir string) (*Revocations, error) {
	r := &Revocations{dir: dir, lists: map[string]*revocationList{}, namespaces: map[string][]string{}}
	files, _ := filepath.Glob(filepath.Join(dir, "*.crl"))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		l, err := x509.ParseRevocationList(data)
		if err != nil { // Without it a revoked certificate would be admitted.
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if time.Now().After(l.NextUpdate) { // As its CA.
			_ = os.Remove(f)
			continue
		}
		name := filepath.Base(f)
		r.lists[name[:len(name)-len(".crl")]] = newRevocationList(l)
	}
	return r, nil
}

func newRevocationList(l *x509.RevocationList) *revocationList {
	ans := &revocationList{number: l.Number, serials: map[string]bool{}}
	for _, e := range l.RevokedCertificateEntries {
		ans.serials[e.SerialNumber.String()] = true
	}
	return ans
}

func issuerID(ca *x509.Certificate) string {
	sum := sha256.Sum256(ca.Raw)
	return hex.EncodeToString(sum[:])
}

// Update replaces the list of the CA that issued the certificate of a client. It's
// stored before it's used. It returns who owns the resources of the users of the list:
// only names signed by the CA, and only where it identifies the clients.
func (r *Revocations) Update(id *Identity, der []byte) (removed func(owner string) bool, err error) {
	if len(id.chain) < 2 || len(der) > maxRevocationList {
		return nil, ErrRevocationList
	}
	l, err := x509.ParseRevocationList(der)
	ca := id.chain[1]
	if err != nil || l.Number == nil || l.CheckSignatureFrom(ca) != nil {
		return nil, ErrRevocationList
	}
	users, err := pki.RevokedUsers(l)
	if err != nil {
		return nil, ErrRevocationList
	}
	name := issuerID(ca)
	r.mu.Lock()
	defer r.mu.Unlock()
	if old := r.lists[name]; old != nil && l.Number.Cmp(old.number) <= 0 {
		return nil, ErrOldRevocationList
	}
	if err := r.store(name, der); err != nil {
		return nil, err
	}
	r.lists[name] = newRevocationList(l)
	owners := r.owners(id.chain[1:], users)
	return func(owner string) bool { return owners[owner] }, nil
}

func (r *Revocations) store(name string, der []byte) error {
	if err := os.MkdirAll(r.dir, 0700); err != nil {
		return err
	}
	tmp := filepath.Join(r.dir, name+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(der)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(r.dir, name+".crl"))
}

// Revoked returns true if a certificate of a verified chain is in a list. It
// accepts a nil receiver.
func (r *Revocations) Revoked(chain []*x509.Certificate) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.lists) == 0 {
		return false
	}
	for i := 0; i+1 < len(chain); i++ {
		if l := r.lists[issuerID(chain[i+1])]; l != nil && l.serials[chain[i].SerialNumber.String()] {
			return true
		}
	}
	return false
}

// RevokedIdentity returns true if the certificate of an identity is revoked.
func (r *Revocations) RevokedIdentity(id *Identity) bool { return r.Revoked(id.chain) }

// chainExpires returns the end of the validity of a chain.
func chainExpires(chain []*x509.Certificate) time.Time {
	ans := chain[0].NotAfter
	for _, c := range chain[1:] {
		if c.NotAfter.Before(ans) {
			ans = c.NotAfter
		}
	}
	return ans
}
