/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/vm"
)

// updateTimeout is how much a machine can delay the answer to a user.
const updateTimeout = 5 * time.Second

type certificate struct {
	serial  *big.Int
	expires time.Time
	issued  time.Time
	key     crypto.PublicKey
	pem     []byte
}

// access contains the certificates released to the members of a machine, to
// revoke them. It's only in memory: at each start a machine has a new CA. It's
// protected by the mutex of the host.
type access struct {
	vm      *vm.Machine
	issued  map[string][]certificate // By member.
	revoked []certificate
	number  int64 // Of the last list.
}

func valid(l []certificate) []certificate {
	ans := l[:0]
	for _, c := range l {
		if time.Now().Before(c.expires) {
			ans = append(ans, c)
		}
	}
	return ans
}

func (a *access) reset(v *vm.Machine) {
	if a.vm != v || a.issued == nil {
		*a = access{vm: v, issued: map[string][]certificate{}}
	}
}

// permit returns a certificate for the key of a member. A client asks for it at every
// connection: one just issued is returned again, otherwise with a long validity the
// list of those to revoke would grow too much.
func (a *access) permit(v *vm.Machine, user string, key crypto.PublicKey, validity time.Duration) ([]byte, error) {
	a.reset(v)
	l := valid(a.issued[user])
	for _, c := range l {
		if k, ok := key.(interface{ Equal(crypto.PublicKey) bool }); ok && k.Equal(c.key) && time.Since(c.issued) < validity/100 {
			return c.pem, nil
		}
	}
	cert, err := v.Permit(identity(user), key, validity)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(cert)
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, err
	}
	a.issued[user] = append(l, certificate{c.SerialNumber, c.NotAfter, time.Now(), key, cert})
	return cert, nil
}

// revoke returns the next list, that contains also the previous certificates.
func (a *access) revoke(v *vm.Machine, user string) (int64, []*big.Int) {
	a.reset(v)
	a.revoked = append(valid(a.revoked), valid(a.issued[user])...)
	delete(a.issued, user)
	a.number++
	l := []*big.Int{}
	for _, c := range a.revoked {
		l = append(l, c.serial)
	}
	return a.number, l
}

// update connects to the daemon of a machine, for a change signed by its CA.
func (h *Host) update(v *vm.Machine, f func(context.Context, *pawaanpu.Client) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), updateTimeout)
	defer cancel()
	c, err := v.ClientTLS(readerName)
	if err != nil {
		return err
	}
	r, err := pawaanpu.Dial(ctx, v.Endpoint, pawaanpu.Options{TLS: c, ClientName: readerName, Timeout: updateTimeout})
	if err != nil {
		return err
	}
	defer r.Close()
	return f(ctx, r)
}

// revoke removes a user from a running machine, with the connections and the
// commands. If the machine can't do it, all its connections are closed and the
// last certificate remains valid until its end: it returns this as a warning.
func (h *Host) revoke(id string, m *machine, v *vm.Machine, member string) string {
	if v == nil { // At the next start its CA is another.
		return ""
	}
	m.updating.Lock()
	defer m.updating.Unlock()
	h.mu.Lock()
	number, serials := m.access.revoke(v, member)
	h.mu.Unlock()
	user := identity(member)
	err := func() error {
		crl, err := v.Revoke(number, serials)
		if err != nil {
			return err
		}
		return h.update(v, func(ctx context.Context, r *pawaanpu.Client) error {
			ans, err := r.Runtime.UpdateRevocationList(ctx, crl, user)
			if err == nil {
				h.log.Info("access revoked", "guest", id, "user", user, "certificates", len(serials), "sessions", ans.Sessions, "executions", ans.Executions)
			}
			return err
		})
	}()
	if err == nil {
		return ""
	}
	h.log.Warn("the machine didn't revoke the certificates of the user: its connections are closed, but a certificate saved remains valid until its end",
		"guest", id, "user", user, "maximum", h.cfg.VMs.MemberValidity.String(), "error", err)
	h.public.Disconnect(id)
	return "certificates not revoked by the machine: one saved is valid for at most " + h.cfg.VMs.MemberValidity.String()
}
