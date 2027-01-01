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
	"log/slog"
	"maps"
	"math/big"
	"slices"
	"strings"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/vm"
)

// updateTimeout is how much a machine can delay the answer to a user.
var updateTimeout = 5 * time.Second

type certificate struct {
	serial  *big.Int
	expires time.Time
	issued  time.Time
	key     crypto.PublicKey
	pem     []byte
	sent    bool // To the machine, in a list.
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
	a.issued[user] = append(l, certificate{serial: c.SerialNumber, expires: c.NotAfter, issued: time.Now(), key: key, pem: cert})
	return cert, nil
}

// revoke moves the certificates of a user between those of the next list.
func (a *access) revoke(v *vm.Machine, user string) {
	a.reset(v)
	a.revoked = append(valid(a.revoked), valid(a.issued[user])...)
	delete(a.issued, user)
}

// list returns the next list, that contains also the previous certificates. Every
// attempt has its number: the machine could have received the previous one.
func (a *access) list(v *vm.Machine) (int64, []*big.Int) {
	a.reset(v)
	a.revoked = valid(a.revoked)
	a.number++
	l := []*big.Int{}
	for _, c := range a.revoked {
		l = append(l, c.serial)
	}
	return a.number, l
}

// delivered marks the certificates of a list received by the machine.
func (a *access) delivered(serials []*big.Int) {
	for i, c := range a.revoked {
		if slices.Contains(serials, c.serial) { // The same pointers.
			a.revoked[i].sent = true
		}
	}
}

// exposed returns true if a certificate revoked can still be used.
func (a *access) exposed(v *vm.Machine) bool {
	return a.vm == v && slices.ContainsFunc(a.revoked, func(c certificate) bool { return !c.sent && time.Now().Before(c.expires) })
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

var (
	// The attempts to deliver a list are delayed up to the second one.
	revocationRetry    = 5 * time.Second
	revocationMaxRetry = 30 * time.Second
)

// anotherCA is the reason of the end of a revocation: at every start a machine accepts
// only the certificates of a new CA.
const anotherCA = "the machine was stopped or restarted: its previous CA isn't valid anymore"

// retry is the next attempt to deliver the list of a machine.
type retry struct {
	attempts int
	next     time.Time
	active   bool
}

// blocked returns true if nobody can connect to a machine, because a certificate
// revoked would be accepted. It must be called with the mutex.
func (h *Host) blocked(m *machine) bool {
	return h.cfg.VMs.StrictRevocation && m.vm != nil && len(m.pending) > 0 && m.access.exposed(m.vm)
}

// deliver sends to a machine the certificates of the members removed: they can't
// enter, and their connections and commands end. If the machine can't receive it the
// connections are closed, the members remain pending and it returns the reason: see
// retryRevocations. The end of the others pending, without member, is an event.
func (h *Host) deliver(g *guest, member string) string {
	m, id := g.machine, g.ID
	m.updating.Lock()
	defer m.updating.Unlock()
	h.mu.Lock()
	if len(m.pending) == 0 { // By another attempt.
		h.mu.Unlock()
		return ""
	}
	v, sent := m.vm, maps.Clone(m.pending)
	if v == nil {
		defer h.mu.Unlock()
		h.revoked(g, sent, member, anotherCA)
		return ""
	}
	users := []string{}
	for u := range sent {
		// Who returned in the meantime has other certificates.
		if !slices.ContainsFunc(append([]string{m.owner}, m.members...), func(s string) bool { return identity(s) == identity(u) }) {
			users = append(users, identity(u))
		}
	}
	slices.Sort(users)
	number, serials := m.access.list(v)
	h.mu.Unlock()
	crl, err := v.Revoke(number, serials, users...)
	if err == nil {
		err = h.update(v, func(ctx context.Context, r *pawaanpu.Client) error {
			ans, err := r.Runtime.UpdateRevocationList(ctx, crl)
			if err == nil {
				h.log.Info("access revoked", "guest", id, "user", strings.Join(users, ","), "certificates", len(serials), "sessions", ans.Sessions, "executions", ans.Executions)
			}
			return err
		})
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case err == nil:
		if m.vm == v {
			m.access.delivered(serials)
		}
		h.revoked(g, sent, member, "")
		return ""
	case m.vm != v:
		h.revoked(g, sent, member, anotherCA)
		return ""
	case pawaanpu.IsUnimplemented(err) && !m.access.exposed(v):
		// Its daemon will never receive it.
		h.revoked(g, sent, member, "the certificates are expired")
		return ""
	}
	m.retry.attempts++
	m.retry.next = time.Now().Add(min(revocationRetry<<min(m.retry.attempts-1, 10), revocationMaxRetry))
	reason := "certificates not revoked by the machine: "
	switch {
	case h.blocked(m):
		reason += "all the connections are refused until it confirms"
	case !m.access.exposed(v):
		reason += "they are expired or never issued, but its commands could be still running"
	default:
		reason += "one saved is valid for at most " + h.cfg.VMs.MemberValidity.String()
	}
	level := slog.LevelDebug
	if member != "" || m.retry.attempts == 1 {
		level = slog.LevelWarn
		// The next attempts don't disturb who remains.
		h.public.Disconnect(id)
	}
	h.log.Log(context.Background(), level, "the machine didn't revoke the certificates of the users removed: its connections are closed and it will be tried again",
		"guest", id, "users", slices.Sorted(maps.Keys(sent)), "attempts", m.retry.attempts, "blocked", h.blocked(m),
		"maximum", h.cfg.VMs.MemberValidity.String(), "error", err)
	return reason
}

// revoked ends some revocations. Those of the member are reported by the caller. It
// must be called with the mutex.
func (h *Host) revoked(g *guest, users map[string]time.Time, member, reason string) {
	m := g.machine
	if len(users) == 0 {
		return
	}
	for _, u := range slices.Sorted(maps.Keys(users)) {
		if !m.pending[u].Equal(users[u]) { // Removed again in the meantime.
			continue
		}
		delete(m.pending, u)
		if u != member {
			h.emit(g, host.Event{Type: host.VMRevoked, Member: u, Reason: reason})
			h.log.Info("revocation completed", "guest", g.ID, "user", u, "reason", reason, "delay", time.Since(users[u]).Round(time.Second).String())
		}
	}
	if len(m.pending) == 0 {
		m.retry.attempts, m.retry.next = 0, time.Time{}
	}
	if h.guests[g.ID] == g {
		_ = h.save(g) // At worst it's completed again at the next start.
	}
}

// retryRevocations sends again the lists not received, i.e. because the machine was
// suspended or its daemon was restarting.
func (h *Host) retryRevocations() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, g := range h.guests {
		m := g.machine
		if m == nil || len(m.pending) == 0 || m.retry.active || m.vm != nil && time.Now().Before(m.retry.next) {
			continue
		}
		m.retry.active = true
		h.vms.wg.Add(1)
		go func() {
			defer h.vms.wg.Done()
			h.deliver(g, "")
			h.mu.Lock()
			m.retry.active = false
			h.mu.Unlock()
		}()
	}
}
