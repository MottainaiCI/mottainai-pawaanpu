/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/duration"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

// The certificate of a temporary machine ends with it, and a renewal moves both up to
// the end of the CA.
func TestRenewCertificate(t *testing.T) {
	dir, state := testutil.FakeQEMU(t), filepath.Join(t.TempDir(), "vms")
	l := newLab(t, func(c *Config) {
		persistentConfig(dir, state)(c)
		c.VMs.MaxTTL = duration.Duration(3 * 24 * time.Hour)
		c.VMs.CAValidity = duration.Duration(4 * 24 * time.Hour)
		c.VMs.MemberValidity = duration.Duration(2 * 24 * time.Hour)
	})
	ctx := testutil.Context(t)
	alice, bob := l.client("alice"), l.client("bob")
	_, err := alice.Create(ctx, host.Create{Flavor: "small", TTLSeconds: uint32(73 * 3600)})
	if l.fails(err, "INVALID_ARGUMENT"); err == nil || !strings.Contains(err.Error(), "between 1m and 3d") {
		t.Errorf("unexpected error %v", err)
	}
	g, err := alice.Create(ctx, host.Create{Flavor: "small", TTLSeconds: 600, Members: []string{"bob"}})
	testutil.Must(t, err)
	id := g.ID
	g, err = alice.Wait(ctx, id)
	testutil.Must(t, err)
	e, c, err := alice.Runtime(g)
	testutil.Must(t, err)
	served := func() *x509.Certificate {
		conn, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", port(t, l, id)), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // Only to read it.
		testutil.Must(t, err)
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0]
	}
	near := func(what string, d time.Time, expected time.Time) {
		t.Helper()
		if x := d.Sub(expected); x < -5*time.Second || x > clockMargin+5*time.Second {
			t.Errorf("%s: %s in place of %s", what, d, expected)
		}
	}
	near("first certificate", served().NotAfter, *g.ExpiresAt)
	owner, err := pawaanpu.Dial(ctx, e, pawaanpu.Options{TLS: c})
	testutil.Must(t, err)
	defer owner.Close()
	session := owner.Session().Session.Id

	g, err = alice.Renew(ctx, id, 3*24*time.Hour)
	testutil.Must(t, err)
	near("machine renewed", *g.ExpiresAt, time.Now().Add(3*24*time.Hour))
	near("certificate renewed", served().NotAfter, *g.ExpiresAt)
	if _, err := owner.Workspaces.List(ctx); err != nil || owner.Session().Session.Id != session {
		t.Errorf("the owner was disconnected: %v", err)
	}

	// The member has its own duration, and doesn't collect certificates.
	for range 5 {
		b, err := bob.Get(ctx, id, 0)
		testutil.Must(t, err)
		_, bc, err := bob.Runtime(b)
		testutil.Must(t, err)
		cert, err := x509.ParseCertificate(bc.Certificates[0].Certificate[0])
		testutil.Must(t, err)
		near("member", cert.NotAfter, time.Now().Add(2*24*time.Hour))
	}
	l.h.mu.Lock()
	m := l.h.guests[id].machine
	if n := len(m.access.issued["bob"]); n != 1 {
		t.Errorf("%d certificates of the member", n)
	}
	m.created = m.created.Add(-2 * 24 * time.Hour) // It has lived two days.
	limit := l.h.maxExpires(m)
	l.h.mu.Unlock()
	expires := *g.ExpiresAt
	_, err = alice.Renew(ctx, id, 3*24*time.Hour)
	if l.fails(err, "FAILED_PRECONDITION"); err == nil || !strings.Contains(err.Error(), limit.UTC().Format(time.RFC3339)) {
		t.Errorf("unexpected error %v", err)
	}

	// Without the confirmation of the machine nothing changes.
	l.h.mu.Lock()
	m.created = m.created.Add(2 * 24 * time.Hour)
	l.h.mu.Unlock()
	_, err = alice.Renew(ctx, id, time.Hour) // Shorter: the certificate is already valid.
	testutil.Must(t, err)
	g, err = alice.Renew(ctx, id, 71*time.Hour)
	testutil.Must(t, err)
	expires = *g.ExpiresAt
	data, _ := os.ReadFile(filepath.Join(dir, "pids"))
	pid, _ := strconv.Atoi(strings.Fields(string(data))[0])
	testutil.Must(t, syscall.Kill(pid, syscall.SIGSTOP))
	time.Sleep(time.Second)
	_, err = alice.Renew(ctx, id, 72*time.Hour)
	l.fails(err, "VM_FAILED")
	testutil.Must(t, syscall.Kill(pid, syscall.SIGCONT))
	if g, err := alice.Get(ctx, id, 0); err != nil || !g.ExpiresAt.Equal(expires) {
		t.Errorf("expiration changed: %+v %v", g, err)
	}
	_, err = alice.Renew(ctx, id, 72*time.Hour)
	testutil.Must(t, err)
	near("last certificate", served().NotAfter, time.Now().Add(72*time.Hour))
}

func port(t *testing.T, l *lab, id string) string {
	l.h.mu.Lock()
	defer l.h.mu.Unlock()
	return strconv.FormatUint(uint64(l.h.guests[id].Endpoint.Ports.Control), 10)
}
