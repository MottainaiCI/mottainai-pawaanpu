/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/host"
	"github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

// shared is a persistent machine of alice, with bob as member.
type shared struct {
	*lab
	dir, state, id string
	alice, bob     *host.Client
}

func newShared(t *testing.T, retry time.Duration, set func(*Config)) *shared {
	timeout, first, last := updateTimeout, revocationRetry, revocationMaxRetry
	t.Cleanup(func() { updateTimeout, revocationRetry, revocationMaxRetry = timeout, first, last })
	updateTimeout, revocationRetry, revocationMaxRetry = time.Second, retry, retry
	s := &shared{dir: testutil.FakeQEMU(t), state: filepath.Join(t.TempDir(), "vms")}
	s.lab = newLab(t, func(c *Config) {
		persistentConfig(s.dir, s.state)(c)
		c.VMs.StopTimeout = time.Second
		if set != nil {
			set(c)
		}
	})
	s.alice, s.bob = s.client("alice"), s.client("bob")
	ctx := testutil.Context(t)
	g, err := s.alice.Create(ctx, host.Create{Flavor: "builder", Persistent: true, Members: []string{"bob"}})
	testutil.Must(t, err)
	_, err = s.alice.Wait(ctx, g.ID)
	testutil.Must(t, err)
	s.id = g.ID
	return s
}

// suspend stops the daemon of the machine, as a machine suspended.
func (s *shared) suspend() (resume func()) {
	s.Helper()
	data, err := os.ReadFile(filepath.Join(s.dir, "pids"))
	testutil.Must(s, err)
	pids := strings.Fields(string(data))
	pid, err := strconv.Atoi(pids[len(pids)-1])
	testutil.Must(s, err)
	testutil.Must(s, syscall.Kill(pid, syscall.SIGSTOP))
	return func() { testutil.Must(s, syscall.Kill(pid, syscall.SIGCONT)) }
}

// saved returns how a user enters, to use it also after its removal.
func (s *shared) saved(c *host.Client) func() error {
	s.Helper()
	g, err := c.Get(context.Background(), s.id, 0)
	testutil.Must(s, err)
	e, tc, err := c.Runtime(g)
	testutil.Must(s, err)
	return func() error { return enter(e, tc) }
}

func enter(e pawaanpu.Endpoint, c *tls.Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := pawaanpu.Dial(ctx, e, pawaanpu.Options{TLS: c})
	if err == nil {
		r.Close()
	}
	return err
}

func (s *shared) remove(state string, blocked bool) {
	s.Helper()
	r, err := s.alice.RemoveMember(context.Background(), s.id, "bob")
	testutil.Must(s, err)
	if r.State != state || r.Blocked != blocked || (r.Reason != "") != (state == host.RevocationPending) || r.User != "bob" || r.ID != s.id {
		s.Errorf("unexpected revocation %+v", r)
	}
}

// pending verifies what the owner sees and what remains on the disk.
func (s *shared) pending(want bool) {
	s.Helper()
	g, err := s.alice.Get(context.Background(), s.id, 0)
	testutil.Must(s, err)
	data, err := os.ReadFile(filepath.Join(s.state, "persistent", s.id, machineFile))
	testutil.Must(s, err)
	if slices.Contains(g.RevocationPending, "bob") != want || strings.Contains(string(data), "revocations:") != want || slices.Contains(g.Members, "bob") {
		s.Errorf("unexpected state, pending %v, members %v: %s", g.RevocationPending, g.Members, data)
	}
}

func (s *shared) completed() {
	s.Helper()
	testutil.Eventually(s, "the end of the revocation", func() bool {
		g, err := s.alice.Get(context.Background(), s.id, 0)
		return err == nil && len(g.RevocationPending) == 0
	})
	s.pending(false)
	if n := strings.Count(strings.Join(s.types(s.alice, s.id), " "), host.VMRevoked); n != 1 {
		s.Errorf("%d events of the end of the revocation", n)
	}
}

// A machine suspended receives the list when it returns.
func TestRevocationRetry(t *testing.T) {
	s := newShared(t, 500*time.Millisecond, nil)
	alice, bob := s.saved(s.alice), s.saved(s.bob)
	testutil.Must(t, bob())
	resume := s.suspend()
	s.remove(host.RevocationPending, false)
	s.pending(true)
	s.remove(host.RevocationPending, false) // It tries again.
	_, err := s.bob.Get(context.Background(), s.id, 0)
	s.fails(err, "NOT_FOUND")
	if !strings.Contains(s.log.String(), `"action":"unshare","status":202`) {
		t.Error("the audit doesn't have the state of the revocation")
	}
	resume()
	s.completed()
	if bob() == nil {
		t.Error("the certificate of a removed member still works")
	}
	testutil.Must(t, alice())
	_, err = s.alice.RemoveMember(context.Background(), s.id, "bob")
	s.fails(err, "NOT_FOUND")
}

// Who returns during a pending revocation enters with a new certificate, not with that
// revoked, and its commands aren't cancelled.
func TestRevocationShareAgain(t *testing.T) {
	s := newShared(t, time.Hour, nil)
	old := s.saved(s.bob)
	resume := s.suspend()
	s.remove(host.RevocationPending, false)
	testutil.Must(t, s.alice.Share(context.Background(), s.id, "bob"))
	resume()
	again := s.saved(s.bob)
	testutil.Must(t, again())
	s.h.mu.Lock()
	g := s.h.guests[s.id]
	s.h.mu.Unlock()
	if reason := s.h.deliver(g, ""); reason != "" {
		t.Errorf("unexpected reason %s", reason)
	}
	if old() == nil {
		t.Error("the previous certificate still works")
	}
	testutil.Must(t, again())
	if !strings.Contains(s.log.String(), `"msg":"access revoked","guest":"`+s.id+`","user":"","certificates":1`) {
		t.Error("the list contains a user that returned")
	}
}

// With strict_revocation nobody enters until the machine confirms.
func TestStrictRevocation(t *testing.T) {
	s := newShared(t, time.Hour, func(c *Config) { c.VMs.StrictRevocation = true })
	alice, bob := s.saved(s.alice), s.saved(s.bob)
	resume := s.suspend()
	s.remove(host.RevocationPending, true)
	resume()
	// The machine is available, but it doesn't have the list.
	if g, _ := s.alice.Get(context.Background(), s.id, 0); !g.AccessBlocked {
		t.Error("the block isn't visible")
	}
	if guests, _ := s.h.State(); !slices.ContainsFunc(guests, func(g GuestState) bool { return g.AccessBlocked && len(g.RevocationPending) == 1 }) {
		t.Error("the block isn't in the status")
	}
	if bob() == nil || alice() == nil {
		t.Error("connection accepted during the revocation")
	}
	s.remove(host.Revoked, false)
	s.completed()
	testutil.Must(t, alice())
	if bob() == nil {
		t.Error("the certificate of a removed member still works")
	}

	// Without certificates to revoke nobody is blocked.
	testutil.Must(t, s.alice.Share(context.Background(), s.id, "bob"))
	resume = s.suspend()
	s.remove(host.RevocationPending, false)
	resume()
	testutil.Must(t, alice())
}

// After a reboot, or a restart of the host, the CA of the machine is another.
func TestRevocationRestart(t *testing.T) {
	for name, strict := range map[string]bool{"reboot": false, "host": true} {
		t.Run(name, func(t *testing.T) {
			s := newShared(t, time.Hour, func(c *Config) {
				c.VMs.StrictRevocation = strict
				c.Manage.Access[0].Guests, c.Manage.Access[0].Actions = []string{"*"}, []string{"*"}
			})
			bob := s.saved(s.bob)
			s.suspend()
			s.remove(host.RevocationPending, strict)
			if name == "reboot" {
				testutil.Must(t, s.alice.Action(context.Background(), s.id, "reboot"))
			} else {
				s.close()
				if data, _ := os.ReadFile(filepath.Join(s.state, "persistent", s.id, machineFile)); !strings.Contains(string(data), "revocations:") {
					t.Errorf("revocation not stored: %s", data)
				}
				s.start()
				s.alice = s.client("alice")
				_, err := s.alice.Wait(testutil.Context(t), s.id)
				testutil.Must(t, err)
			}
			s.completed()
			if bob() == nil {
				t.Error("the certificate of a removed member still works")
			}
			testutil.Must(t, s.saved(s.alice)())
		})
	}
}
