/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package security

import (
	"net"
	"sync"
	"time"

	"google.golang.org/grpc/credentials"
)

// maxCheck is the maximum delay between two checks of an expiration.
const maxCheck = 20 * time.Second

// CheckAfter returns when an expiration must be verified. The timers don't count the
// time of a machine paused, or a change of its clock: the certificates do.
func CheckAfter(expires time.Time) time.Duration {
	return max(min(time.Until(expires), maxCheck), 0)
}

// CloseExpired closes the connections of the clients at the end of their
// certificate, also without requests. A client that renewed it connects again.
func CloseExpired(c credentials.TransportCredentials) credentials.TransportCredentials {
	return &expiring{c}
}

type expiring struct {
	credentials.TransportCredentials
}

func (e *expiring) Clone() credentials.TransportCredentials {
	return &expiring{e.TransportCredentials.Clone()}
}

func (e *expiring) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	c, info, err := e.TransportCredentials.ServerHandshake(raw)
	if err != nil {
		return nil, nil, err
	}
	t, ok := info.(credentials.TLSInfo)
	if !ok {
		return c, info, nil
	}
	var expires time.Time
	for _, chain := range t.State.VerifiedChains {
		if x := chainExpires(chain); x.After(expires) {
			expires = x
		}
	}
	if expires.IsZero() {
		return c, info, nil
	}
	ans := &expiringConn{Conn: c, expires: expires}
	ans.mu.Lock()
	defer ans.mu.Unlock()
	ans.timer = time.AfterFunc(CheckAfter(expires), ans.check)
	return ans, info, nil
}

type expiringConn struct {
	net.Conn
	expires time.Time

	mu     sync.Mutex
	timer  *time.Timer
	closed bool
}

func (c *expiringConn) check() {
	if !time.Now().Before(c.expires) {
		c.Close()
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.timer.Reset(CheckAfter(c.expires))
	}
}

func (c *expiringConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.timer.Stop()
	c.mu.Unlock()
	return c.Conn.Close()
}
