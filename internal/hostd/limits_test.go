/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package hostd

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
	"github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"

	"golang.org/x/time/rate"
)

// limited starts a host with the limits. client returns that of a user.
func limited(t *testing.T, l ManageLimits, hook string) (addr string, log *syncBuffer, client func(user string, h2 bool) *http.Client) {
	var cfg *Config
	h, log, call := managed(t, hook, func(c *Config) { c.Manage.Limits = l; cfg = c })
	addr, stop, err := h.StartManage()
	testutil.Must(t, err)
	t.Cleanup(stop)
	dir := filepath.Dir(cfg.Manage.Cert)
	return addr, log, func(user string, h2 bool) *http.Client {
		call(user, "GET", "") // It creates the certificate, on another listener.
		c, err := pki.ClientTLS(filepath.Join(dir, user+".crt"), filepath.Join(dir, user+".key"), cfg.Manage.ClientCA, "127.0.0.1")
		testutil.Must(t, err)
		tr := &http.Transport{TLSClientConfig: c, ForceAttemptHTTP2: h2}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 20 * time.Second}
	}
}

func do(t *testing.T, c *http.Client, method, url, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	testutil.Must(t, err)
	resp, err := c.Do(req)
	if err != nil {
		t.Errorf("%s %s: %v", method, url, err)
		return 0, ""
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

// Only the body has a deadline: not the operation that follows.
func TestBodyTimeout(t *testing.T) {
	addr, _, client := limited(t, ManageLimits{BodyTimeout: 500 * time.Millisecond, MaxRequests: 1}, "sleep 1.5")
	alice := client("alice", false)
	for _, path := range []string{"/v1/guests", "/v1/guests/vm1/start", "/v1/guests/vm1/drain"} {
		c, err := tls.Dial("tcp", addr, alice.Transport.(*http.Transport).TLSClientConfig)
		testutil.Must(t, err)
		defer c.Close()
		fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: 20\r\n\r\n{", path)
		start := time.Now()
		_ = c.SetReadDeadline(start.Add(10 * time.Second))
		r := bufio.NewReader(c)
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		if _, err := r.ReadByte(); resp.StatusCode != http.StatusRequestTimeout || err != io.EOF || time.Since(start) > 3*time.Second {
			t.Errorf("%s: unexpected answer %d after %s: %v", path, resp.StatusCode, time.Since(start), err)
		}
	}
	for _, h2 := range []bool{false, true} {
		c := client("alice", h2)
		if s, b := do(t, c, "POST", "https://"+addr+"/v1/guests/vm1/start", "{}"); s != http.StatusOK {
			t.Errorf("HTTP/2 %t: unexpected answer of a long operation %d %s", h2, s, b)
		}
		if s, _ := do(t, c, "POST", "https://"+addr+"/v1/guests/vm1/drain", strings.Repeat(" ", maxBody+1)); s != http.StatusRequestEntityTooLarge {
			t.Errorf("HTTP/2 %t: unexpected answer to a large body %d", h2, s)
		}
		// The body arrives slowly also with HTTP/2, where a connection has more requests.
		r, w := io.Pipe()
		defer w.Close()
		go func() { _, _ = w.Write([]byte("{")) }()
		req, _ := http.NewRequest("POST", "https://"+addr+"/v1/guests/vm1/drain", r)
		resp, err := c.Do(req)
		if err != nil {
			t.Errorf("HTTP/2 %t: %v", h2, err)
			continue
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestTimeout || (resp.ProtoMajor == 2) != h2 {
			t.Errorf("HTTP/2 %t: unexpected answer %d %s", h2, resp.StatusCode, resp.Proto)
		}
	}
}

func TestConcurrentRequests(t *testing.T) {
	addr, log, client := limited(t, ManageLimits{MaxRequests: 1, MaxWaiting: 2}, "sleep 2")
	alice, bob, url := client("alice", true), client("bob", true), "https://"+addr+"/v1/"
	status := func(c *http.Client, path string) int { s, _ := do(t, c, "GET", url+path, ""); return s }
	done := make(chan int, 3)
	go func() { s, _ := do(t, alice, "POST", url+"guests/vm1/start", ""); done <- s }()
	time.Sleep(500 * time.Millisecond) // The hook is running.
	if s := status(alice, "guests"); s != http.StatusTooManyRequests {
		t.Errorf("request over the limit: %d", s)
	}
	if s := status(bob, "guests"); s != http.StatusOK {
		t.Errorf("another user is limited: %d", s)
	}
	// Who waits has its own limit.
	for range 2 {
		go func() { done <- status(alice, "events?after=now&wait_seconds=4") }()
	}
	time.Sleep(500 * time.Millisecond)
	if s := status(alice, "events?after=now&wait_seconds=1"); s != http.StatusTooManyRequests {
		t.Errorf("wait over the limit: %d", s)
	}
	if s := status(bob, "events?after=now&wait_seconds=1"); s != http.StatusOK {
		t.Errorf("another user can't wait: %d", s)
	}
	for range 3 {
		if s := <-done; s != http.StatusOK {
			t.Errorf("unexpected answer %d", s)
		}
	}
	if s := status(alice, "guests"); s != http.StatusOK {
		t.Errorf("unexpected answer %d after the end of the requests", s)
	}
	if n := strings.Count(log.String(), `"msg":"requests refused"`); n != 1 {
		t.Errorf("%d refusals on the log", n)
	}
	if strings.Contains(log.String(), "vm.denied") {
		t.Error("the refusals use the events")
	}
}

func TestRequestRate(t *testing.T) {
	l := ManageLimits{Rate: 1, Burst: 3}
	testutil.Must(t, l.validate())
	x := newLimiter(l)
	count := func(user string) (n int) {
		for range 10 {
			if release, _, err := x.acquire(user, false); err == nil {
				release()
				n++
			}
		}
		return
	}
	if a, b := count("alice"), count("bob"); a != 3 || b != 3 {
		t.Errorf("%d and %d requests accepted", a, b)
	}
	time.Sleep(1100 * time.Millisecond)
	if n := count("alice"); n != 1 {
		t.Errorf("%d requests accepted after a second", n)
	}
	// The users without requests are forgotten, those limited aren't.
	x.users["bob"].rate = x.users["alice"].rate
	for i := range 2 * maxIdle {
		u := fmt.Sprint(i)
		x.users[u] = &usage{rate: rate.NewLimiter(1, l.Burst)}
	}
	release, _, err := x.acquire("carol", true)
	testutil.Must(t, err)
	if len(x.users) != 3 || x.users["alice"] == nil {
		t.Errorf("%d users", len(x.users))
	}
	release()
	for _, l := range []ManageLimits{{BodyTimeout: -1}, {MaxRequests: -1}, {MaxWaiting: -1}, {Rate: -1}, {Burst: -1}} {
		if l.validate() == nil {
			t.Errorf("%+v: limits accepted", l)
		}
	}
}
