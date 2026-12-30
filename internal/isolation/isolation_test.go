//go:build linux && (amd64 || arm64)

/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestPermitted(t *testing.T) {
	for a, x := range map[string]struct{ public, private bool }{
		"1.1.1.1": {true, true}, "2606:4700::1": {true, true}, "10.0.0.1": {false, true}, "192.168.1.1": {false, true},
		"fd00::1": {false, true}, "100.64.0.1": {false, true}, "127.0.0.1": {}, "::1": {}, "169.254.169.254": {},
		"fe80::1": {}, "0.0.0.0": {}, "::": {}, "224.0.0.1": {}, "::ffff:127.0.0.1": {}, "::ffff:169.254.169.254": {},
		"::ffff:10.0.0.1": {false, true}, "64:ff9b::a00:1": {false, true}, "2002:a00:1::": {false, true},
	} {
		if ip := netip.MustParseAddr(a); permitted(ip, false) != x.public || permitted(ip, true) != x.private {
			t.Errorf("unexpected result for %s", a)
		}
	}
}

func TestProxyRefusals(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "private") }))
	defer target.Close()
	_, port, _ := net.SplitHostPort(target.Listener.Addr().String())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log := logrus.New()
	log.SetOutput(io.Discard)
	// Admitted by name, but with an address of the machine.
	p := newProxy(l, &Spec{ProxyAllow: []string{"localhost:" + port}, ProxyPrivate: []string{"127.0.0.1:" + port}}, nil, logrus.NewEntry(log))
	defer p.Close()
	u, _ := url.Parse("http://" + l.Addr().String())
	c := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return u, nil }}}
	for _, h := range []string{"localhost:" + port, "127.0.0.1:" + port, "other.example:80"} {
		r, err := c.Get("http://" + h + "/")
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("%s: unexpected status %s", h, r.Status)
		}
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, "CONNECT "+h+" HTTP/1.1\r\nHost: "+h+"\r\n\r\n")
		line, _ := bufio.NewReader(conn).ReadString('\n')
		conn.Close()
		if !strings.Contains(line, "403") {
			t.Errorf("CONNECT %s: unexpected answer %q", h, line)
		}
	}
}
