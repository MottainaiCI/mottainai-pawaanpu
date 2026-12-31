//go:build linux && (amd64 || arm64)

/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"

	"github.com/sirupsen/logrus"
)

// company is the proxy of a network: it answers in place of the destinations.
type company struct {
	mu   sync.Mutex
	seen []string
	auth string // Required value of Proxy-Authorization.
	code int    // Answer in place of the normal one.
}

func (c *company) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, r.Method+" "+r.RequestURI)
	if c.auth != "" && r.Header.Get("Proxy-Authorization") != c.auth {
		w.Header().Set("Proxy-Authenticate", `Basic realm="company"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	if c.code != 0 {
		w.WriteHeader(c.code)
		return
	}
	if r.Method != http.MethodConnect {
		fmt.Fprintf(w, "upstream %s auth=%q", r.Host, r.Header.Get("Authorization"))
		return
	}
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	// The first bytes of the destination arrive with the answer.
	_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nX-Proxy: a\r\n\r\nhello ")
	go func() {
		defer conn.Close()
		data, _ := io.ReadAll(buf)
		_, _ = conn.Write(bytes.ToUpper(data))
	}()
}

func (c *company) set(auth string, code int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.auth, c.code, c.seen = auth, code, nil
}

func (c *company) requests() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.seen, ", ")
}

type upstreamFixture struct {
	t       *testing.T
	address string
	log     bytes.Buffer
}

func newUpstreamFixture(t *testing.T, c config.UpstreamProxy, s *Spec) *upstreamFixture {
	t.Helper()
	u, err := NewUpstream(c)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &upstreamFixture{t: t, address: l.Addr().String()}
	log := logrus.New()
	log.SetOutput(&f.log)
	p := newProxy(l, s, u, logrus.NewEntry(log))
	t.Cleanup(p.Close)
	return f
}

// connect returns the status and the answer of a tunnel.
func (f *upstreamFixture) connect(target string) (int, string) {
	f.t.Helper()
	conn, err := net.Dial("tcp", f.address)
	if err != nil {
		f.t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nping", target, target)
	br := bufio.NewReader(conn)
	r, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		f.t.Fatal(err)
	}
	if r.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(data)
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	data, _ := io.ReadAll(br)
	return r.StatusCode, string(data)
}

func (f *upstreamFixture) get(address string) (int, string, http.Header) {
	f.t.Helper()
	u, _ := url.Parse("http://" + f.address)
	tr := &http.Transport{Proxy: http.ProxyURL(u)}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest(http.MethodGet, "http://"+address+"/x", nil)
	req.Header.Set("Authorization", "mine")
	r, err := tr.RoundTrip(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer r.Body.Close()
	data, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(data), r.Header
}

func TestUpstream(t *testing.T) {
	c := &company{}
	s := httptest.NewServer(c)
	defer s.Close()
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	f := newUpstreamFixture(t, config.UpstreamProxy{Upstream: s.URL, NoProxy: []string{"localhost", "*.unused.example"}},
		&Spec{ProxyAllow: []string{"*.example.org", "203.0.113.80", "10.1.2.3:5000", "localhost:" + port, "127.0.0.1", "169.254.169.254"},
			ProxyPrivate: []string{"127.0.0.9:" + port}})

	for target, want := range map[string]string{"www.example.org:443": "", "WWW.Example.org.:443": "www.example.org:443",
		"203.0.113.80:443": "", "10.1.2.3:5000": ""} {
		c.set("", 0)
		if want == "" {
			want = target
		}
		if code, out := f.connect(target); code != 200 || out != "hello PING" || c.requests() != "CONNECT "+want {
			t.Errorf("%s: unexpected answer %d %q with %q", target, code, out, c.requests())
		}
	}
	c.set("", 0)
	if code, out, _ := f.get("www.example.org"); code != 200 || out != `upstream www.example.org auth="mine"` ||
		c.requests() != "GET http://www.example.org/x" {
		t.Errorf("unexpected answer %d %q with %q", code, out, c.requests())
	}

	// Refused without a request to the other proxy. The direct connections are
	// refused by the check of the address.
	c.set("", 0)
	for _, target := range []string{"example.org:443", "www.example.org:22", "other.example:443", "127.0.0.1:443", "169.254.169.254:80",
		"localhost:" + port, "127.0.0.9:" + port, "evil.example/a.example.org:443", "evil.example#.example.org:443",
		"evil.example%00.example.org:443", "a.unused.example:443"} {
		if code, out := f.connect(target); code != http.StatusForbidden && code != http.StatusBadRequest {
			t.Errorf("%s: unexpected answer %d %q", target, code, out)
		}
	}
	if code, _, _ := f.get("other.example"); code != http.StatusForbidden {
		t.Errorf("unexpected answer %d", code)
	}
	if r := c.requests(); r != "" {
		t.Errorf("unexpected requests %q", r)
	}

	// The errors of the other proxy.
	for auth, code := range map[string]int{"": http.StatusForbidden, "Basic x": 0} {
		c.set(auth, code)
		if got, out := f.connect("www.example.org:443"); got != http.StatusBadGateway || !strings.Contains(out, "upstream proxy") {
			t.Errorf("unexpected answer %d %q", got, out)
		}
	}
	c.set("Basic x", 0) // The order of the map is random.
	if got, out, h := f.get("www.example.org"); got != http.StatusBadGateway || h.Get("Proxy-Authenticate") != "" || !strings.Contains(out, "credentials") {
		t.Errorf("unexpected answer %d %q %v", got, out, h)
	}
	s.CloseClientConnections()
	s.Close()
	if got, out := f.connect("www.example.org:443"); got != http.StatusBadGateway || strings.Contains(out, "127.0.0.1") {
		t.Errorf("unexpected answer %d %q", got, out)
	}
	if got, _, _ := f.get("www.example.org"); got != http.StatusBadGateway {
		t.Errorf("unexpected answer %d", got)
	}
}

func TestUpstreamCredentials(t *testing.T) {
	c := &company{}
	s := httptest.NewServer(c)
	defer s.Close()
	file := filepath.Join(t.TempDir(), "cred")
	write := func(data string, mode os.FileMode) {
		t.Helper()
		_ = os.Remove(file)
		if err := os.WriteFile(file, []byte(data), mode); err != nil {
			t.Fatal(err)
		}
	}
	conf := config.UpstreamProxy{Upstream: s.URL, CredentialsFile: file}
	if _, err := NewUpstream(conf); err == nil {
		t.Error("missing file accepted")
	}
	for _, x := range []struct {
		data string
		mode os.FileMode
	}{{"u:secret", 0644}, {"secret", 0600}, {":secret", 0600}, {"u:secret\r\nX: y", 0600}, {"", 0600}, {"u:" + strings.Repeat("s", maxCredentials), 0600}} {
		write(x.data, x.mode)
		if _, err := NewUpstream(conf); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%.20q %o: unexpected error %v", x.data, x.mode, err)
		}
	}

	basic := func(v string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(v)) }
	write("DOM\\u:se:cret@\n", 0600)
	f := newUpstreamFixture(t, conf, &Spec{ProxyAllow: []string{"www.example.org"}})
	check := func(want int) {
		t.Helper()
		if code, out := f.connect("www.example.org:443"); code != want {
			t.Errorf("CONNECT: unexpected answer %d %q", code, out)
		}
		if code, out, _ := f.get("www.example.org"); code != want {
			t.Errorf("GET: unexpected answer %d %q", code, out)
		}
	}
	c.set(basic("DOM\\u:se:cret@"), 0)
	check(200)
	// A new password is used without a restart.
	c.set(basic("u:new"), 0)
	check(502)
	write("u:new", 0600)
	check(200)
	_ = os.Remove(file)
	check(502)
	for _, x := range []string{"cret", "new", basic("u:new")[6:]} {
		if strings.Contains(f.log.String(), x) {
			t.Errorf("the log contains the credentials: %s", f.log.String())
		}
	}
}
