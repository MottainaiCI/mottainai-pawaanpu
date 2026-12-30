/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/resources"

	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const (
	proxyConnections = 256
	proxyTimeout     = 30 * time.Second
	proxyIdle        = 10 * time.Minute
)

func dup(f *os.File) (*os.File, error) {
	fd, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), f.Name()), nil
}

var errRefused = errors.New("destination not permitted")

// proxy is the only way out of a workspace with the network proxy: it listens
// inside its network and connects from that of the daemon.
type proxy struct {
	allow, private []config.HostRule
	upstream       *Upstream // nil for direct connections.
	log            *logrus.Entry
	server         *http.Server
	forward        *httputil.ReverseProxy
	slots          resources.Semaphore
	ctx            context.Context
	cancel         context.CancelFunc
}

func newProxy(l net.Listener, s *Spec, upstream *Upstream, log *logrus.Entry) *proxy {
	p := &proxy{log: log, upstream: upstream, slots: resources.NewSemaphore(proxyConnections)}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	for _, x := range []struct {
		rules *[]config.HostRule
		list  []string
	}{{&p.allow, s.ProxyAllow}, {&p.private, s.ProxyPrivate}} {
		for _, r := range x.list {
			if rule, err := config.ParseHostRule(r); err == nil { // Already validated.
				*x.rules = append(*x.rules, rule)
			}
		}
	}
	p.forward = &httputil.ReverseProxy{
		Rewrite:      func(r *httputil.ProxyRequest) { r.Out.Host = r.In.URL.Host },
		Transport:    p.transport(),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) { p.fail(w, r.URL.Host, err) },
	}
	p.server = &http.Server{Handler: p, ReadHeaderTimeout: proxyTimeout, IdleTimeout: time.Minute,
		MaxHeaderBytes: 64 << 10, ErrorLog: nil, BaseContext: func(net.Listener) context.Context { return p.ctx }}
	go func() { _ = p.server.Serve(l) }()
	return p
}

func (p *proxy) Close() {
	p.cancel()
	_ = p.server.Close()
}

func (p *proxy) fail(w http.ResponseWriter, address string, err error) {
	code := http.StatusBadGateway
	if errors.Is(err, errRefused) {
		code, err = http.StatusForbidden, errRefused
		p.log.WithField("address", address).Warn("connection refused by the isolation")
	} else if errors.Is(err, errUpstream) {
		p.log.WithField("address", address).Warn(err)
		if !errors.Is(err, errAnswer) { // The addresses and the paths are of the machine.
			err = errors.New("the upstream proxy is not available")
		}
	}
	http.Error(w, "pawaanpu proxy: "+err.Error(), code)
}

func match(rules []config.HostRule, host, port string) bool {
	for _, r := range rules {
		if r.Match(host, port) {
			return true
		}
	}
	return false
}

// Ranges that aren't reachable from Internet, in addition to those of netip.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("fec0::/10"),
	// They contain an IPv4 address.
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"),
}

// permitted verifies the address of a name already admitted.
func permitted(a netip.Addr, private bool) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return false // Also the metadata of the clouds.
	}
	if private {
		return true
	}
	if a.IsPrivate() {
		return false
	}
	for _, r := range reserved {
		if r.Contains(a) {
			return false
		}
	}
	return true
}

// route verifies a destination. With upstream it's reached with the proxy of the
// network of the machine: an address is that of the request, while the names are
// resolved by that proxy.
func (p *proxy) route(host, port string) (private, upstream bool, err error) {
	// Another program could read in a different way what isn't a name.
	if !config.ValidHost(host) {
		return false, false, errRefused
	}
	if match(p.private, host, port) {
		return true, false, nil
	}
	if !match(p.allow, host, port) {
		return false, false, errRefused
	}
	if p.upstream == nil || p.upstream.isDirect(host, port) {
		return false, false, nil
	}
	if a, err := netip.ParseAddr(host); err == nil && !permitted(a, true) {
		return false, false, errRefused // They would be those of the other machine.
	}
	return false, true, nil
}

func normalize(host string) string { return strings.ToLower(strings.TrimSuffix(host, ".")) }

// dial verifies the name and then the address in use, after the resolution.
func (p *proxy) dial(ctx context.Context, _, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errRefused
	}
	host = normalize(host)
	private, upstream, err := p.route(host, port)
	if err != nil {
		return nil, err
	}
	if upstream {
		return p.upstream.connect(ctx, net.JoinHostPort(host, port))
	}
	d := net.Dialer{Timeout: proxyTimeout, Control: func(_, address string, _ syscall.RawConn) error {
		a, err := netip.ParseAddrPort(address)
		if err != nil || !permitted(a.Addr(), private) {
			return errRefused
		}
		return nil
	}}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.slots.TryAcquire() {
		http.Error(w, "pawaanpu proxy: too many connections", http.StatusServiceUnavailable)
		return
	}
	defer p.slots.Release()
	if r.Method != http.MethodConnect {
		if r.URL.Scheme != "http" || r.URL.Host == "" {
			http.Error(w, "pawaanpu proxy: use it as a proxy", http.StatusBadRequest)
			return
		}
		p.forward.ServeHTTP(w, r)
		return
	}
	up, err := p.dial(r.Context(), "tcp", r.Host)
	if err != nil {
		p.fail(w, r.Host, err)
		return
	}
	defer up.Close()
	down, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer down.Close()
	defer context.AfterFunc(p.ctx, func() { up.Close(); down.Close() })()
	_ = down.SetDeadline(time.Time{})
	if _, err := io.WriteString(down, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(up, buf)
		_ = up.(interface{ CloseWrite() error }).CloseWrite()
	}()
	_, _ = io.Copy(down, up)
	if c, ok := down.(*net.TCPConn); ok {
		_ = c.CloseWrite()
	}
	select {
	case <-done:
	case <-time.After(proxyTimeout):
	}
}
