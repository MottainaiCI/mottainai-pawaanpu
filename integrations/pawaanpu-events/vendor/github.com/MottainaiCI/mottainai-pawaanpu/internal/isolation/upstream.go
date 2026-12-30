/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
)

const maxCredentials = 4 << 10

var (
	errUpstream = errors.New("upstream proxy")
	// errAnswer is for the errors that the commands can see.
	errAnswer = fmt.Errorf("%w: request not accepted", errUpstream)
)

// Upstream is the proxy of the network of the machine.
type Upstream struct {
	address, file string
	direct        []config.DirectRule
}

// NewUpstream returns nil if it isn't defined.
func NewUpstream(c config.UpstreamProxy) (*Upstream, error) {
	if c.Upstream == "" {
		return nil, nil
	}
	u := &Upstream{file: c.CredentialsFile}
	var err error
	if u.address, err = c.Address(); err != nil {
		return nil, err
	}
	for _, s := range c.NoProxy {
		r, err := config.ParseDirectRule(s)
		if err != nil {
			return nil, err
		}
		u.direct = append(u.direct, r)
	}
	if _, _, err := u.credentials(); err != nil {
		return nil, fmt.Errorf("isolation_proxy.credentials_file: %w", err)
	}
	return u, nil
}

func (u *Upstream) isDirect(host, port string) bool {
	for _, r := range u.direct {
		if r.Match(host, port) {
			return true
		}
	}
	return false
}

// credentials reads the file for every connection: a new password doesn't need a
// restart. The errors never contain it.
func (u *Upstream) credentials() (user, password string, err error) {
	if u.file == "" {
		return "", "", nil
	}
	f, err := os.OpenFile(u.file, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		return "", "", err
	}
	if !i.Mode().IsRegular() {
		return "", "", fmt.Errorf("%s isn't a file", u.file)
	}
	if i.Mode().Perm()&0077 != 0 {
		return "", "", fmt.Errorf("%s is accessible by other users: use the mode 0600", u.file)
	}
	if s, ok := i.Sys().(*syscall.Stat_t); ok && s.Uid != 0 && int(s.Uid) != os.Geteuid() {
		return "", "", fmt.Errorf("the owner of %s must be root or the user of the daemon", u.file)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCredentials+1))
	if err != nil {
		return "", "", err
	}
	user, password, ok := strings.Cut(strings.TrimRight(string(data), "\r\n"), ":")
	if !ok || user == "" || len(data) > maxCredentials || strings.ContainsAny(user+password, "\r\n\x00") {
		return "", "", fmt.Errorf("%s must contain only user:password", u.file)
	}
	return user, password, nil
}

func (u *Upstream) dial(ctx context.Context) (net.Conn, error) {
	c, err := (&net.Dialer{Timeout: proxyTimeout}).DialContext(ctx, "tcp", u.address)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUpstream, err)
	}
	return c, nil
}

// refusal is the error for an answer of the proxy.
func refusal(r *http.Response) error {
	if r.StatusCode == http.StatusProxyAuthRequired {
		return fmt.Errorf("%w: it requires valid credentials (%s)", errAnswer, strings.Join(schemes(r.Header), ", "))
	}
	return fmt.Errorf("%w: answer %d", errAnswer, r.StatusCode)
}

// schemes returns the types of authentication, without their parameters.
func schemes(h http.Header) (ans []string) {
	for _, v := range h.Values("Proxy-Authenticate") {
		s, _, _ := strings.Cut(v, " ")
		ans = append(ans, fmt.Sprintf("%.20q", s))
	}
	return ans
}

// tunnel is a connection with the first bytes already read.
type tunnel struct {
	*net.TCPConn
	r io.Reader
}

func (t *tunnel) Read(b []byte) (int, error) { return t.r.Read(b) }

// WriteTo hides that of the connection, that would skip the first bytes.
func (t *tunnel) WriteTo(w io.Writer) (int64, error) {
	return io.Copy(w, struct{ io.Reader }{t.r})
}

// connect opens a tunnel to a destination already verified.
func (u *Upstream) connect(ctx context.Context, address string) (_ net.Conn, err error) {
	user, password, err := u.credentials()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUpstream, err)
	}
	c, err := u.dial(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer func() {
		if !stop() && err == nil {
			err = ctx.Err()
		}
		if err != nil {
			c.Close()
		}
	}()
	_ = c.SetDeadline(time.Now().Add(proxyTimeout))
	head := "CONNECT " + address + " HTTP/1.1\r\nHost: " + address + "\r\n"
	if user != "" {
		head += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password)) + "\r\n"
	}
	if _, err := io.WriteString(c, head+"\r\n"); err != nil {
		return nil, fmt.Errorf("%w: %w", errUpstream, err)
	}
	br := bufio.NewReader(io.LimitReader(c, 64<<10))
	r, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUpstream, err)
	}
	if r.StatusCode != http.StatusOK {
		return nil, refusal(r)
	}
	_ = c.SetDeadline(time.Time{})
	return &tunnel{c.(*net.TCPConn), io.MultiReader(io.LimitReader(br, int64(br.Buffered())), c)}, nil
}

// transport executes the requests without TLS.
type transport struct {
	p                *proxy
	direct, upstream *http.Transport
}

func (p *proxy) transport() http.RoundTripper {
	t := &transport{p: p, direct: &http.Transport{DialContext: p.dial, DisableCompression: true, Proxy: nil,
		ResponseHeaderTimeout: proxyIdle, IdleConnTimeout: time.Minute}}
	if u := p.upstream; u != nil {
		t.upstream = &http.Transport{DisableCompression: true, ResponseHeaderTimeout: proxyIdle, IdleConnTimeout: time.Minute,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return u.dial(ctx) },
			Proxy: func(*http.Request) (*url.URL, error) {
				user, password, err := u.credentials()
				if err != nil {
					return nil, fmt.Errorf("%w: %w", errUpstream, err)
				}
				x := &url.URL{Scheme: "http", Host: u.address}
				if user != "" {
					x.User = url.UserPassword(user, password)
				}
				return x, nil
			}}
	}
	return t
}

func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}
	_, upstream, err := t.p.route(normalize(r.URL.Hostname()), port)
	if err != nil {
		return nil, err
	}
	if !upstream {
		return t.direct.RoundTrip(r)
	}
	resp, err := t.upstream.RoundTrip(r)
	if err == nil && resp.StatusCode == http.StatusProxyAuthRequired {
		// It isn't for the command, that doesn't know the credentials.
		resp.Body.Close()
		return nil, refusal(resp)
	}
	return resp, err
}
