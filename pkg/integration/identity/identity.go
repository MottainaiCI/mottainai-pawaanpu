/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package identity authenticates the users of the gateways and creates their
// credentials for the runtimes. The credentials of a user are never forwarded:
// for every user the gateway signs a short-lived certificate, so the runtime
// knows who is the author of every operation.
package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"

	"github.com/coreos/go-oidc/v3/oidc"
)

const maxName = 200

var (
	// ErrMissing is returned without credentials.
	ErrMissing = errors.New("credentials missing")
	// ErrInvalid is returned to the client for every refused credential: the
	// details are only for the log.
	ErrInvalid = errors.New("credentials not valid")
)

// User is an authenticated user. The name has a prefix with the method, so
// the same name of two providers is never the same user.
type User struct {
	Name   string // mtls:<common name>, token:<name> or oidc:<claim>.
	Groups []string
	// Expires is the end of the credentials, zero if unknown.
	Expires time.Time
}

func newUser(method, name string) (*User, error) {
	if name == "" || len(name) > maxName || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return nil, fmt.Errorf("%w: name not valid", ErrInvalid)
	}
	return &User{Name: method + ":" + name}, nil
}

// Token is a static credential of a service account: only its hash is in the
// configuration.
type Token struct {
	Name    string    `yaml:"name"`
	SHA256  string    `yaml:"sha256"`
	Groups  []string  `yaml:"groups"`
	Expires time.Time `yaml:"expires"`
}

// OIDC is a provider of access tokens (JWT).
type OIDC struct {
	Issuer         string   `yaml:"issuer"`
	Audience       string   `yaml:"audience"`
	UsernameClaim  string   `yaml:"username_claim"` // Default sub.
	GroupsClaim    string   `yaml:"groups_claim"`   // Default groups.
	RequiredScopes []string `yaml:"required_scopes"`
}

// Config contains the methods admitted.
type Config struct {
	// ClientCA enables the client certificates.
	ClientCA string  `yaml:"client_ca"`
	Tokens   []Token `yaml:"tokens"`
	OIDC     []OIDC  `yaml:"oidc"`
}

// Authenticator verifies the credentials of the HTTP requests.
type Authenticator struct {
	cfg    Config
	mtls   bool
	hashes [][]byte

	mu        sync.Mutex
	verifiers map[string]*oidc.IDTokenVerifier
	client    *http.Client
}

// NewAuthenticator validates the configuration. At least a method is needed.
func NewAuthenticator(cfg Config) (*Authenticator, error) {
	a := &Authenticator{cfg: cfg, mtls: cfg.ClientCA != "", verifiers: map[string]*oidc.IDTokenVerifier{},
		client: &http.Client{Timeout: 10 * time.Second}}
	if !a.mtls && len(cfg.Tokens)+len(cfg.OIDC) == 0 {
		return nil, errors.New("no authentication method defined")
	}
	names := map[string]bool{}
	for _, t := range cfg.Tokens {
		h, err := hex.DecodeString(t.SHA256)
		if err != nil || len(h) != sha256.Size || t.Name == "" || names[t.Name] {
			return nil, fmt.Errorf("token %q: name (unique) and sha256 are mandatory", t.Name)
		}
		names[t.Name] = true
		a.hashes = append(a.hashes, h)
	}
	issuers := map[string]bool{}
	for _, o := range cfg.OIDC {
		if !strings.HasPrefix(o.Issuer, "https://") && !strings.HasPrefix(o.Issuer, "http://127.0.0.1:") {
			return nil, fmt.Errorf("OIDC issuer %q: https is mandatory", o.Issuer)
		}
		if o.Audience == "" {
			return nil, fmt.Errorf("OIDC issuer %q: the audience is mandatory", o.Issuer)
		}
		if issuers[o.Issuer] {
			return nil, fmt.Errorf("OIDC issuer %q defined more than once", o.Issuer)
		}
		issuers[o.Issuer] = true
	}
	// The users of two providers would have the same names.
	if len(cfg.OIDC) > 1 {
		return nil, errors.New("only one OIDC issuer is supported")
	}
	return a, nil
}

// Authenticate returns the user of a request. The TLS certificate must be
// already verified by the server.
func (a *Authenticator) Authenticate(r *http.Request) (*User, error) {
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, token, _ := strings.Cut(h, " ")
		if !strings.EqualFold(scheme, "Bearer") || token == "" {
			return nil, ErrInvalid
		}
		return a.Bearer(r.Context(), strings.TrimSpace(token))
	}
	if a.mtls && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		c := r.TLS.VerifiedChains[0][0]
		if !time.Now().Before(c.NotAfter) { // On a connection still open.
			return nil, fmt.Errorf("%w: certificate expired", ErrInvalid)
		}
		u, err := newUser("mtls", c.Subject.CommonName)
		if err == nil {
			u.Expires = c.NotAfter
			for _, o := range c.Subject.Organization {
				u.Groups = append(u.Groups, "mtls:"+o)
			}
		}
		return u, err
	}
	return nil, ErrMissing
}

// Bearer verifies a static token or a JWT.
func (a *Authenticator) Bearer(ctx context.Context, token string) (*User, error) {
	sum := sha256.Sum256([]byte(token))
	for i, h := range a.hashes {
		if subtle.ConstantTimeCompare(sum[:], h) != 1 {
			continue
		}
		t := a.cfg.Tokens[i]
		if !t.Expires.IsZero() && time.Now().After(t.Expires) {
			return nil, fmt.Errorf("%w: token %s expired", ErrInvalid, t.Name)
		}
		u, err := newUser("token", t.Name)
		if err == nil {
			u.Expires = t.Expires
			for _, g := range t.Groups {
				u.Groups = append(u.Groups, "token:"+g)
			}
		}
		return u, err
	}
	if len(a.cfg.OIDC) == 0 {
		return nil, ErrInvalid
	}
	return a.oidc(ctx, &a.cfg.OIDC[0], token)
}

func (a *Authenticator) verifier(o *OIDC) (*oidc.IDTokenVerifier, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if v := a.verifiers[o.Issuer]; v != nil {
		return v, nil
	}
	// The provider keeps this context to update its keys.
	p, err := oidc.NewProvider(oidc.ClientContext(context.Background(), a.client), o.Issuer)
	if err != nil {
		return nil, err
	}
	v := p.Verifier(&oidc.Config{ClientID: o.Audience})
	a.verifiers[o.Issuer] = v
	return v, nil
}

// oidc verifies signature, issuer, audience, expiration and scopes.
func (a *Authenticator) oidc(ctx context.Context, o *OIDC, token string) (*User, error) {
	v, err := a.verifier(o)
	if err != nil {
		return nil, fmt.Errorf("OIDC provider not available: %w", err)
	}
	t, err := v.Verify(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	claims := map[string]interface{}{}
	if err := t.Claims(&claims); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	list := func(name string) (ans []string) {
		switch c := claims[name].(type) {
		case string:
			return strings.Fields(c)
		case []interface{}:
			for _, i := range c {
				if s, ok := i.(string); ok {
					ans = append(ans, s)
				}
			}
		}
		return
	}
	scopes := append(list("scope"), list("scp")...)
	for _, s := range o.RequiredScopes {
		if !slices.Contains(scopes, s) {
			return nil, fmt.Errorf("%w: scope %s missing", ErrInvalid, s)
		}
	}
	name, claim := t.Subject, o.UsernameClaim
	if claim != "" && claim != "sub" {
		name, _ = claims[claim].(string)
		// Who controls an address not verified could use that of another.
		if verified, ok := claims["email_verified"].(bool); claim == "email" && (!ok || !verified) {
			return nil, fmt.Errorf("%w: email not verified", ErrInvalid)
		}
	}
	u, err := newUser("oidc", name)
	if err != nil {
		return nil, err
	}
	groups := o.GroupsClaim
	if groups == "" {
		groups = "groups"
	}
	for _, g := range list(groups) {
		u.Groups = append(u.Groups, "oidc:"+g)
	}
	u.Expires = t.Expiry
	return u, nil
}

// Delegator signs the certificates of the users with a dedicated CA. The
// runtimes must use it as tls_profiles.<name>.delegation_ca and never as
// client_ca: with it the identities are always delegated:<user>.
type Delegator struct {
	ca       *pki.CA
	lifetime time.Duration
}

// NewDelegator loads the CA. The default lifetime is one hour.
func NewDelegator(cert, key string, lifetime time.Duration) (*Delegator, error) {
	ca, err := pki.LoadCA(cert, key)
	if err != nil {
		return nil, fmt.Errorf("delegation CA: %w", err)
	}
	if !ca.Cert.IsCA {
		return nil, fmt.Errorf("delegation CA: %s is not a CA", cert)
	}
	if lifetime == 0 {
		lifetime = time.Hour
	}
	if lifetime < time.Minute || lifetime > 24*time.Hour {
		return nil, errors.New("the lifetime of the delegated certificates must be between 1m and 24h")
	}
	return &Delegator{ca: ca, lifetime: lifetime}, nil
}

// Certificate creates a certificate for a user. The key remains in memory.
func (d *Delegator) Certificate(user string) (*tls.Certificate, time.Time, error) {
	cert, key, err := d.ca.Issue(user, nil, false, d.lifetime)
	if err != nil {
		return nil, time.Time{}, err
	}
	c, err := tls.X509KeyPair(cert, key)
	return &c, time.Now().Add(d.lifetime), err
}
