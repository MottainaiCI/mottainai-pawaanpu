/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package security contains the identities of the clients and the
// authorization of the transports.
package security

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/permission"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/transport/unix"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// Identity is an authenticated client.
type Identity struct {
	// Expires is the end of the certificate, zero without one: nothing of the
	// client can last more.
	Expires time.Time
	chain   []*x509.Certificate

	// Name is the owner of the resources: it's stable if the certificate is
	// renewed.
	Name string
	// Key binds the sessions to the credential used: the fingerprint of the
	// certificate or the uid.
	Key   string
	Admin bool
	// Namespace of the listener, empty for the common one. The administrators
	// of a namespace can't access to the other resources.
	Namespace string
	// Isolation is the profile of the workspaces created by the client, empty
	// without isolation.
	Isolation string
	// IsolationAllowed are the profiles that it can select.
	IsolationAllowed []string
	// Permissions are the operations permitted on the transport in use.
	Permissions *permission.Set
	// Limits are the max resources of the client on the transport in use.
	Limits config.IdentityLimits
}

// CanAccess returns true if the identity can use a resource of the owner.
func (i *Identity) CanAccess(owner string) bool {
	return i.Name == owner || i.RuntimeAdmin() ||
		i.Admin && strings.HasPrefix(owner, i.Namespace+"/")
}

// RuntimeAdmin returns true for an administrator of the whole runtime.
func (i *Identity) RuntimeAdmin() bool { return i.Admin && i.Namespace == "" }

// Policy is the authorization policy of a transport.
type Policy struct {
	// Namespace, optional, separates the identities of the listener.
	Namespace string
	// Revocations, optional, contains the certificates not valid anymore.
	Revocations *Revocations

	access     config.AccessConfig
	unix       bool
	delegation []*x509.Certificate
	def        *permission.Set
	delegated  *permission.Set
	identities map[string]*permission.Set
	isolation  map[string]string   // By identity.
	allowed    map[string][]string // Only those with their own list.
	// Limits of the clients, like the permissions.
	defLimits, delegatedLimits config.IdentityLimits
	limits                     map[string]config.IdentityLimits
}

const certPrefix = "cert:"

// certOwner returns the name of the identity of a certificate not delegated.
func certOwner(namespace, commonName string) string {
	if namespace != "" {
		namespace += "/"
	}
	return namespace + certPrefix + commonName
}

// DelegatedPrefix is the prefix of the identities certified by a gateway.
const DelegatedPrefix = "delegated:"

// NewPolicy creates the policy of a transport. delegation contains the CAs of
// the delegated identities.
func NewPolicy(cfg *config.Config, access config.AccessConfig, unixSocket bool, delegation []*x509.Certificate) (*Policy, error) {
	p := &Policy{access: access, unix: unixSocket, delegation: delegation, identities: map[string]*permission.Set{},
		isolation: map[string]string{}, allowed: map[string][]string{}, limits: map[string]config.IdentityLimits{}}
	var err error
	if p.def, err = cfg.Permissions(access.Policy); err != nil {
		return nil, err
	}
	p.delegated, p.defLimits = p.def, cfg.IdentityLimits(access.Policy)
	p.delegatedLimits = p.defLimits
	if access.DelegatedPolicy != "" {
		if p.delegated, err = cfg.Permissions(access.DelegatedPolicy); err != nil {
			return nil, err
		}
		p.delegatedLimits = cfg.IdentityLimits(access.DelegatedPolicy)
	}
	for _, i := range access.Identities {
		if i.IsolationAllowed != nil { // Also an empty list replaces that of the listener.
			p.allowed[i.Name] = *i.IsolationAllowed
		}
		if i.Isolation != "" {
			p.isolation[i.Name] = i.Isolation
		}
		if i.Policy == "" {
			continue
		}
		if p.identities[i.Name], err = cfg.Permissions(i.Policy); err != nil {
			return nil, err
		}
		p.limits[i.Name] = cfg.IdentityLimits(i.Policy)
	}
	return p, nil
}

// isDelegated returns true if a chain ends with a CA of the delegation.
func (p *Policy) isDelegated(chains [][]*x509.Certificate) bool {
	for _, c := range chains {
		for _, ca := range p.delegation {
			if slices.ContainsFunc(c[1:], ca.Equal) {
				return true
			}
		}
	}
	return false
}

// Authenticate returns the identity of the peer of the connection.
func (p *Policy) Authenticate(ctx context.Context) (*Identity, error) {
	pr, ok := peer.FromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "peer not available")
	}
	var id, prefix, key string
	var chain []*x509.Certificate
	var expires time.Time
	var delegated bool
	switch info := pr.AuthInfo.(type) {
	case credentials.TLSInfo:
		if len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 {
			return nil, status.Error(codes.Unauthenticated, "client certificate not verified")
		}
		// The connection could be open for a long time: what the handshake
		// verified could be changed.
		for _, c := range info.State.VerifiedChains {
			if e := chainExpires(c); chain == nil || e.After(expires) {
				chain, expires = c, e
			}
		}
		if !time.Now().Before(expires) {
			return nil, status.Error(codes.Unauthenticated, "client certificate expired")
		}
		if slices.ContainsFunc(info.State.VerifiedChains, p.Revocations.Revoked) {
			return nil, status.Error(codes.Unauthenticated, "client certificate revoked")
		}
		leaf := info.State.VerifiedChains[0][0]
		if leaf.Subject.CommonName == "" {
			return nil, status.Error(codes.Unauthenticated, "client certificate without common name")
		}
		sum := sha256.Sum256(leaf.Raw)
		id, prefix, key = leaf.Subject.CommonName, certPrefix, certPrefix+hex.EncodeToString(sum[:])
		if delegated = p.isDelegated(info.State.VerifiedChains); delegated {
			id, prefix = DelegatedPrefix+id, ""
		} else if strings.HasPrefix(id, DelegatedPrefix) {
			return nil, status.Error(codes.Unauthenticated, "common name reserved")
		}
	case unix.AuthInfo:
		id = strconv.FormatUint(uint64(info.UID), 10)
		prefix, key = "uid:", "uid:"+id
	default:
		return nil, status.Error(codes.Unauthenticated, "client not authenticated")
	}

	admin := !delegated && slices.Contains(p.access.Admins, id)
	allowed := admin || slices.Contains(p.access.Allowed, id) ||
		delegated && slices.Contains(p.access.Allowed, DelegatedPrefix+"*")
	if !allowed && len(p.access.Allowed) == 0 {
		allowed = !p.unix || id == "0" || id == strconv.Itoa(os.Geteuid())
	}
	if !allowed {
		return nil, status.Error(codes.PermissionDenied, "client not authorized")
	}
	permissions, limits, profile := p.def, p.defLimits, p.access.Isolation
	if delegated {
		permissions, limits = p.delegated, p.delegatedLimits
		if v := p.access.DelegatedIsolation; v != "" {
			profile = v
		}
	}
	if v := p.isolation[id]; v != "" {
		profile = v
	}
	selectable := p.access.IsolationAllowed
	if v, ok := p.allowed[id]; ok {
		selectable = v
	}
	if s, ok := p.identities[id]; ok {
		permissions, limits = s, p.limits[id]
	}
	if admin && p.Namespace == "" {
		permissions = permissions.Administrator()
		limits = config.IdentityLimits{} // It must always be able to intervene.
	}
	if ns := p.Namespace; ns != "" {
		// Also the key: a session can't be used from another namespace.
		prefix, key = ns+"/"+prefix, ns+"/"+key
	}
	return &Identity{Name: prefix + id, Key: key, Admin: admin, Namespace: p.Namespace,
		Isolation: profile, IsolationAllowed: selectable, Permissions: permissions, Limits: limits,
		Expires: expires, chain: chain}, nil
}

// CanUse returns true if the client can use a workspace with the isolation
// profile, empty without isolation.
func (i *Identity) CanUse(profile string) bool {
	return i.Isolation == "" || profile == i.Isolation || slices.Contains(i.IsolationAllowed, profile)
}

// Selectable returns true if the client can create workspaces with a profile.
func (i *Identity) Selectable(profile string) bool {
	return profile != "" && (profile == i.Isolation || slices.Contains(i.IsolationAllowed, profile))
}

// NewID returns a random identifier of a resource.
func NewID(prefix string) string {
	b := make([]byte, 10)
	_, _ = rand.Read(b) // It never fails.
	return prefix + "-" + hex.EncodeToString(b)
}

// Token is a random credential: only the hash is kept in memory.
type Token struct{ hash [sha256.Size]byte }

func NewToken(prefix string) (string, Token) {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // It never fails.
	s := prefix + "." + base64.RawURLEncoding.EncodeToString(b)
	return s, Token{hash: sha256.Sum256([]byte(s))}
}

// Verify compares the token in constant time.
func (t Token) Verify(s string) bool {
	h := sha256.Sum256([]byte(s))
	return subtle.ConstantTimeCompare(h[:], t.hash[:]) == 1
}
