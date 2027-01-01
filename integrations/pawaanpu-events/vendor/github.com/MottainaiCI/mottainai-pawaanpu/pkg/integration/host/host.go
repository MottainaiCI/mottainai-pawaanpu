/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package host is the client of the management of pawaanpu-hostd: the list and
// the control of the guests of a host, and the creation of virtual machines.
package host

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
)

// States of the machines created from a flavor. Also the other guests can be
// stopped or in drain.
const (
	Creating = "creating"
	Running  = "running"
	Failed   = "failed"
	// Only for the persistent machines.
	Starting = "starting"
	Stopping = "stopping"
	Stopped  = "stopped"
	// Drain and DrainReboot: the guest is running but it must not receive new
	// work. With DrainReboot it will be available again after its reboot.
	Drain       = "drain"
	DrainReboot = "drain-reboot"
)

// MaxWait is the max duration of the wait of Get for every request.
const MaxWait = 60 * time.Second

// Guest is a guest of the host.
type Guest struct {
	ID      string            `json:"id"`
	Labels  map[string]string `json:"labels,omitempty"`
	State   string            `json:"state,omitempty"`
	Healthy bool              `json:"healthy"`
	Actions []string          `json:"actions"` // Permitted and available.
	// Source is the discovery that listed the guest, if any.
	Source string `json:"source,omitempty"`

	// Only for the machines created from a flavor.
	Flavor string `json:"flavor,omitempty"`
	Owner  string `json:"owner,omitempty"`
	Owned  bool   `json:"owned,omitempty"` // By who asks.
	// Members are the other users that can enter, only for them and for the
	// owner. Shared is true if who asks is one of them.
	Members []string `json:"members,omitempty"`
	Shared  bool     `json:"shared,omitempty"`
	// RevocationPending are the members removed that the machine doesn't know yet:
	// see RemoveMember. Only for the owner.
	RevocationPending []string `json:"revocation_pending,omitempty"`
	// AccessBlocked is true if the host refuses the connections until the end of the
	// revocations.
	AccessBlocked bool       `json:"access_blocked,omitempty"`
	CreatedAt     *time.Time `json:"created_at,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	// Persistent machines don't expire and restart with the host.
	Persistent bool   `json:"persistent,omitempty"`
	Error      string `json:"error,omitempty"`
	// Connections open, only for the guests in drain.
	Connections *int `json:"connections,omitempty"`
	// RebootBefore is the max time of a drain-reboot.
	RebootBefore *time.Time `json:"reboot_before,omitempty"`
	// System is what the system of a running machine declares: use it as
	// information, not to decide who can access. It's updated by List.
	System *System `json:"system,omitempty"`
	// Access is only for the owner and the members of a running machine, see Get.
	Access *Access `json:"access,omitempty"`
}

// System describes the system of a machine. The sizes are in bytes, the disk is
// that of the workspaces.
type System struct {
	CPUs            uint32      `json:"cpus"`
	Load            *float64    `json:"load,omitempty"` // Average of the last minute.
	MemoryTotal     uint64      `json:"memory_total"`
	MemoryAvailable uint64      `json:"memory_available"`
	DiskTotal       uint64      `json:"disk_total"`
	DiskAvailable   uint64      `json:"disk_available"`
	Interfaces      []Interface `json:"interfaces,omitempty"`
}

// Interface is a network interface of a machine.
type Interface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`        // With the length of the prefix.
	Uplink    bool     `json:"uplink,omitempty"` // Connected outside of the machine.
}

// Addresses returns the IPs to reach the machine: those of its uplinks, IPv6
// only without IPv4.
func (s *System) Addresses() []string {
	if s == nil {
		return nil
	}
	var v4, v6 []string
	for _, i := range s.Interfaces {
		if !i.Uplink {
			continue
		}
		for _, a := range i.Addresses {
			switch p, err := netip.ParsePrefix(a); {
			case err != nil:
			case p.Addr().Is4():
				v4 = append(v4, p.Addr().String())
			default:
				v6 = append(v6, p.Addr().String())
			}
		}
	}
	if len(v4) > 0 {
		return v4
	}
	return v6
}

// CPU returns the load and the number of CPUs, i.e. 0.35/2, or only the second
// if the daemon of the machine doesn't declare the load.
func (s *System) CPU() string {
	if s == nil || s.CPUs == 0 {
		return ""
	}
	if s.Load == nil {
		return fmt.Sprint(s.CPUs)
	}
	return fmt.Sprintf("%.2f/%d", *s.Load, s.CPUs)
}

// Disk returns the space used and the total, i.e. 1.9/11.7 GiB.
func (s *System) Disk() string {
	if s == nil || s.DiskTotal == 0 {
		return ""
	}
	const gib = 1 << 30
	return fmt.Sprintf("%.1f/%.1f GiB", float64(s.DiskTotal-min(s.DiskAvailable, s.DiskTotal))/gib, float64(s.DiskTotal)/gib)
}

// Access is what the owner or a member needs to connect to a machine: there isn't a
// secret, the key is that of the certificate used for the request.
type Access struct {
	CA          string `json:"ca"`          // Verifies the machine.
	Certificate string `json:"certificate"` // Of who asks.
	Ports       Ports  `json:"ports"`       // Of the host.
}

// Ports of the planes.
type Ports struct {
	Control uint32 `json:"control"`
	Data    uint32 `json:"data"`
	Events  uint32 `json:"events"`
}

// Flavor is a type of machine defined by the administrator of the host.
type Flavor struct {
	Name        string            `json:"name"`
	Type        string            `json:"type"` // Only qemu.
	Description string            `json:"description,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Arch        string            `json:"arch"`
	CPUs        int               `json:"cpus"`
	MemoryMiB   int               `json:"memory_mib"`
	Disk        string            `json:"disk,omitempty"`
	Network     string            `json:"network"`
	// Persistent is true if who asks can create also persistent machines, and
	// PersistentOnly if it can't create the others.
	Persistent     bool `json:"persistent,omitempty"`
	PersistentOnly bool `json:"persistent_only,omitempty"`
	// State of the image. It's empty with the previous versions of the host.
	State string `json:"state,omitempty"`
}

// States of the image of a flavor: only with ready the machines can be created.
const (
	FlavorReady     = "ready"
	FlavorPreparing = "preparing"
	FlavorFailed    = "failed"
)

// Create is the request of a machine.
type Create struct {
	Flavor     string `json:"flavor"`
	TTLSeconds uint32 `json:"ttl_seconds,omitempty"` // 0: default of the host.
	// Members are the other users that can enter in the machine.
	Members []string `json:"members,omitempty"`
	// Persistent machines don't expire: the host must permit them to the user.
	Persistent bool `json:"persistent,omitempty"`
}

// Error is an answer of the host.
type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// IsNotFound returns true if the guest doesn't exist or isn't visible.
func IsNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

// Client of a host. It's safe for concurrent use.
type Client struct {
	address, host string
	tls           *tls.Config
	http          *http.Client
}

// New creates a client. address is <name>:<port> of the management. The name
// is also that verified on the certificate, if it isn't already defined.
func New(address string, c *tls.Config) (*Client, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, fmt.Errorf("invalid address %q of the host: use <name>:<port>", address)
	}
	if c = c.Clone(); c.ServerName == "" {
		c.ServerName = host
	}
	return &Client{address: address, host: host, tls: c, http: &http.Client{Transport: &http.Transport{
		TLSClientConfig: c, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 30 * time.Second,
		DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext}}}, nil
}

// Close closes the idle connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) call(ctx context.Context, method, path string, body, dst interface{}) error {
	var r io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+c.address+"/v1/"+path, r)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error *Error `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != nil {
			e.Error.Status = resp.StatusCode
			return e.Error
		}
		return errors.New("unexpected answer of the host: " + resp.Status)
	}
	if dst == nil {
		return nil
	}
	return json.Unmarshal(data, dst)
}

// List returns the guests visible.
func (c *Client) List(ctx context.Context) ([]Guest, error) {
	var ans struct {
		Guests []Guest `json:"guests"`
	}
	return ans.Guests, c.list(ctx, "guests", &ans)
}

func (c *Client) list(ctx context.Context, path string, dst interface{}) error {
	return c.call(ctx, http.MethodGet, path, nil, dst)
}

// Flavors returns the types of machines that can be created.
func (c *Client) Flavors(ctx context.Context) ([]Flavor, error) {
	var ans struct {
		Flavors []Flavor `json:"flavors"`
	}
	return ans.Flavors, c.list(ctx, "flavors", &ans)
}

// Get returns a guest. With wait, up to MaxWait, it waits for the end of a
// creation in progress.
func (c *Client) Get(ctx context.Context, id string, wait time.Duration) (*Guest, error) {
	g := &Guest{}
	return g, c.call(ctx, http.MethodGet, "guests/"+url.PathEscape(id)+"?wait_seconds="+
		strconv.Itoa(int(min(wait, MaxWait)/time.Second)), nil, g)
}

// Create starts the creation of a machine and returns immediately: see Wait.
func (c *Client) Create(ctx context.Context, r Create) (*Guest, error) {
	g := &Guest{}
	return g, c.call(ctx, http.MethodPost, "guests", r, g)
}

// Wait waits for the end of the start of a machine. It could be also stopped or
// in drain.
func (c *Client) Wait(ctx context.Context, id string) (*Guest, error) {
	for {
		g, err := c.Get(ctx, id, 20*time.Second)
		var e *Error
		switch {
		case errors.As(err, &e) && e.Status == http.StatusTooManyRequests: // The machine isn't affected.
			select {
			case <-ctx.Done():
				return nil, err
			case <-time.After(time.Second):
			}
		case err != nil:
			return nil, err
		case g.State == Failed:
			return nil, &Error{Status: http.StatusBadGateway, Code: "VM_FAILED", Message: g.Error}
		case g.State != Creating && g.State != Starting:
			return g, nil
		}
	}
}

// Renew moves the expiration of a machine from now, 0 for the default.
func (c *Client) Renew(ctx context.Context, id string, ttl time.Duration) (*Guest, error) {
	g := &Guest{}
	return g, c.call(ctx, http.MethodPost, "guests/"+url.PathEscape(id)+"/renew",
		map[string]int64{"ttl_seconds": int64(ttl / time.Second)}, g)
}

// Share permits to another user to enter in a machine.
func (c *Client) Share(ctx context.Context, id, user string) error {
	return c.call(ctx, http.MethodPut, "guests/"+url.PathEscape(id)+"/members/"+url.PathEscape(user), nil, nil)
}

// States of a Revocation.
const (
	Revoked           = "revoked"
	RevocationPending = "revocation_pending"
)

// Revocation is the result of the removal of a member.
type Revocation struct {
	ID   string `json:"id"`
	User string `json:"user"`
	// State is RevocationPending if the machine didn't confirm it: the user doesn't
	// receive other certificates, but one saved could be valid until its end. The host
	// tries again until the end, that is the event VMRevoked. It's empty with the previous
	// versions of the host.
	State  string `json:"revocation"`
	Reason string `json:"reason,omitempty"`
	// Blocked is true if in the meantime the host refuses all the connections.
	Blocked bool `json:"access_blocked,omitempty"`
}

// RemoveMember removes a user, with its connections and its commands. An error is only
// for a user not removed: see State. For a revocation pending it tries again.
func (c *Client) RemoveMember(ctx context.Context, id, user string) (*Revocation, error) {
	r := &Revocation{}
	return r, c.call(ctx, http.MethodDelete, "guests/"+url.PathEscape(id)+"/members/"+url.PathEscape(user), nil, r)
}

// Unshare is RemoveMember for who doesn't need the state of the revocation.
func (c *Client) Unshare(ctx context.Context, id, user string) error {
	_, err := c.RemoveMember(ctx, id, user)
	return err
}

// Destroy removes a machine created from a flavor with its disk.
func (c *Client) Destroy(ctx context.Context, id string) error {
	return c.call(ctx, http.MethodDelete, "guests/"+url.PathEscape(id), nil, nil)
}

// Action executes start, stop, reboot, pause, resume or undrain, with a hook or on a
// persistent machine.
func (c *Client) Action(ctx context.Context, id, action string) error {
	return c.call(ctx, http.MethodPost, "guests/"+url.PathEscape(id)+"/"+url.PathEscape(action), nil, nil)
}

// Runtime returns how to connect to the daemon of a machine of the user, from
// an answer of Get, Wait or Renew.
func (c *Client) Runtime(g *Guest) (pawaanpu.Endpoint, *tls.Config, error) {
	e := pawaanpu.Endpoint{Transport: "tcp", Host: c.host}
	if g.Access == nil {
		return e, nil, fmt.Errorf("the guest %s isn't a running machine of the user or shared with it", g.ID)
	}
	e.Ports = pawaanpu.PlanePorts(g.Access.Ports)
	roots := x509.NewCertPool()
	block, _ := pem.Decode([]byte(g.Access.Certificate))
	if block == nil || !roots.AppendCertsFromPEM([]byte(g.Access.CA)) {
		return e, nil, errors.New("invalid certificates in the answer of the host")
	}
	own, err := c.certificate()
	if err != nil {
		return e, nil, err
	}
	return e, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: g.ID,
		Certificates: []tls.Certificate{{Certificate: [][]byte{block.Bytes}, PrivateKey: own.PrivateKey}}}, nil
}

func (c *Client) certificate() (*tls.Certificate, error) {
	if c.tls.GetClientCertificate != nil {
		return c.tls.GetClientCertificate(&tls.CertificateRequestInfo{})
	}
	if len(c.tls.Certificates) == 0 {
		return nil, errors.New("certificate of the client not defined")
	}
	return &c.tls.Certificates[0], nil
}
