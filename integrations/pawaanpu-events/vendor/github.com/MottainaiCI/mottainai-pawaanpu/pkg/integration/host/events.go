/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package host

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Types of the events.
const (
	VMCreated   = "vm.created" // The creation is started.
	VMReady     = "vm.ready"   // The creation is completed.
	VMFailed    = "vm.failed"
	VMRenewed   = "vm.renewed"
	VMShared    = "vm.shared"
	VMUnshared  = "vm.unshared"
	VMRevoked   = "vm.access_revoked" // The end of a revocation pending.
	VMDraining  = "vm.draining"
	VMUndrained = "vm.undrained"
	VMRebooting = "vm.rebooting"
	VMStopped   = "vm.stopped"
	VMStarted   = "vm.started"
	VMPaused    = "vm.paused"
	VMResumed   = "vm.resumed"
	VMRemoved   = "vm.removed"
	VMExpiring  = "vm.certificate_expiring"
	VMDenied    = "vm.denied" // A request refused.

	// Of the guests supplied by the discovery.
	GuestDiscovered = "guest.discovered"
	GuestChanged    = "guest.changed"
	GuestLost       = "guest.lost"
)

// Event of a guest.
type Event struct {
	Sequence   uint64    `json:"sequence"`
	Time       time.Time `json:"time"`
	Type       string    `json:"type"`
	Guest      string    `json:"guest,omitempty"`
	Flavor     string    `json:"flavor,omitempty"`
	Owner      string    `json:"owner,omitempty"`
	Persistent bool      `json:"persistent,omitempty"`
	// Actor is the user that did it, empty if it was the host.
	Actor  string `json:"actor,omitempty"`
	Action string `json:"action,omitempty"` // Of vm.denied.
	Member string `json:"member,omitempty"` // Of vm.shared, vm.unshared and vm.access_revoked.
	// State of vm.draining and guest.*. Of vm.unshared it's Revoked or RevocationPending.
	State  string `json:"state,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Gap reports that some events aren't available anymore.
type Gap struct {
	// Reason is retention, or instance_changed if the events were removed from
	// the host: the sequences restarted.
	Reason string `json:"reason"`
	From   uint64 `json:"from_sequence,omitempty"`
	To     uint64 `json:"to_sequence,omitempty"`
}

// Events are the events after a cursor.
type Events struct {
	Events []Event `json:"events"`
	Cursor string  `json:"cursor"` // For the next request.
	Gap    *Gap    `json:"gap,omitempty"`
}

// CursorNow selects only the new events.
const CursorNow = "now"

// Events returns the events of the machines of the user, or those permitted by
// the action events. Without a cursor it starts from the oldest one. With wait,
// up to MaxWait, it waits for a new event.
func (c *Client) Events(ctx context.Context, after string, wait time.Duration) (*Events, error) {
	ans := &Events{}
	return ans, c.call(ctx, http.MethodGet, "events?after="+url.QueryEscape(after)+"&wait_seconds="+
		strconv.Itoa(int(min(wait, MaxWait)/time.Second)), nil, ans)
}

// DrainOptions of a guest.
type DrainOptions struct {
	// Reboot restarts the guest when it doesn't have connections, or after
	// MaxWaitSeconds (default 1h), then it's available again.
	Reboot         bool   `json:"reboot,omitempty"`
	MaxWaitSeconds uint32 `json:"max_wait_seconds,omitempty"`
}

// Drain marks a guest: the clients must not start new work on it.
func (c *Client) Drain(ctx context.Context, id string, o DrainOptions) (*Guest, error) {
	g := &Guest{}
	return g, c.call(ctx, http.MethodPost, "guests/"+url.PathEscape(id)+"/drain", o, g)
}
