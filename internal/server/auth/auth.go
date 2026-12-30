/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package auth contains the names of the metadata and the authentication of
// a request, available to the services.
package auth

import (
	"context"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/session"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol"

	"google.golang.org/grpc/metadata"
)

// Info is the authentication of a request.
type Info struct {
	Identity *security.Identity
	Session  *session.Session // nil for the methods without a session.
	Listener string           // Name of the listener in use.
	// Interrupt ends the stream with an error, also if the service is
	// blocked on a send or on a receive.
	Interrupt func(error)
}

// SessionID returns the id of the session or an empty string.
func (i *Info) SessionID() string {
	if i.Session == nil {
		return ""
	}
	return i.Session.ID
}

type key struct{}

func With(ctx context.Context, i *Info) context.Context { return context.WithValue(ctx, key{}, i) }

// From returns the authentication. The interceptors always define it.
func From(ctx context.Context) *Info { return ctx.Value(key{}).(*Info) }

// Metadata returns the first value of a metadata of the request.
func Metadata(ctx context.Context, name string) string {
	if v := metadata.ValueFromIncomingContext(ctx, name); len(v) > 0 {
		return v[0]
	}
	return ""
}

// Credentials returns the session and the token of the request.
func Credentials(ctx context.Context) (sessionID, token string) {
	return Metadata(ctx, protocol.MetadataSession), Metadata(ctx, protocol.MetadataToken)
}
