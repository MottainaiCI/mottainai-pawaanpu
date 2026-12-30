/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package protocol contains the constants shared by the runtime and by the
// clients. The messages are on the packages v1.
package protocol

// Metadata of the requests.
const (
	MetadataSession       = "x-pawaanpu-session"
	MetadataToken         = "x-pawaanpu-token"
	MetadataTransfer      = "x-pawaanpu-transfer"
	MetadataTransferToken = "x-pawaanpu-transfer-token"
	// MetadataIdempotencyKey permits to repeat the requests that create an
	// execution, a workspace or a secret.
	MetadataIdempotencyKey = "x-pawaanpu-idempotency-key"
)
