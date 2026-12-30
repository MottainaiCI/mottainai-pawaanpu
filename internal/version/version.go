/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package version contains the version of the project. The Build variables are
// defined by the linker.
package version

const (
	Version = "0.1.0"
	// Protocol is the version of the API: the major version is the v1 of the
	// protobuf packages.
	Protocol = "1.0"
)

var (
	BuildTime      string
	BuildCommit    string
	BuildGoVersion string
)
