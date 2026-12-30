//go:build linux && arm64

/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package isolation

var deniedI386, notImplementedI386 []uint32

const (
	socketI386 = 0
	cloneI386  = 0
)
