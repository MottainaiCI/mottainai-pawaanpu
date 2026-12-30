/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package pawaanpu

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseEndpoint reads vsock:<cid>, tcp:<host>, unix[:<directory>] or, for the
// sockets with a TLS profile, unix-tls:<directory>. The ports, optional, are
// <control>,<data>,<events>. tls is true if Options.TLS is mandatory.
func ParseEndpoint(s, ports string) (e Endpoint, tls bool, err error) {
	transport, address, _ := strings.Cut(s, ":")
	e.Transport, tls = transport, transport != "unix"
	switch transport {
	case "vsock":
		cid, err := strconv.ParseUint(address, 10, 32)
		if err != nil {
			return e, tls, fmt.Errorf("invalid CID %q", address)
		}
		e.CID = uint32(cid)
	case "tcp":
		e.Host = strings.Trim(address, "[]")
	case "unix", "unix-tls":
		e.Transport, e.Directory = "unix", address
	default:
		return e, tls, fmt.Errorf("invalid endpoint %q: use vsock:<cid>, tcp:<host> or unix:<directory>", s)
	}
	if ports == "" {
		return e, tls, nil
	}
	p := strings.Split(ports, ",")
	if len(p) != 3 {
		return e, tls, fmt.Errorf("invalid ports %q: use <control>,<data>,<events>", ports)
	}
	for i, dst := range []*uint32{&e.Ports.Control, &e.Ports.Data, &e.Ports.Events} {
		n, err := strconv.ParseUint(strings.TrimSpace(p[i]), 10, 32)
		if err != nil || n == 0 {
			return e, tls, fmt.Errorf("invalid port %q", p[i])
		}
		*dst = uint32(n)
	}
	return e, tls, nil
}
