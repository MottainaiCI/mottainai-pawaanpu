/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package e2e

import (
	"testing"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/cmdutil"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/eventsd"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/gateway"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/hostd"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/mcp"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/relay"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/integration/registry"

	"golang.org/x/crypto/ssh"
)

// The example configurations have only valid options.
func TestExampleConfigs(t *testing.T) {
	var g gateway.Config
	var m mcp.Config
	var r relay.Config
	var h hostd.Config
	var e eventsd.Config
	for name, c := range map[string]interface{}{"gateway": &g, "mcp": &m, "relay": &r, "hostd": &h, "events": &e} {
		if err := cmdutil.LoadYAML("../../configs/"+name+".yml", c); err != nil {
			t.Errorf("%s: %s", name, err)
		}
	}
	for _, a := range []integration.Access{g.Access, m.Access} {
		if err := a.Prepare(); err != nil {
			t.Error(err)
		}
	}
	runtimes := append(append(append([]registry.Runtime{}, g.Runtimes...), m.Runtimes...), e.Runtimes...)
	for _, x := range h.Guests {
		runtimes = append(runtimes, registry.Runtime{ID: x.ID, Labels: x.Labels, Endpoint: x.Endpoint})
	}
	for _, x := range runtimes {
		if err := x.Validate(); err != nil {
			t.Error(err)
		}
	}
	if len(runtimes) != 6 || len(e.Sinks) != 5 {
		t.Errorf("unexpected content: %d runtimes, %d sinks", len(runtimes), len(e.Sinks))
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.Runtimes[0].Keys[0])); err != nil {
		t.Error(err)
	}
}
