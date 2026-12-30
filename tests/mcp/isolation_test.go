/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package mcp

import (
	"fmt"
	"strings"
	"testing"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/config"
	. "github.com/MottainaiCI/mottainai-pawaanpu/tests/testutil"
)

func TestIsolationList(t *testing.T) {
	rt := Start(t, func(c *config.Config) {
		c.IsolationManagement = true
		p := &config.IsolationProfile{Mode: "workspace", Network: "none"}
		c.IsolationProfiles = map[string]*config.IsolationProfile{"build": p, "private": p}
		c.Transports.TCP.Access.IsolationAllowed = []string{"build"}
		c.Transports.TCP.Access.Admins = []string{"admin"}
	})
	_, err := rt.Client("admin").Isolation.Drain(Context(t), "build", nil)
	Must(t, err)
	c, _ := local(t, rt, nil)
	l := c.ok("isolation_list", object{})["profiles"].([]any)
	if s := fmt.Sprint(l); len(l) != 1 || !strings.Contains(s, "build") || !strings.Contains(s, "PROFILE_STATE_DRAIN") || strings.Contains(s, "assigned") {
		t.Errorf("unexpected profiles %s", s)
	}
	if e := c.fails("workspace_create", object{"isolation": "build"}, ""); !strings.Contains(e, "in drain") {
		t.Errorf("unexpected error %q", e)
	}
}
