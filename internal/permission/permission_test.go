/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package permission

import (
	"strings"
	"testing"
)

func TestSet(t *testing.T) {
	for _, c := range []struct{ allow, deny, want string }{
		{"", "", ""},
		{"archive.*", "", "archive.upload archive.fetch"},
		{"archive.* secrets.read", "archive.upload", "archive.fetch secrets.read"},
		{"secrets.*", "*", ""},
		{"*", "runtime.* session.* workspace.* execution.* filesystem.* secrets.* events.*", "archive.upload archive.fetch isolation.read"},
		{"* isolation.rootfs", "runtime.* session.* workspace.* execution.* filesystem.* secrets.* events.* archive.*", "isolation.read isolation.rootfs"},
		{"isolation.*", "", "isolation.read isolation.rootfs isolation.write isolation.drain"},
		{"isolation.*", "*", ""},
	} {
		s, err := New(strings.Fields(c.allow), strings.Fields(c.deny))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(s.Names(), " "); got != c.want {
			t.Errorf("allow %q deny %q: got %q", c.allow, c.deny, got)
		}
	}
	for _, p := range []string{"", "secret.*", "archive", "archive.", "archive.*.*", "*.read", "Archive.fetch"} {
		if _, err := New([]string{"*"}, []string{p}); err == nil {
			t.Errorf("pattern %q accepted: a wrong deny would be ignored", p)
		}
	}
	if s := Full(); s.Has(IsolationWrite) || !s.Has(IsolationRead) || !s.Has(ExecutionStart) || !s.Administrator().Has(IsolationWrite) {
		t.Error("unexpected permissions without a policy")
	}
	if s, _ := New([]string{"*"}, nil); s.Administrator().Has(IsolationWrite) {
		t.Error("the policy of an administrator is ignored")
	}
	if (*Set)(nil).Has(RuntimeRead) {
		t.Error("an empty set grants a permission")
	}
}
