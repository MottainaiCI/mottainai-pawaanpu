/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package duration

import (
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestDuration(t *testing.T) {
	for s, x := range map[string]struct {
		d      time.Duration
		format string
	}{
		"90m": {90 * time.Minute, "1h30m"}, "12h": {12 * time.Hour, "12h"}, "168h": {7 * day, "7d"}, "7d": {7 * day, "7d"},
		"1d12h": {36 * time.Hour, "1d12h"}, "90d": {90 * day, "90d"}, "1d30s": {day + 30*time.Second, "1d30s"}, "10m": {10 * time.Minute, "10m"},
	} {
		d, err := Parse(s)
		if err != nil || d != x.d || Format(d) != x.format {
			t.Errorf("%s: %s %s %v", s, d, Format(d), err)
		}
	}
	for _, s := range []string{"", "7", "d", "-1d", "1d-2h", "1d+2h", "1.5d", "12h1d", "1d2d", "7D", "200000d", "106751d24h", "9999999999d"} {
		if d, err := Parse(s); err == nil {
			t.Errorf("%q admitted: %s", s, d)
		}
	}
	x := struct{ A, B Duration }{}
	if err := yaml.Unmarshal([]byte("a: 1d12h\nb: 30m"), &x); err != nil || time.Duration(x.A) != 36*time.Hour || time.Duration(x.B) != 30*time.Minute {
		t.Errorf("%v %v", x, err)
	}
	if err := yaml.Unmarshal([]byte("a: 7"), &x); err == nil {
		t.Error("duration without unit admitted")
	}
	if b, err := yaml.Marshal(x); err != nil || string(b) != "a: 1d12h\nb: 30m\n" {
		t.Errorf("%s %v", b, err)
	}
}
