/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package duration adds the days to the durations of Go.
package duration

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const day = 24 * time.Hour

// Duration is a duration of a configuration file or of an option.
type Duration time.Duration

// Parse reads a duration as time.ParseDuration, optionally with the days before
// the rest: 90m, 12h, 7d, 1d12h. A day is always 24 hours.
func Parse(s string) (time.Duration, error) {
	days, rest, ok := strings.Cut(s, "d")
	if !ok {
		return time.ParseDuration(s)
	}
	n, err := strconv.ParseUint(days, 10, 32)
	if err != nil || n > uint64(math.MaxInt64/day) {
		return 0, fmt.Errorf("invalid duration %q: use i.e. 90m, 12h, 7d or 1d12h", s)
	}
	d := time.Duration(n) * day
	if rest == "" {
		return d, nil
	}
	r, err := time.ParseDuration(rest)
	if err != nil || r < 0 || strings.HasPrefix(rest, "+") || d+r < d {
		return 0, fmt.Errorf("invalid duration %q: use i.e. 90m, 12h, 7d or 1d12h", s)
	}
	return d + r, nil
}

// Format writes a duration with the days and without the units that are zero.
func Format(d time.Duration) string {
	if d < time.Second {
		return d.String()
	}
	ans := ""
	if n := d / day; n > 0 {
		ans, d = fmt.Sprintf("%dd", n), d%day
	}
	if d == 0 {
		return ans
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return ans + s
}

// String writes 0 for an option without a default: its help doesn't show it.
func (d Duration) String() string {
	if d == 0 {
		return "0"
	}
	return Format(time.Duration(d))
}

// Set and Type are for the options of the commands.
func (d *Duration) Set(s string) error {
	v, err := Parse(s)
	if err == nil {
		*d = Duration(v)
	}
	return err
}

func (d *Duration) Type() string { return "duration" }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if err := d.Set(n.Value); err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	return nil
}

func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }
