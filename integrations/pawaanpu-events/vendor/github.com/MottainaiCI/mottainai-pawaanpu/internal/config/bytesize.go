/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package config

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// ByteSize is a number of bytes. On the configuration it accepts the units
// KiB, MiB, GiB, TiB (powers of 1024) and KB, MB, GB, TB (powers of 1000).
type ByteSize uint64

var byteUnits = []struct {
	suffix string
	factor uint64
}{
	{"KIB", 1 << 10}, {"MIB", 1 << 20}, {"GIB", 1 << 30}, {"TIB", 1 << 40},
	{"KB", 1e3}, {"MB", 1e6}, {"GB", 1e9}, {"TB", 1e12},
	{"B", 1},
}

// ParseByteSize parses a size like 256KiB.
func ParseByteSize(s string) (ByteSize, error) {
	v, factor := strings.ToUpper(strings.TrimSpace(s)), uint64(1)
	for _, u := range byteUnits {
		if strings.HasSuffix(v, u.suffix) {
			v, factor = strings.TrimSpace(strings.TrimSuffix(v, u.suffix)), u.factor
			break
		}
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	if n > math.MaxUint64/factor {
		return 0, fmt.Errorf("size %q too large", s)
	}
	return ByteSize(n * factor), nil
}

func (b *ByteSize) UnmarshalText(text []byte) error {
	v, err := ParseByteSize(string(text))
	if err == nil {
		*b = v
	}
	return err
}

func (b ByteSize) MarshalText() ([]byte, error) { return []byte(b.String()), nil }

func (b ByteSize) String() string {
	for i := 3; i >= 0; i-- {
		if f := byteUnits[i].factor; b != 0 && uint64(b)%f == 0 {
			unit := []string{"KiB", "MiB", "GiB", "TiB"}[i]
			return strconv.FormatUint(uint64(b)/f, 10) + unit
		}
	}
	return strconv.FormatUint(uint64(b), 10)
}
