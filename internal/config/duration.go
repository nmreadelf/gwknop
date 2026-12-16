package config

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration wraps time.Duration to support extended human-friendly units:
// w (7d), d (24h), in addition to standard Go units (h, m, s, ms, us, ns).
// Examples: "30s", "1h30m", "7d", "1w2d12h".
type Duration time.Duration

// Std returns the underlying time.Duration.
func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

func (d Duration) String() string {
	return time.Duration(d).String()
}

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(d.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler (usable with flag.TextVar).
func (d *Duration) UnmarshalText(text []byte) error {
	v, err := ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	v, err := ParseDuration(raw)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// ParseDuration parses a duration string supporting standard Go units plus "d" (24h) and "w" (7*24h).
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("duration: empty string")
	}
	if s == "0" {
		return 0, nil
	}

	// Fast path if no 'd' or 'w' unit is present.
	if !strings.ContainsAny(s, "dw") {
		return time.ParseDuration(s)
	}

	neg := false
	orig := s
	if s[0] == '-' || s[0] == '+' {
		neg = s[0] == '-'
		s = s[1:]
	}
	if s == "" {
		return 0, fmt.Errorf("duration: invalid duration %q", orig)
	}

	var total time.Duration
	for len(s) > 0 {
		// Parse numeric part (integer or decimal).
		i := 0
		dotSeen := false
		for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || (s[i] == '.' && !dotSeen)) {
			if s[i] == '.' {
				dotSeen = true
			}
			i++
		}
		if i == 0 || (i == 1 && dotSeen) {
			return 0, fmt.Errorf("duration: invalid duration %q", orig)
		}
		numStr := s[:i]
		s = s[i:]

		// Parse unit part.
		j := 0
		for j < len(s) && (s[j] < '0' || s[j] > '9') && s[j] != '.' {
			j++
		}
		if j == 0 {
			return 0, fmt.Errorf("duration: missing unit in %q", orig)
		}
		unit := s[:j]
		s = s[j:]

		var mult time.Duration
		switch unit {
		case "w":
			mult = 7 * 24 * time.Hour
		case "d":
			mult = 24 * time.Hour
		case "h":
			mult = time.Hour
		case "m":
			mult = time.Minute
		case "s":
			mult = time.Second
		case "ms":
			mult = time.Millisecond
		case "us", "µs", "μs":
			mult = time.Microsecond
		case "ns":
			mult = time.Nanosecond
		default:
			return 0, fmt.Errorf("duration: unknown unit %q in %q", unit, orig)
		}

		val, err := strconv.ParseFloat(numStr, 64)
		if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
			return 0, fmt.Errorf("duration: invalid number %q in %q", numStr, orig)
		}
		partFloat := val * float64(mult)
		if partFloat > float64(math.MaxInt64) {
			return 0, fmt.Errorf("duration: overflow in %q", orig)
		}
		part := time.Duration(partFloat)
		if total > math.MaxInt64-part {
			return 0, fmt.Errorf("duration: overflow in %q", orig)
		}
		total += part
	}

	if neg {
		total = -total
	}
	return total, nil
}
