package config

import (
	"testing"
	"time"
)

func TestParseDuration(t *testing.T) {
	cases := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"0", 0, false},
		{"30s", 30 * time.Second, false},
		{"1h30m", 90 * time.Minute, false},
		{"1d", 24 * time.Hour, false},
		{"7d", 7 * 24 * time.Hour, false},
		{"1w", 7 * 24 * time.Hour, false},
		{"1w2d12h30m", (9*24+12)*time.Hour + 30*time.Minute, false},
		{"1.5d", 36 * time.Hour, false},
		{"", 0, true},
		{"7x", 0, true},
		{"10", 0, true},
		{"d", 0, true},
	}

	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ParseDuration(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %s", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseDuration(%q) failed: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("ParseDuration(%q) = %s, want %s", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseYAMLWithDayAndWeekTTL(t *testing.T) {
	raw := `
interface: eth0
max_clock_skew: 1m
profiles:
  - name: long-ttl
    id: 1
    key: "` + sampleKeyB64() + `"
    default_ttl: 1d
    max_ttl: 7d
    backend:
      type: ipset
      set_v4: gwknop_allow_v4
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.Profiles[0].DefaultTTL.Std() != 24*time.Hour {
		t.Fatalf("expected default_ttl 24h, got %s", cfg.Profiles[0].DefaultTTL)
	}
	if cfg.Profiles[0].MaxTTL.Std() != 7*24*time.Hour {
		t.Fatalf("expected max_ttl 168h, got %s", cfg.Profiles[0].MaxTTL)
	}
}
