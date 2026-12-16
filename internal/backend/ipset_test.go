package backend

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestDurationToIPSetTimeout(t *testing.T) {
	cases := []struct {
		name    string
		in      time.Duration
		want    uint32
		wantErr bool
	}{
		{"zero rejected", 0, 0, true},
		{"negative rejected", -5 * time.Second, 0, true},
		{"sub-second rounds up to 1s (never 0)", 250 * time.Millisecond, 1, false},
		{"exact seconds", 30 * time.Second, 30, false},
		{"fractional seconds rounds up", 2500 * time.Millisecond, 3, false},
		{"max allowed", MaxIPSetTimeoutSeconds * time.Second, MaxIPSetTimeoutSeconds, false},
		{"above max rejected", (MaxIPSetTimeoutSeconds + 1) * time.Second, 0, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := durationToIPSetTimeout(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %s, got %d", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("expected %d, got %d", tc.want, got)
			}
		})
	}
}

func TestIPSetBackendFamilyDisabled(t *testing.T) {
	b, err := NewIPSetBackend(IPSetConfig{SetV4: "only_v4"})
	if err != nil {
		t.Fatalf("NewIPSetBackend failed: %v", err)
	}
	err = b.Add(context.Background(), Entry{
		IP:  netip.MustParseAddr("2001:db8::1"),
		TTL: 30 * time.Second,
	})
	if !errors.Is(err, ErrFamilyDisabled) {
		t.Fatalf("expected ErrFamilyDisabled for IPv6 on v4-only ipset backend, got %v", err)
	}
}
