package config

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/kongsys/gwknop/internal/spa"
)

func sampleKeyB64() string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestParseValidConfig(t *testing.T) {
	raw := `
interface: eth0
knock_port: 62201
src_rate_limit_pps: 10
global_rate_limit_pps: 200
max_clock_skew: 60s
replay_store:
  path: /tmp/replay.wal
  max_entries: 1000
profiles:
  - name: ssh-admin
    id: 1
    key: "` + sampleKeyB64() + `"
    default_ttl: 30s
    max_ttl: 300s
    ip_mode: both
    backend:
      type: nftables
      table: inet/filter
      set_v4: gwknop_allow_v4
      set_v6: gwknop_allow_v6
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.Interface != "eth0" || cfg.KnockPort != 62201 {
		t.Fatalf("unexpected basic fields: %+v", cfg)
	}
	if len(cfg.Profiles) != 1 || cfg.Profiles[0].IPMode != spa.IPModeBoth {
		t.Fatalf("unexpected profile: %+v", cfg.Profiles)
	}
	if cfg.Profiles[0].DefaultTTL.Std() != 30*time.Second || len(cfg.Profiles[0].DecodedKey) != 32 {
		t.Fatalf("unexpected decoded profile fields: %+v", cfg.Profiles[0])
	}
}

func TestParseValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "missing interface",
			yaml:    `profiles: []`,
			wantErr: "interface or interfaces is required",
		},
		{
			name: "duplicate profile id",
			yaml: `
interface: eth0
profiles:
  - name: a
    id: 1
    key: "` + sampleKeyB64() + `"
    backend: { type: nftables, table: inet/filter, set_v4: s1 }
  - name: b
    id: 1
    key: "` + sampleKeyB64() + `"
    backend: { type: nftables, table: inet/filter, set_v4: s2 }
`,
			wantErr: "duplicate profile id",
		},
		{
			name: "no sets configured",
			yaml: `
interface: eth0
profiles:
  - name: a
    id: 1
    key: "` + sampleKeyB64() + `"
    backend: { type: nftables, table: inet/filter }
`,
			wantErr: "at least one of set_v4 or set_v6",
		},
		{
			name: "default_ttl exceeds max_ttl",
			yaml: `
interface: eth0
profiles:
  - name: a
    id: 1
    key: "` + sampleKeyB64() + `"
    default_ttl: 100s
    max_ttl: 50s
    backend: { type: nftables, table: inet/filter, set_v4: s1 }
`,
			wantErr: "exceeds max_ttl",
		},
		{
			name: "ipset with table field rejected",
			yaml: `
interface: eth0
profiles:
  - name: a
    id: 1
    key: "` + sampleKeyB64() + `"
    backend: { type: ipset, table: inet/filter, set_v4: s1 }
`,
			wantErr: "does not support table field",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestParseValidIPSetConfig(t *testing.T) {
	raw := `
interface: eth0
profiles:
  - name: ssh-ipset
    id: 2
    key: "` + sampleKeyB64() + `"
    backend:
      type: ipset
      set_v4: gwknop_allow_v4
      set_v6: gwknop_allow_v6
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse ipset config failed: %v", err)
	}
	if cfg.Profiles[0].Backend.Type != "ipset" {
		t.Fatalf("expected ipset backend, got %q", cfg.Profiles[0].Backend.Type)
	}
}

func TestParseMultipleInterfaces(t *testing.T) {
	raw := `
interfaces:
  - eth0
  - lo
  - eth0
profiles:
  - name: ssh-admin
    id: 1
    key: "` + sampleKeyB64() + `"
    backend:
      type: nftables
      table: inet/filter
      set_v4: gwknop_allow_v4
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse multi-interface config failed: %v", err)
	}
	if len(cfg.ResolvedInterfaces) != 2 || cfg.ResolvedInterfaces[0] != "eth0" || cfg.ResolvedInterfaces[1] != "lo" {
		t.Fatalf("unexpected ResolvedInterfaces: %v", cfg.ResolvedInterfaces)
	}
}
