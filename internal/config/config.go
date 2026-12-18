package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/kongsys/gwknop/internal/spa"
)

// Config is the top-level gwknopd configuration.
type Config struct {
	Interface          string            `yaml:"interface"`  // Single interface (backwards-compatible)
	Interfaces         []string          `yaml:"interfaces"` // Multiple interfaces, e.g. [eth0, lo]
	KnockPort          uint16            `yaml:"knock_port"`
	SrcRateLimitPPS    uint32            `yaml:"src_rate_limit_pps"`
	GlobalRateLimitPPS uint32            `yaml:"global_rate_limit_pps"`
	MaxClockSkew       Duration          `yaml:"max_clock_skew"`
	ForceClsact        bool              `yaml:"force_clsact"`
	ReplayStore        ReplayStoreConfig `yaml:"replay_store"`
	Profiles           []ProfileConfig   `yaml:"profiles"`

	// ResolvedInterfaces is the deduplicated list of interfaces populated by Validate().
	ResolvedInterfaces []string `yaml:"-"`
}

// ReplayStoreConfig configures the persistent WAL replay store.
type ReplayStoreConfig struct {
	Path       string `yaml:"path"`
	MaxEntries int    `yaml:"max_entries"`
}

// ProfileConfig configures a single SPA key profile and its target backend.
type ProfileConfig struct {
	Name       string        `yaml:"name"`
	ID         uint32        `yaml:"id"`
	Key        string        `yaml:"key"`
	DefaultTTL Duration      `yaml:"default_ttl"`
	MaxTTL     Duration      `yaml:"max_ttl"`
	IPMode     spa.IPMode    `yaml:"ip_mode"`
	Backend    BackendConfig `yaml:"backend"`

	// DecodedKey is populated by Validate().
	DecodedKey []byte `yaml:"-"`
}

// BackendConfig configures the firewall set backend for a profile.
type BackendConfig struct {
	Type  string `yaml:"type"`  // "nftables" | "ipset"
	Table string `yaml:"table"` // nftables only: "<family>/<name>"
	SetV4 string `yaml:"set_v4"`
	SetV6 string `yaml:"set_v6"`
}

// LoadFile reads, parses, and validates a YAML configuration file.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %q: %w", path, err)
	}
	return Parse(data)
}

// Parse unmarshals and validates YAML configuration bytes.
func Parse(data []byte) (*Config, error) {
	cfg := &Config{
		KnockPort:          62201,
		SrcRateLimitPPS:    10,
		GlobalRateLimitPPS: 200,
		MaxClockSkew:       Duration(60 * time.Second),
		ReplayStore: ReplayStoreConfig{
			Path:       "/var/lib/gwknop/replay.wal",
			MaxEntries: 100000,
		},
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("config: parse yaml: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks all configuration invariants and decodes base64 keys.
func (c *Config) Validate() error {
	seenIfaces := make(map[string]struct{})
	c.ResolvedInterfaces = nil
	addIface := func(name string) {
		if name == "" {
			return
		}
		if _, dup := seenIfaces[name]; dup {
			return
		}
		seenIfaces[name] = struct{}{}
		c.ResolvedInterfaces = append(c.ResolvedInterfaces, name)
	}
	addIface(c.Interface)
	for _, name := range c.Interfaces {
		addIface(name)
	}
	if len(c.ResolvedInterfaces) == 0 {
		return errors.New("config: interface or interfaces is required")
	}
	if c.KnockPort == 0 {
		return errors.New("config: knock_port must be between 1 and 65535")
	}
	if c.MaxClockSkew <= 0 {
		return errors.New("config: max_clock_skew must be positive")
	}
	if c.ReplayStore.Path == "" {
		return errors.New("config: replay_store.path is required")
	}
	if c.ReplayStore.MaxEntries <= 0 {
		return errors.New("config: replay_store.max_entries must be positive")
	}
	if len(c.Profiles) == 0 {
		return errors.New("config: at least one profile is required")
	}

	seenIDs := make(map[uint32]string, len(c.Profiles))
	for i := range c.Profiles {
		p := &c.Profiles[i]
		if p.Name == "" {
			return fmt.Errorf("config: profiles[%d].name is required", i)
		}
		if p.ID == 0 {
			return fmt.Errorf("config: profile %q id must be > 0", p.Name)
		}
		if prev, dup := seenIDs[p.ID]; dup {
			return fmt.Errorf("config: duplicate profile id %d (%q and %q)", p.ID, prev, p.Name)
		}
		seenIDs[p.ID] = p.Name

		keyBytes, err := base64.StdEncoding.DecodeString(p.Key)
		if err != nil {
			return fmt.Errorf("config: profile %q invalid base64 key: %w", p.Name, err)
		}
		if len(keyBytes) != spa.KeySize {
			return fmt.Errorf("config: profile %q key must decode to %d bytes, got %d", p.Name, spa.KeySize, len(keyBytes))
		}
		p.DecodedKey = keyBytes

		if p.DefaultTTL <= 0 {
			p.DefaultTTL = Duration(30 * time.Second)
		}
		if p.MaxTTL <= 0 {
			p.MaxTTL = Duration(300 * time.Second)
		}
		if p.DefaultTTL > p.MaxTTL {
			return fmt.Errorf("config: profile %q default_ttl (%s) exceeds max_ttl (%s)", p.Name, p.DefaultTTL, p.MaxTTL)
		}

		if p.IPMode == "" {
			p.IPMode = spa.IPModeBoth
		}
		switch p.IPMode {
		case spa.IPModeBoth, spa.IPModeExplicitOnly, spa.IPModeObservedOnly:
		default:
			return fmt.Errorf("config: profile %q invalid ip_mode %q", p.Name, p.IPMode)
		}

		if p.Backend.SetV4 == "" && p.Backend.SetV6 == "" {
			return fmt.Errorf("config: profile %q must configure at least one of set_v4 or set_v6", p.Name)
		}
		switch p.Backend.Type {
		case "nftables":
			if p.Backend.Table == "" {
				return fmt.Errorf("config: profile %q nftables backend requires table", p.Name)
			}
		case "ipset":
			if p.Backend.Table != "" {
				return fmt.Errorf("config: profile %q ipset backend does not support table field", p.Name)
			}
		default:
			return fmt.Errorf("config: profile %q unsupported backend type %q (expected nftables or ipset)", p.Name, p.Backend.Type)
		}
	}

	return nil
}
