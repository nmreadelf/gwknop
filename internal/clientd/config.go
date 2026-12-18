package clientd

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/kongsys/gwknop/internal/config"
	"github.com/kongsys/gwknop/internal/spa"
)

const (
	DefaultListenAddr = "127.0.0.1:8080"
	DefaultTTL        = 300 * time.Second
	DefaultMaxTTL     = 24 * time.Hour
)

// Config configures the gwknop client HTTP daemon (`gwknop serve`).
// HTTP authentication and rate limiting are expected to be handled by the frontend
// reverse proxy (e.g. Nginx/Caddy/Traefik).
type Config struct {
	Listen            string                  `yaml:"listen"` // TCP "127.0.0.1:8080" or Unix socket "unix:/run/gwknop/clientd.sock[,0666]"
	TrustProxyHeaders bool                    `yaml:"trust_proxy_headers"`
	TrustedProxies    []string                `yaml:"trusted_proxies"`
	DefaultTTL        config.Duration         `yaml:"default_ttl"`
	AllowDirectTarget bool                    `yaml:"allow_direct_target"`
	DefaultProfile    uint32                  `yaml:"default_profile"`
	DefaultKey        string                  `yaml:"default_key"`
	DefaultMaxTTL     config.Duration         `yaml:"default_max_ttl"`
	AllowCustomIP     bool                    `yaml:"allow_custom_ip"`
	Targets           map[string]TargetConfig `yaml:"targets"`

	// Parsed fields populated by Validate().
	ListenNetwork     string         `yaml:"-"`
	ListenAddr        string         `yaml:"-"`
	ListenFileMode    os.FileMode    `yaml:"-"`
	TrustedPrefixes   []netip.Prefix `yaml:"-"`
	DecodedDefaultKey []byte         `yaml:"-"`
}

// TargetConfig defines a named destination gwknopd server alias.
type TargetConfig struct {
	Addr          string          `yaml:"addr"`
	Profile       uint32          `yaml:"profile"`
	Key           string          `yaml:"key"`
	DefaultTTL    config.Duration `yaml:"default_ttl"`
	MaxTTL        config.Duration `yaml:"max_ttl"`
	AllowCustomIP *bool           `yaml:"allow_custom_ip"`

	DecodedKey []byte `yaml:"-"`
}

// LoadFile reads, parses, and validates a YAML clientd configuration file.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("clientd config: read %q: %w", path, err)
	}
	return ParseConfig(data)
}

// ParseConfig unmarshals and validates YAML configuration bytes.
func ParseConfig(data []byte) (*Config, error) {
	cfg := &Config{
		Listen:            DefaultListenAddr,
		TrustProxyHeaders: true,
		TrustedProxies:    []string{"127.0.0.1/8", "::1/128"},
		DefaultTTL:        config.Duration(DefaultTTL),
		DefaultMaxTTL:     config.Duration(DefaultMaxTTL),
		AllowCustomIP:     true,
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("clientd config: parse yaml: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks all configuration invariants and decodes keys/CIDRs.
func (c *Config) Validate() error {
	if c.Listen == "" {
		c.Listen = DefaultListenAddr
	}
	if strings.HasPrefix(c.Listen, "unix:") {
		spec := strings.TrimPrefix(c.Listen, "unix:")
		spec = strings.TrimPrefix(spec, "//")
		sockPath := spec
		modeStr := "0666"
		if idx := strings.LastIndex(spec, ","); idx >= 0 {
			sockPath = strings.TrimSpace(spec[:idx])
			if m := strings.TrimSpace(spec[idx+1:]); m != "" {
				modeStr = m
			}
		}
		if sockPath == "" {
			return errors.New("clientd config: unix listen path cannot be empty")
		}
		parsedMode, err := strconv.ParseUint(modeStr, 8, 32)
		if err != nil {
			return fmt.Errorf("clientd config: invalid unix socket mode %q in listen %q (expected octal like 0666): %w", modeStr, c.Listen, err)
		}
		c.ListenNetwork = "unix"
		c.ListenAddr = sockPath
		c.ListenFileMode = os.FileMode(parsedMode)
	} else {
		c.ListenNetwork = "tcp"
		c.ListenAddr = c.Listen
	}
	if c.DefaultTTL <= 0 {
		c.DefaultTTL = config.Duration(DefaultTTL)
	}
	if c.DefaultMaxTTL <= 0 {
		c.DefaultMaxTTL = config.Duration(DefaultMaxTTL)
	}
	if c.DefaultTTL > c.DefaultMaxTTL {
		return fmt.Errorf("clientd config: default_ttl (%s) exceeds default_max_ttl (%s)", c.DefaultTTL, c.DefaultMaxTTL)
	}

	c.TrustedPrefixes = nil
	for _, raw := range c.TrustedProxies {
		if p, err := netip.ParsePrefix(raw); err == nil {
			c.TrustedPrefixes = append(c.TrustedPrefixes, p)
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			c.TrustedPrefixes = append(c.TrustedPrefixes, netip.PrefixFrom(addr, bits))
			continue
		}
		return fmt.Errorf("clientd config: invalid trusted_proxies entry %q", raw)
	}

	if c.DefaultKey != "" {
		kb, err := decodeKey(c.DefaultKey)
		if err != nil {
			return fmt.Errorf("clientd config: default_key: %w", err)
		}
		c.DecodedDefaultKey = kb
	}

	if c.AllowDirectTarget && c.DefaultProfile == 0 {
		c.DefaultProfile = 1
	}

	if len(c.Targets) == 0 && !c.AllowDirectTarget {
		return errors.New("clientd config: at least one target alias or allow_direct_target=true is required")
	}

	for alias, t := range c.Targets {
		if alias == "" {
			return errors.New("clientd config: target alias cannot be empty")
		}
		if t.Addr == "" {
			return fmt.Errorf("clientd config: target %q addr is required", alias)
		}
		if t.Profile == 0 {
			t.Profile = c.DefaultProfile
		}
		if t.Profile == 0 {
			return fmt.Errorf("clientd config: target %q profile must be > 0", alias)
		}
		if t.Key != "" {
			kb, err := decodeKey(t.Key)
			if err != nil {
				return fmt.Errorf("clientd config: target %q key: %w", alias, err)
			}
			t.DecodedKey = kb
		} else if len(c.DecodedDefaultKey) == spa.KeySize {
			t.DecodedKey = c.DecodedDefaultKey
		} else {
			return fmt.Errorf("clientd config: target %q requires key (or default_key)", alias)
		}

		if t.DefaultTTL <= 0 {
			t.DefaultTTL = c.DefaultTTL
		}
		if t.MaxTTL <= 0 {
			t.MaxTTL = c.DefaultMaxTTL
		}
		if t.DefaultTTL > t.MaxTTL {
			return fmt.Errorf("clientd config: target %q default_ttl (%s) exceeds max_ttl (%s)", alias, t.DefaultTTL, t.MaxTTL)
		}
		c.Targets[alias] = t
	}

	return nil
}

func decodeKey(b64 string) ([]byte, error) {
	kb, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64: %w", err)
	}
	if len(kb) != spa.KeySize {
		return nil, fmt.Errorf("must decode to %d bytes, got %d", spa.KeySize, len(kb))
	}
	return kb, nil
}
