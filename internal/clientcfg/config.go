package clientcfg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/kongsys/gwknop/internal/config"
)

const (
	ModeUDP  = "udp"
	ModeHTTP = "http"
)

// Config holds SSH-config-like predefined host entries for the gwknop CLI.
type Config struct {
	Defaults DefaultsConfig        `yaml:"defaults"`
	Hosts    map[string]HostConfig `yaml:"hosts"`
}

// DefaultsConfig defines fallback values inherited by host entries.
type DefaultsConfig struct {
	Profile     uint32          `yaml:"profile"`
	Key         string          `yaml:"key"`
	TTL         config.Duration `yaml:"ttl"`
	STUN        bool            `yaml:"stun"`
	STUNServers []string        `yaml:"stun_servers"`
	STUNTimeout config.Duration `yaml:"stun_timeout"`
	HTTPTimeout config.Duration `yaml:"http_timeout"`
}

// HostConfig defines a single predefined knock target (UDP SPA or HTTP proxy).
type HostConfig struct {
	Mode string `yaml:"mode"` // "udp" (default) or "http"

	// Shared fields
	Profile uint32          `yaml:"profile"`
	Key     string          `yaml:"key"`
	TTL     config.Duration `yaml:"ttl"`
	AllowIP string          `yaml:"allow_ip"`

	// UDP direct SPA mode fields
	Server      string          `yaml:"server"`
	STUN        *bool           `yaml:"stun"`
	STUNServers []string        `yaml:"stun_servers"`
	STUNTimeout config.Duration `yaml:"stun_timeout"`

	// HTTP knock mode fields (calling gwknop serve / frontend reverse proxy)
	URL        string            `yaml:"url"`
	Method     string            `yaml:"method"` // "POST" (default) or "GET"
	Target     string            `yaml:"target"`
	TargetAddr string            `yaml:"target_addr"`
	Headers    map[string]string `yaml:"headers"`
	Timeout    config.Duration   `yaml:"timeout"`
}

// DefaultConfigPath returns ~/.config/gwknop/client.yaml.
func DefaultConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "gwknop", "client.yaml"), nil
}

// LoadFile reads, parses, and validates a client preset YAML file.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("clientcfg: read %q: %w", path, err)
	}
	return Parse(data)
}

// Parse unmarshals and normalizes YAML client preset bytes.
func Parse(data []byte) (*Config, error) {
	cfg := &Config{
		Defaults: DefaultsConfig{
			Profile:     1,
			STUNTimeout: config.Duration(3 * time.Second),
			HTTPTimeout: config.Duration(10 * time.Second),
		},
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("clientcfg: parse yaml: %w", err)
	}
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) normalize() error {
	if c.Defaults.STUNTimeout <= 0 {
		c.Defaults.STUNTimeout = config.Duration(3 * time.Second)
	}
	if c.Defaults.HTTPTimeout <= 0 {
		c.Defaults.HTTPTimeout = config.Duration(10 * time.Second)
	}

	for name, h := range c.Hosts {
		if strings.TrimSpace(name) == "" {
			return errors.New("clientcfg: host alias cannot be empty")
		}
		if h.Mode == "" {
			if h.URL != "" && h.Server == "" {
				h.Mode = ModeHTTP
			} else {
				h.Mode = ModeUDP
			}
		}
		h.Mode = strings.ToLower(strings.TrimSpace(h.Mode))

		if h.Profile == 0 {
			h.Profile = c.Defaults.Profile
		}
		if h.Key == "" {
			h.Key = c.Defaults.Key
		}
		if h.TTL == 0 {
			h.TTL = c.Defaults.TTL
		}

		switch h.Mode {
		case ModeUDP:
			if h.Server == "" {
				return fmt.Errorf("clientcfg: host %q (udp) requires server", name)
			}
			if h.STUN == nil {
				v := c.Defaults.STUN
				h.STUN = &v
			}
			if len(h.STUNServers) == 0 {
				h.STUNServers = c.Defaults.STUNServers
			}
			if h.STUNTimeout <= 0 {
				h.STUNTimeout = c.Defaults.STUNTimeout
			}
		case ModeHTTP:
			if h.URL == "" {
				return fmt.Errorf("clientcfg: host %q (http) requires url", name)
			}
			if _, err := url.ParseRequestURI(h.URL); err != nil {
				return fmt.Errorf("clientcfg: host %q invalid url %q: %w", name, h.URL, err)
			}
			if h.Method == "" {
				h.Method = http.MethodPost
			} else {
				h.Method = strings.ToUpper(strings.TrimSpace(h.Method))
			}
			if h.Method != http.MethodPost && h.Method != http.MethodGet {
				return fmt.Errorf("clientcfg: host %q unsupported http method %q (use GET or POST)", name, h.Method)
			}
			if h.Timeout <= 0 {
				h.Timeout = c.Defaults.HTTPTimeout
			}
		default:
			return fmt.Errorf("clientcfg: host %q unsupported mode %q (expected udp or http)", name, h.Mode)
		}

		c.Hosts[name] = h
	}
	return nil
}

// Host returns the resolved HostConfig for alias.
func (c *Config) Host(alias string) (HostConfig, bool) {
	if c == nil || c.Hosts == nil {
		return HostConfig{}, false
	}
	h, ok := c.Hosts[alias]
	return h, ok
}

// SendHTTPKnock executes an HTTP knock request using the predefined HostConfig (headers, URL, query params).
func SendHTTPKnock(ctx context.Context, h HostConfig, client *http.Client) (int, []byte, error) {
	u, err := url.Parse(h.URL)
	if err != nil {
		return 0, nil, fmt.Errorf("invalid url %q: %w", h.URL, err)
	}
	q := u.Query()
	if h.Target != "" && q.Get("target") == "" {
		q.Set("target", h.Target)
	}
	if h.TargetAddr != "" && q.Get("targetAddr") == "" {
		q.Set("targetAddr", h.TargetAddr)
	}
	if h.AllowIP != "" {
		q.Set("ip", h.AllowIP)
	}
	if h.TTL > 0 {
		q.Set("ttl", strconv.FormatUint(uint64(h.TTL.Std().Seconds()), 10))
	}
	if h.Profile > 0 && q.Get("profile") == "" && h.TargetAddr != "" {
		q.Set("profile", strconv.FormatUint(uint64(h.Profile), 10))
	}
	u.RawQuery = q.Encode()

	method := h.Method
	if method == "" {
		method = http.MethodPost
	}
	timeout := h.Timeout.Std()
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, method, u.String(), nil)
	if err != nil {
		return 0, nil, fmt.Errorf("create http request: %w", err)
	}
	for k, v := range h.Headers {
		req.Header.Set(k, v)
	}
	if h.Key != "" && req.Header.Get("X-GWKnop-Key") == "" {
		req.Header.Set("X-GWKnop-Key", h.Key)
	}

	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("http request failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, body, nil
}
