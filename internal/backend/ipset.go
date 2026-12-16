package backend

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	// MaxIPSetTimeoutSeconds is the safe upper bound for Linux ipset uint32 timeout
	// to avoid kernel jiffies/ms overflow across HZ configurations (~24.8 days).
	MaxIPSetTimeoutSeconds = 2147483
)

// IPSetConfig configures the Linux ipset pure-IP backend (for iptables/ip6tables).
type IPSetConfig struct {
	SetV4 string // Optional; empty disables IPv4 writes
	SetV6 string // Optional; empty disables IPv6 writes
}

// IPSetBackend manages TTL-based IP elements in user-created ipset hash:ip sets via netlink.
type IPSetBackend struct {
	setV4 string
	setV6 string
}

// NewIPSetBackend validates configuration and constructs an IPSetBackend.
func NewIPSetBackend(cfg IPSetConfig) (*IPSetBackend, error) {
	if cfg.SetV4 == "" && cfg.SetV6 == "" {
		return nil, errors.New("ipset backend: at least one of set_v4 or set_v6 must be configured")
	}
	return &IPSetBackend{
		setV4: cfg.SetV4,
		setV6: cfg.SetV6,
	}, nil
}

// Validate checks that each configured ipset exists, has type hash:ip, has timeout enabled,
// and matches the expected address family (AF_INET / AF_INET6).
func (b *IPSetBackend) Validate(_ context.Context) error {
	if b.setV4 != "" {
		if err := validateIPSet(b.setV4, unix.AF_INET); err != nil {
			return err
		}
	}
	if b.setV6 != "" {
		if err := validateIPSet(b.setV6, unix.AF_INET6); err != nil {
			return err
		}
	}
	return nil
}

func validateIPSet(name string, expectedFamily uint8) error {
	res, err := netlink.IpsetList(name)
	if err != nil {
		if isIPSetNotFound(err) {
			return fmt.Errorf("%w: ipset %q: %v", ErrSetNotFound, name, err)
		}
		return fmt.Errorf("ipset: list %q: %w", name, err)
	}
	if res.TypeName != "hash:ip" {
		return fmt.Errorf("%w: ipset %q expected type hash:ip, got %q", ErrWrongKeyType, name, res.TypeName)
	}
	if res.Timeout == nil {
		return fmt.Errorf("%w: ipset %q", ErrNoTimeoutFlag, name)
	}
	if res.Family != expectedFamily {
		return fmt.Errorf("%w: ipset %q expected family %d, got %d", ErrWrongKeyType, name, expectedFamily, res.Family)
	}
	return nil
}

// Add atomically inserts or refreshes an IP entry with TTL via ipset netlink Replace semantics.
func (b *IPSetBackend) Add(_ context.Context, entry Entry) error {
	ip := entry.IP.Unmap()
	if !ip.IsValid() {
		return errors.New("ipset: invalid IP address")
	}

	ttlSec, err := durationToIPSetTimeout(entry.TTL)
	if err != nil {
		return err
	}

	var setName string
	var ipBytes net.IP
	if ip.Is4() {
		if b.setV4 == "" {
			return fmt.Errorf("%w: IPv4", ErrFamilyDisabled)
		}
		setName = b.setV4
		a4 := ip.As4()
		ipBytes = net.IP(a4[:])
	} else {
		if b.setV6 == "" {
			return fmt.Errorf("%w: IPv6", ErrFamilyDisabled)
		}
		setName = b.setV6
		a16 := ip.As16()
		ipBytes = net.IP(a16[:])
	}

	err = netlink.IpsetAdd(setName, &netlink.IPSetEntry{
		IP:      ipBytes,
		Timeout: &ttlSec,
		Replace: true,
	})
	if err != nil {
		return fmt.Errorf("ipset: add/refresh %s in %q: %w", ip, setName, err)
	}
	return nil
}

// durationToIPSetTimeout converts a positive duration to ipset uint32 seconds.
// In ipset, timeout == 0 means permanent (never expires), so positive sub-second
// durations are rounded up to 1s and 0/negative or overflowing values are rejected.
func durationToIPSetTimeout(d time.Duration) (uint32, error) {
	if d <= 0 {
		return 0, errors.New("ipset: TTL must be positive")
	}
	sec := math.Ceil(d.Seconds())
	if sec < 1 {
		sec = 1
	}
	if sec > MaxIPSetTimeoutSeconds {
		return 0, fmt.Errorf("ipset: TTL %s exceeds maximum allowed %ds", d, MaxIPSetTimeoutSeconds)
	}
	return uint32(sec), nil
}

func isIPSetNotFound(err error) bool {
	if errors.Is(err, syscall.ENOENT) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such file or directory") || strings.Contains(msg, "does not exist")
}
