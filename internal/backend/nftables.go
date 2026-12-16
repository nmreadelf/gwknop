package backend

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"syscall"

	"github.com/google/nftables"
)

// NFTablesConfig configures the nftables pure-IP set backend.
type NFTablesConfig struct {
	Table string // "<family>/<table_name>", e.g. "inet/filter"
	SetV4 string // Optional; empty disables IPv4 writes
	SetV6 string // Optional; empty disables IPv6 writes
}

// NFTablesBackend manages TTL-based IP elements in user-created nftables sets via netlink.
type NFTablesBackend struct {
	mu     sync.Mutex
	family nftables.TableFamily
	table  *nftables.Table
	setV4  string
	setV6  string

	cachedSetV4 *nftables.Set
	cachedSetV6 *nftables.Set
}

// NewNFTablesBackend parses configuration and constructs an NFTablesBackend.
func NewNFTablesBackend(cfg NFTablesConfig) (*NFTablesBackend, error) {
	if cfg.SetV4 == "" && cfg.SetV6 == "" {
		return nil, errors.New("nftables backend: at least one of set_v4 or set_v6 must be configured")
	}
	fam, tableName, err := parseNFTTable(cfg.Table)
	if err != nil {
		return nil, err
	}
	return &NFTablesBackend{
		family: fam,
		table: &nftables.Table{
			Family: fam,
			Name:   tableName,
		},
		setV4: cfg.SetV4,
		setV6: cfg.SetV6,
	}, nil
}

// Validate checks that the configured table and sets exist, have timeout enabled,
// and use ipv4_addr / ipv6_addr key types.
func (b *NFTablesBackend) Validate(_ context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("nftables: open netlink conn: %w", err)
	}

	if b.setV4 != "" {
		s, err := conn.GetSetByName(b.table, b.setV4)
		if err != nil {
			return fmt.Errorf("%w: table %s set %q: %v", ErrSetNotFound, b.table.Name, b.setV4, err)
		}
		if !s.HasTimeout {
			return fmt.Errorf("%w: set %q", ErrNoTimeoutFlag, b.setV4)
		}
		if s.KeyType != nftables.TypeIPAddr {
			return fmt.Errorf("%w: set %q expected ipv4_addr, got %s", ErrWrongKeyType, b.setV4, s.KeyType.Name)
		}
		b.cachedSetV4 = s
	}

	if b.setV6 != "" {
		s, err := conn.GetSetByName(b.table, b.setV6)
		if err != nil {
			return fmt.Errorf("%w: table %s set %q: %v", ErrSetNotFound, b.table.Name, b.setV6, err)
		}
		if !s.HasTimeout {
			return fmt.Errorf("%w: set %q", ErrNoTimeoutFlag, b.setV6)
		}
		if s.KeyType != nftables.TypeIP6Addr {
			return fmt.Errorf("%w: set %q expected ipv6_addr, got %s", ErrWrongKeyType, b.setV6, s.KeyType.Name)
		}
		b.cachedSetV6 = s
	}

	return nil
}

// Add inserts a new IP element or atomically refreshes an existing element's TTL
// via a single nftables netlink batch transaction (Delete + Add).
func (b *NFTablesBackend) Add(_ context.Context, entry Entry) error {
	ip := entry.IP.Unmap()
	if !ip.IsValid() {
		return errors.New("nftables: invalid IP address")
	}
	if entry.TTL <= 0 {
		return errors.New("nftables: TTL must be positive")
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	var targetSet *nftables.Set
	var keyBytes []byte

	if ip.Is4() {
		if b.setV4 == "" {
			return fmt.Errorf("%w: IPv4", ErrFamilyDisabled)
		}
		targetSet = b.cachedSetV4
		a4 := ip.As4()
		keyBytes = a4[:]
	} else {
		if b.setV6 == "" {
			return fmt.Errorf("%w: IPv6", ErrFamilyDisabled)
		}
		targetSet = b.cachedSetV6
		a16 := ip.As16()
		keyBytes = a16[:]
	}

	if targetSet == nil {
		return errors.New("nftables: backend not validated before Add")
	}

	elem := []nftables.SetElement{
		{
			Key:     keyBytes,
			Timeout: entry.TTL,
		},
	}

	// Attempt atomic Delete + Add in a single Netlink batch first to refresh TTL
	// with zero data-plane gap when the IP already exists in the set.
	if err := b.atomicReplace(targetSet, elem); err == nil {
		return nil
	} else if !isENOENT(err) {
		return fmt.Errorf("nftables: atomic refresh %s: %w", ip, err)
	}

	// Element did not exist yet; insert directly.
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("nftables: open netlink conn: %w", err)
	}
	if err := conn.SetAddElements(targetSet, elem); err != nil {
		return fmt.Errorf("nftables: queue add %s: %w", ip, err)
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nftables: flush add %s: %w", ip, err)
	}
	return nil
}

func (b *NFTablesBackend) atomicReplace(set *nftables.Set, elem []nftables.SetElement) error {
	conn, err := nftables.New()
	if err != nil {
		return err
	}
	delElem := []nftables.SetElement{{Key: elem[0].Key}}
	if err := conn.SetDeleteElements(set, delElem); err != nil {
		return err
	}
	if err := conn.SetAddElements(set, elem); err != nil {
		return err
	}
	return conn.Flush()
}

func isENOENT(err error) bool {
	if errors.Is(err, syscall.ENOENT) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "no such file or directory")
}

func parseNFTTable(spec string) (nftables.TableFamily, string, error) {
	parts := strings.SplitN(spec, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return 0, "", fmt.Errorf("nftables: table must be in '<family>/<name>' format, got %q", spec)
	}
	switch parts[0] {
	case "inet":
		return nftables.TableFamilyINet, parts[1], nil
	case "ip":
		return nftables.TableFamilyIPv4, parts[1], nil
	case "ip6":
		return nftables.TableFamilyIPv6, parts[1], nil
	default:
		return 0, "", fmt.Errorf("nftables: unsupported table family %q (expected inet, ip, or ip6)", parts[0])
	}
}
