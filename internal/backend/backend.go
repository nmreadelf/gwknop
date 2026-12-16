package backend

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

var (
	ErrFamilyDisabled = errors.New("backend: address family is disabled in profile configuration")
	ErrSetNotFound    = errors.New("backend: target set not found")
	ErrNoTimeoutFlag  = errors.New("backend: target set does not have timeout flag enabled")
	ErrWrongKeyType   = errors.New("backend: target set key type mismatch")
)

// Entry represents an authorized IP address and its TTL to insert or refresh.
type Entry struct {
	IP  netip.Addr
	TTL time.Duration
}

// Backend writes authorized IP entries with TTL into a user-managed firewall set.
type Backend interface {
	// Validate verifies at startup that all configured sets exist, have timeout enabled,
	// and match the expected pure-IP key type.
	Validate(ctx context.Context) error
	// Add inserts or atomically refreshes an IP entry with the given TTL.
	Add(ctx context.Context, entry Entry) error
}
