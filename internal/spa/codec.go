package spa

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	VersionV1 uint8 = 0x01

	MsgTypeObservedSrcIP uint8 = 0x01
	MsgTypeExplicitIP    uint8 = 0x02

	KeySize   = chacha20poly1305.KeySize   // 32
	NonceSize = chacha20poly1305.NonceSizeX // 24
	TagSize   = chacha20poly1305.Overhead  // 16

	HeaderSize = 1 + 1 + 4 // Version(1) + MsgType(1) + ProfileID(4) = 6

	PlaintextSizeObserved = 8 + 4          // Timestamp(8) + TTL(4) = 12
	PlaintextSizeExplicit = 8 + 4 + 1 + 16 // Timestamp(8) + TTL(4) + AllowIPFamily(1) + AllowIP(16) = 29

	PacketSizeObserved = HeaderSize + NonceSize + PlaintextSizeObserved + TagSize // 58
	PacketSizeExplicit = HeaderSize + NonceSize + PlaintextSizeExplicit + TagSize // 75

	FamilyIPv4 uint8 = 4
	FamilyIPv6 uint8 = 6
)

var (
	ErrInvalidKey        = errors.New("spa: key must be 32 bytes")
	ErrInvalidNonce      = errors.New("spa: nonce must be 24 bytes")
	ErrInvalidLength     = errors.New("spa: invalid packet length")
	ErrUnsupportedVer    = errors.New("spa: unsupported protocol version")
	ErrUnknownMsgType    = errors.New("spa: unknown message type")
	ErrDecryptFailed     = errors.New("spa: authentication or decryption failed")
	ErrClockSkew         = errors.New("spa: timestamp outside allowed clock skew")
	ErrTTLExceeded       = errors.New("spa: requested TTL exceeds max_ttl")
	ErrInvalidAllowIP    = errors.New("spa: invalid explicit allow IP")
	ErrNonZeroPadding    = errors.New("spa: non-zero padding in IPv4 allow IP field")
	ErrIPModeDisallowed  = errors.New("spa: message type disallowed by profile ip_mode")
)

// IPMode defines which SPA message formats a profile accepts.
type IPMode string

const (
	IPModeBoth         IPMode = "both"
	IPModeExplicitOnly IPMode = "explicit_only"
	IPModeObservedOnly IPMode = "observed_only"
)

// Packet represents a decoded V1 SPA packet.
type Packet struct {
	Version   uint8
	MsgType   uint8
	ProfileID uint32
	Nonce     [NonceSize]byte
	Tag       [TagSize]byte
	Timestamp int64
	TTL       uint32     // 0 means use profile default_ttl
	AllowIP   netip.Addr // Valid only when MsgType == MsgTypeExplicitIP
}

// ReplayDigest returns SHA-256(ProfileID || Nonce || Tag) used by ReplayStore.
func (p *Packet) ReplayDigest() [32]byte {
	var buf [4 + NonceSize + TagSize]byte
	binary.BigEndian.PutUint32(buf[0:4], p.ProfileID)
	copy(buf[4:4+NonceSize], p.Nonce[:])
	copy(buf[4+NonceSize:], p.Tag[:])
	return sha256.Sum256(buf[:])
}

// EncodeOptions holds inputs for encoding a V1 SPA packet.
type EncodeOptions struct {
	ProfileID uint32
	Key       []byte
	Timestamp int64
	TTL       uint32
	// AllowIP, if valid, encodes MsgTypeExplicitIP (75B); otherwise encodes MsgTypeObservedSrcIP (58B).
	AllowIP netip.Addr
	// Nonce is optional; if nil, 24 bytes are generated via crypto/rand.
	// Providing an explicit Nonce is intended only for deterministic test vectors.
	Nonce []byte
}

// Encode encrypts and authenticates a V1 SPA packet.
func Encode(opts EncodeOptions) ([]byte, error) {
	if len(opts.Key) != KeySize {
		return nil, ErrInvalidKey
	}

	var nonce [NonceSize]byte
	if opts.Nonce != nil {
		if len(opts.Nonce) != NonceSize {
			return nil, ErrInvalidNonce
		}
		copy(nonce[:], opts.Nonce)
	} else {
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, fmt.Errorf("spa: generate nonce: %w", err)
		}
	}

	aead, err := chacha20poly1305.NewX(opts.Key)
	if err != nil {
		return nil, fmt.Errorf("spa: init aead: %w", err)
	}

	var msgType uint8
	var plaintext []byte

	if opts.AllowIP.IsValid() {
		ip := opts.AllowIP.Unmap()
		if err := validateExplicitIP(ip); err != nil {
			return nil, err
		}
		msgType = MsgTypeExplicitIP
		plaintext = make([]byte, PlaintextSizeExplicit)
		binary.BigEndian.PutUint64(plaintext[0:8], uint64(opts.Timestamp))
		binary.BigEndian.PutUint32(plaintext[8:12], opts.TTL)
		if ip.Is4() {
			plaintext[12] = FamilyIPv4
			a4 := ip.As4()
			copy(plaintext[13:17], a4[:])
		} else {
			plaintext[12] = FamilyIPv6
			a16 := ip.As16()
			copy(plaintext[13:29], a16[:])
		}
	} else {
		msgType = MsgTypeObservedSrcIP
		plaintext = make([]byte, PlaintextSizeObserved)
		binary.BigEndian.PutUint64(plaintext[0:8], uint64(opts.Timestamp))
		binary.BigEndian.PutUint32(plaintext[8:12], opts.TTL)
	}

	out := make([]byte, HeaderSize+NonceSize, HeaderSize+NonceSize+len(plaintext)+TagSize)
	out[0] = VersionV1
	out[1] = msgType
	binary.BigEndian.PutUint32(out[2:6], opts.ProfileID)
	copy(out[6:30], nonce[:])

	aad := out[0:HeaderSize]
	out = aead.Seal(out, nonce[:], plaintext, aad)
	return out, nil
}

// Header holds unauthenticated header fields parsed before key lookup.
type Header struct {
	Version   uint8
	MsgType   uint8
	ProfileID uint32
}

// ParseHeader validates packet framing, version, message type, and length binding.
func ParseHeader(raw []byte) (Header, error) {
	if len(raw) < HeaderSize {
		return Header{}, ErrInvalidLength
	}
	h := Header{
		Version:   raw[0],
		MsgType:   raw[1],
		ProfileID: binary.BigEndian.Uint32(raw[2:6]),
	}
	if h.Version != VersionV1 {
		return Header{}, ErrUnsupportedVer
	}
	switch h.MsgType {
	case MsgTypeObservedSrcIP:
		if len(raw) != PacketSizeObserved {
			return Header{}, ErrInvalidLength
		}
	case MsgTypeExplicitIP:
		if len(raw) != PacketSizeExplicit {
			return Header{}, ErrInvalidLength
		}
	default:
		return Header{}, ErrUnknownMsgType
	}
	return h, nil
}

// DecodePolicy specifies validation constraints during packet decoding.
type DecodePolicy struct {
	Key          []byte
	IPMode       IPMode
	DefaultTTL   time.Duration
	MaxTTL       time.Duration
	MaxClockSkew time.Duration
	Now          time.Time // If zero, time.Now() is used.
}

// DecodeResult contains the validated packet and effective authorization parameters.
type DecodeResult struct {
	Packet       Packet
	EffectiveTTL time.Duration
	AuthorizedIP netip.Addr
}

// Decode verifies, decrypts, and validates a V1 SPA packet against policy.
// observedSrcIP is used only when MsgType == MsgTypeObservedSrcIP.
func Decode(raw []byte, observedSrcIP netip.Addr, policy DecodePolicy) (*DecodeResult, error) {
	if len(policy.Key) != KeySize {
		return nil, ErrInvalidKey
	}

	h, err := ParseHeader(raw)
	if err != nil {
		return nil, err
	}

	// Enforce profile IPMode strictly by MsgType.
	switch policy.IPMode {
	case IPModeExplicitOnly:
		if h.MsgType != MsgTypeExplicitIP {
			return nil, ErrIPModeDisallowed
		}
	case IPModeObservedOnly:
		if h.MsgType != MsgTypeObservedSrcIP {
			return nil, ErrIPModeDisallowed
		}
	case IPModeBoth:
		// Both MsgTypeObservedSrcIP and MsgTypeExplicitIP are accepted.
	default:
		return nil, ErrIPModeDisallowed
	}

	aead, err := chacha20poly1305.NewX(policy.Key)
	if err != nil {
		return nil, fmt.Errorf("spa: init aead: %w", err)
	}

	aad := raw[0:HeaderSize]
	nonce := raw[HeaderSize : HeaderSize+NonceSize]
	ciphertextAndTag := raw[HeaderSize+NonceSize:]

	plaintext, err := aead.Open(nil, nonce, ciphertextAndTag, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}

	now := policy.Now
	if now.IsZero() {
		now = time.Now()
	}

	ts := int64(binary.BigEndian.Uint64(plaintext[0:8]))
	skew := now.Unix() - ts
	if skew < 0 {
		skew = -skew
	}
	if time.Duration(skew)*time.Second > policy.MaxClockSkew {
		return nil, ErrClockSkew
	}

	reqTTLSec := binary.BigEndian.Uint32(plaintext[8:12])
	var effectiveTTL time.Duration
	if reqTTLSec == 0 {
		effectiveTTL = policy.DefaultTTL
	} else {
		effectiveTTL = time.Duration(reqTTLSec) * time.Second
		if effectiveTTL > policy.MaxTTL {
			return nil, ErrTTLExceeded
		}
	}

	pkt := Packet{
		Version:   h.Version,
		MsgType:   h.MsgType,
		ProfileID: h.ProfileID,
		Timestamp: ts,
		TTL:       reqTTLSec,
	}
	copy(pkt.Nonce[:], nonce)
	copy(pkt.Tag[:], raw[len(raw)-TagSize:])

	var authIP netip.Addr
	switch h.MsgType {
	case MsgTypeObservedSrcIP:
		if !observedSrcIP.IsValid() {
			return nil, ErrInvalidAllowIP
		}
		authIP = observedSrcIP.Unmap()
	case MsgTypeExplicitIP:
		ip, err := parseExplicitIP(plaintext[12], plaintext[13:29])
		if err != nil {
			return nil, err
		}
		pkt.AllowIP = ip
		authIP = ip
	}

	return &DecodeResult{
		Packet:       pkt,
		EffectiveTTL: effectiveTTL,
		AuthorizedIP: authIP,
	}, nil
}

func parseExplicitIP(family uint8, raw []byte) (netip.Addr, error) {
	if len(raw) != 16 {
		return netip.Addr{}, ErrInvalidAllowIP
	}
	var ip netip.Addr
	switch family {
	case FamilyIPv4:
		for _, b := range raw[4:16] {
			if b != 0 {
				return netip.Addr{}, ErrNonZeroPadding
			}
		}
		ip = netip.AddrFrom4([4]byte(raw[0:4]))
	case FamilyIPv6:
		ip = netip.AddrFrom16([16]byte(raw[0:16]))
	default:
		return netip.Addr{}, ErrInvalidAllowIP
	}
	if err := validateExplicitIP(ip); err != nil {
		return netip.Addr{}, err
	}
	return ip, nil
}

func validateExplicitIP(ip netip.Addr) error {
	if !ip.IsValid() {
		return ErrInvalidAllowIP
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
		return ErrInvalidAllowIP
	}
	return nil
}
