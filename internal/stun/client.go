package stun

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	stunHeaderSize = 20
	magicCookie    = uint32(0x2112A442)

	msgBindingRequest         = uint16(0x0001)
	msgBindingSuccessResponse = uint16(0x0101)

	attrMappedAddress    = uint16(0x0001)
	attrXORMappedAddress = uint16(0x0020)

	addrFamilyIPv4 = uint8(0x01)
	addrFamilyIPv6 = uint8(0x02)
)

// DefaultServers is the default fallback list of public STUN servers.
var DefaultServers = []string{
	"stun.cloudflare.com:3478",
	"stun.l.google.com:19302",
}

// DiscoverPublicIP queries one or more STUN servers in order (RFC 5389 Binding Request)
// and returns the first successfully discovered public IP address.
// network should be "udp", "udp4", or "udp6".
func DiscoverPublicIP(ctx context.Context, servers []string, network string, perServerTimeout time.Duration) (netip.Addr, error) {
	if len(servers) == 0 {
		servers = DefaultServers
	}
	if network == "" {
		network = "udp"
	}
	if perServerTimeout <= 0 {
		perServerTimeout = 3 * time.Second
	}

	var errs []error
	for _, rawSrv := range servers {
		srv := strings.TrimSpace(rawSrv)
		if srv == "" {
			continue
		}
		ip, err := querySingleServer(ctx, srv, network, perServerTimeout)
		if err == nil {
			return ip, nil
		}
		errs = append(errs, fmt.Errorf("stun %s: %w", srv, err))
		if ctx.Err() != nil {
			break
		}
	}

	if len(errs) == 0 {
		return netip.Addr{}, errors.New("stun: no STUN servers configured")
	}
	return netip.Addr{}, fmt.Errorf("stun: all servers failed: %w", errors.Join(errs...))
}

func querySingleServer(ctx context.Context, server string, network string, timeout time.Duration) (netip.Addr, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(reqCtx, network, server)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	if deadline, ok := reqCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return netip.Addr{}, fmt.Errorf("generate txid: %w", err)
	}

	req := buildBindingRequest(txID)
	if _, err := conn.Write(req[:]); err != nil {
		return netip.Addr{}, fmt.Errorf("write request: %w", err)
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("read response: %w", err)
	}

	ip, err := parseBindingResponse(buf[:n], txID)
	if err != nil {
		return netip.Addr{}, err
	}
	return ip.Unmap(), nil
}

func buildBindingRequest(txID [12]byte) [stunHeaderSize]byte {
	var req [stunHeaderSize]byte
	binary.BigEndian.PutUint16(req[0:2], msgBindingRequest)
	binary.BigEndian.PutUint16(req[2:4], 0)
	binary.BigEndian.PutUint32(req[4:8], magicCookie)
	copy(req[8:20], txID[:])
	return req
}

func parseBindingResponse(resp []byte, expectedTxID [12]byte) (netip.Addr, error) {
	if len(resp) < stunHeaderSize {
		return netip.Addr{}, fmt.Errorf("response too short (%d bytes)", len(resp))
	}
	msgType := binary.BigEndian.Uint16(resp[0:2])
	if msgType != msgBindingSuccessResponse {
		return netip.Addr{}, fmt.Errorf("unexpected STUN message type 0x%04x", msgType)
	}
	msgLen := int(binary.BigEndian.Uint16(resp[2:4]))
	if stunHeaderSize+msgLen > len(resp) {
		return netip.Addr{}, fmt.Errorf("truncated STUN payload (header declares %d, got %d)", msgLen, len(resp)-stunHeaderSize)
	}
	if binary.BigEndian.Uint32(resp[4:8]) != magicCookie {
		return netip.Addr{}, errors.New("invalid STUN magic cookie")
	}
	if !bytes.Equal(resp[8:20], expectedTxID[:]) {
		return netip.Addr{}, errors.New("mismatched STUN transaction ID")
	}

	attrs := resp[stunHeaderSize : stunHeaderSize+msgLen]
	var mappedFallback netip.Addr

	for offset := 0; offset+4 <= len(attrs); {
		attrType := binary.BigEndian.Uint16(attrs[offset : offset+2])
		attrLen := int(binary.BigEndian.Uint16(attrs[offset+2 : offset+4]))
		offset += 4
		if offset+attrLen > len(attrs) {
			return netip.Addr{}, errors.New("truncated STUN attribute")
		}
		val := attrs[offset : offset+attrLen]

		switch attrType {
		case attrXORMappedAddress:
			if ip, err := parseAddressAttr(val, true, expectedTxID); err == nil {
				return ip, nil
			}
		case attrMappedAddress:
			if !mappedFallback.IsValid() {
				if ip, err := parseAddressAttr(val, false, expectedTxID); err == nil {
					mappedFallback = ip
				}
			}
		}

		// RFC 5389 attributes are padded to 4-byte boundaries.
		padded := (attrLen + 3) &^ 3
		offset += padded
	}

	if mappedFallback.IsValid() {
		return mappedFallback, nil
	}
	return netip.Addr{}, errors.New("no XOR-MAPPED-ADDRESS or MAPPED-ADDRESS attribute in STUN response")
}

func parseAddressAttr(val []byte, xored bool, txID [12]byte) (netip.Addr, error) {
	if len(val) < 4 {
		return netip.Addr{}, errors.New("address attribute too short")
	}
	family := val[1]
	switch family {
	case addrFamilyIPv4:
		if len(val) < 8 {
			return netip.Addr{}, errors.New("IPv4 address attribute too short")
		}
		var ipBytes [4]byte
		copy(ipBytes[:], val[4:8])
		if xored {
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], magicCookie)
			for i := 0; i < 4; i++ {
				ipBytes[i] ^= cookie[i]
			}
		}
		return netip.AddrFrom4(ipBytes), nil

	case addrFamilyIPv6:
		if len(val) < 20 {
			return netip.Addr{}, errors.New("IPv6 address attribute too short")
		}
		var ipBytes [16]byte
		copy(ipBytes[:], val[4:20])
		if xored {
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[0:4], magicCookie)
			copy(mask[4:16], txID[:])
			for i := 0; i < 16; i++ {
				ipBytes[i] ^= mask[i]
			}
		}
		return netip.AddrFrom16(ipBytes), nil

	default:
		return netip.Addr{}, fmt.Errorf("unsupported STUN address family 0x%02x", family)
	}
}
