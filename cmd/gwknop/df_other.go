//go:build !linux && !darwin

package main

import "syscall"

func setDontFragment(_, _ string, _ syscall.RawConn) error {
	// 58B/75B SPA datagrams are well below minimum IPv4/IPv6 MTU; no-op on platforms
	// without POSIX DF socket options.
	return nil
}
