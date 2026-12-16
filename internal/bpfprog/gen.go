package bpfprog

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -I/usr/include/x86_64-linux-gnu" -type spa_event -type gwknop_config gwknop ../../bpf/gwknop.c -- -I../../bpf
