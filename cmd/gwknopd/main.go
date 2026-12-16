package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/kongsys/gwknop/internal/config"
	"github.com/kongsys/gwknop/internal/daemon"
	"github.com/kongsys/gwknop/internal/spa"
)

func main() {
	cfgPath := flag.String("config", "/etc/gwknop/gwknopd.yaml", "path to gwknopd YAML configuration file")
	logJSON := flag.Bool("log-json", false, "output structured JSON logs")
	debug := flag.Bool("debug", false, "enable debug logging")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `gwknopd - Single Packet Authorization daemon (Go + eBPF)

Usage:
  gwknopd [-config <path>] [-log-json] [-debug]
  gwknopd keygen
  gwknopd help

Commands:
  keygen    Generate a random 32-byte base64 symmetric key
  help      Show this help message

Flags:
`)
		flag.PrintDefaults()
	}

	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "keygen":
			runKeygen()
			return
		case "help", "-h", "--help":
			flag.Usage()
			return
		}
	}

	flag.Parse()

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	opts := &slog.HandlerOptions{Level: level}
	var handler slog.Handler
	if *logJSON {
		handler = slog.NewJSONHandler(os.Stderr, opts)
	} else {
		handler = slog.NewTextHandler(os.Stderr, opts)
	}
	logger := slog.New(handler)

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		logger.Error("failed to load config", "path", *cfgPath, "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	d, err := daemon.New(ctx, cfg, logger)
	if err != nil {
		logger.Error("failed to initialize gwknopd", "err", err)
		os.Exit(1)
	}

	if err := d.Run(ctx); err != nil {
		logger.Error("gwknopd exited with error", "err", err)
		os.Exit(1)
	}
}

func runKeygen() {
	key := make([]byte, spa.KeySize)
	if _, err := rand.Read(key); err != nil {
		fmt.Fprintf(os.Stderr, "keygen failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(base64.StdEncoding.EncodeToString(key))
}
