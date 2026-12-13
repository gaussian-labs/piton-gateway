package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gaussian-labs/piton-gateway/internal/audit"
	"github.com/gaussian-labs/piton-gateway/internal/auth"
	"github.com/gaussian-labs/piton-gateway/internal/config"
	"github.com/gaussian-labs/piton-gateway/internal/proxy"
)

const version = "0.2.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "keygen":
		runKeygen()
	case "version", "--version", "-v":
		fmt.Printf("piton %s\n", version)
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `piton %s — Runtime AI FinOps, Doom-Loop Circuit Breaker & Secretless Gateway

Usage:
  piton serve [--config piton.yaml] [--listen 127.0.0.1:4040] [--mode shadow|enforce]
  piton keygen
  piton version
`, version)
}

func runKeygen() {
	plain, hash, err := auth.GenerateKey()
	if err != nil {
		log.Fatalf("keygen failed: %v", err)
	}
	fmt.Printf("Virtual Key (give to agent): %s\n", plain)
	fmt.Printf("key_sha256 (put in piton.yaml): %s\n", hash)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	configPath := fs.String("config", "", "Path to piton.yaml (omit for zero-config local mode)")
	listenFlag := fs.String("listen", "", "Override listen address (default 127.0.0.1:4040)")
	modeFlag := fs.String("mode", "", "Override mode: shadow or enforce")
	_ = fs.Parse(args)

	var cfg *config.Config
	var ephemeralKey string
	var err error

	if *configPath != "" {
		cfg, err = config.Load(*configPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
		if *listenFlag != "" {
			cfg.Server.Listen = *listenFlag
		}
		if *modeFlag != "" {
			if *modeFlag != config.ModeShadow && *modeFlag != config.ModeEnforce {
				log.Fatalf("invalid --mode %q: must be %q or %q", *modeFlag, config.ModeShadow, config.ModeEnforce)
			}
			cfg.Server.Mode = *modeFlag
			for i := range cfg.VirtualKeys {
				cfg.VirtualKeys[i].Mode = *modeFlag
			}
		}
	} else {
		cfg, ephemeralKey, err = config.LocalDefault(*listenFlag, *modeFlag)
		if err != nil {
			log.Fatalf("init local config: %v", err)
		}
	}

	auditor := audit.NewLogger(cfg.Audit.JSONLPath, cfg.Audit.WebhookURL)
	srv := proxy.NewServer(cfg, auditor)

	httpServer := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      0, // Disabled for long SSE reasoning streams; bounded per-request by 60m context.
		IdleTimeout:       120 * time.Second,
	}

	fmt.Printf("piton %s listening on http://%s (mode=%s, max_streams=%d)\n",
		version, cfg.Server.Listen, cfg.Server.Mode, cfg.Server.MaxConcurrentStreams)

	if ephemeralKey != "" {
		fmt.Printf("\nZero-config local mode active. Point your agents at Piton:\n")
		fmt.Printf("  export NO_PROXY=127.0.0.1,localhost,::1\n")
		fmt.Printf("  export OPENAI_BASE_URL=http://%s/openai/v1\n", cfg.Server.Listen)
		fmt.Printf("  export OPENAI_API_KEY=%s\n", ephemeralKey)
		fmt.Printf("  export ANTHROPIC_BASE_URL=http://%s/anthropic\n", cfg.Server.Listen)
		fmt.Printf("  export ANTHROPIC_API_KEY=%s\n\n", ephemeralKey)
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		log.Fatalf("server error: %v", err)
	case sig := <-sigCh:
		fmt.Printf("\nreceived %s, draining active streams (up to 30s)...\n", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
		auditor.Close()
		fmt.Println("piton shutdown complete.")
	}
}
