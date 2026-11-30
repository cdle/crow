// Crow connects an unprivileged private host to a virtual address on a gateway.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"crow/internal/config"
	"crow/internal/socks"
	"crow/internal/tun"
	"crow/internal/tunnel"
	"crow/internal/upgrade"
	"crow/internal/wire"

	N "github.com/sagernet/sing/common/network"
)

var version = "dev"

func main() {
	if err := execute(os.Args[1:], os.Stdout); err != nil {
		if errors.Is(err, upgrade.ErrRestart) {
			os.Exit(upgrade.RestartExitCode)
		}
		fmt.Fprintln(os.Stderr, "crow:", err)
		os.Exit(1)
	}
}

func execute(args []string, out io.Writer) error {
	if len(args) == 0 {
		_, err := fmt.Fprintln(out, "Usage: crow run|check -config FILE\n       crow keygen\n       crow version")
		return err
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(out, "crow", version)
		return nil
	case "keygen":
		var id wire.UUID
		if _, err := rand.Read(id[:]); err != nil {
			return err
		}
		id[6] = (id[6] & 0x0f) | 0x40
		id[8] = (id[8] & 0x3f) | 0x80
		fmt.Fprintln(out, id.String())
		return nil
	case "run", "check", "worker":
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(out)
	path := flags.String("config", "", "configuration JSON file")
	base := flags.String("base", "", "stable launcher executable (internal worker only)")
	debug := flags.Bool("debug", false, "enable debug logging")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 {
		return errors.New("-config FILE is required")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if _, err := cfg.TLSConfig(); err != nil {
		return err
	}
	if _, err := cfg.DashboardPassword(); err != nil {
		return err
	}
	if args[0] == "check" {
		fmt.Fprintln(out, "configuration valid")
		return nil
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if args[0] == "worker" {
		if cfg.Mode != "client" || *base == "" {
			return errors.New("worker requires client configuration and stable -base executable")
		}
		cfg.UpgradeEnabled = true
		cfg.BaseExecutable = *base
	} else if *base != "" {
		return errors.New("-base is reserved for worker")
	}
	if args[0] == "run" && cfg.Mode == "client" {
		executable, err := os.Executable()
		if err != nil {
			return err
		}
		return upgrade.Supervise(ctx, cfg.StateFile+".updates", executable, version, cfg.ConfigPath, *debug, out, os.Stderr, log)
	}
	return run(ctx, cfg, log)
}

func run(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	cfg.BuildVersion = version
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if cfg.TLS.InsecurePlaintext {
		log.Warn("TLS disabled by insecure_plaintext configuration")
	}
	var dialer N.Dialer
	var serve func(context.Context) error
	var closer io.Closer
	if cfg.Mode == "client" {
		client, err := tunnel.NewClient(cfg, log)
		if err != nil {
			return err
		}
		dialer, serve, closer = client, client.Run, client
	} else {
		server, err := tunnel.NewServer(cfg, log)
		if err != nil {
			return err
		}
		dialer, serve, closer = server, server.Serve, server
		log.Info("server listening", "address", server.Addr())
	}
	defer closer.Close()
	var socksListener net.Listener
	if cfg.SocksListen != "" {
		var err error
		socksListener, err = net.Listen("tcp", cfg.SocksListen)
		if err != nil {
			return err
		}
		defer socksListener.Close()
		log.Info("noauth SOCKS5 listening", "address", socksListener.Addr())
	}
	if cfg.TUN.Enabled {
		network := netip.MustParsePrefix(cfg.Network)
		var echo func(context.Context, netip.Addr, []byte) ([]byte, error)
		if server, ok := dialer.(*tunnel.Server); ok {
			echo = server.Echo
		}
		device, err := tun.Start(ctx, tun.Options{
			Name: cfg.TUN.Name, Address: netip.MustParsePrefix(cfg.TUN.Address),
			Network: network,
			MTU:     cfg.TUN.MTU, Logger: log, Dialer: dialer, Echo: echo,
		})
		if err != nil {
			return err
		}
		defer device.Close()
		log.Info("TUN ready", "interface", cfg.TUN.Name, "network", network)
	}
	count := 1
	results := make(chan error, 2)
	go func() { results <- serve(ctx) }()
	if socksListener != nil {
		count++
		go func() { results <- socks.Serve(ctx, socksListener, dialer, log) }()
	}
	first := <-results
	cancel()
	closer.Close()
	if socksListener != nil {
		socksListener.Close()
	}
	for i := 1; i < count; i++ {
		<-results
	}
	return first
}
