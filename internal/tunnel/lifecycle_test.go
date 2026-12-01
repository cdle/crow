package tunnel

import (
	"context"
	"crow/internal/config"
	M "github.com/sagernet/sing/common/metadata"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestCloseCancelsInFlightCarrier(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	client, err := NewClient(config.Config{Mode: "client", Server: listener.Addr().String(), JoinKey: "public-review-join-key", StateFile: filepath.Join(t.TempDir(), "identity.json"), TLS: config.TLS{InsecurePlaintext: true}}, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dialDone := make(chan error, 1)
	go func() {
		conn, err := client.DialContext(ctx, "tcp", M.ParseSocksaddr("10.253.240.1:80"))
		if conn != nil {
			conn.Close()
		}
		dialDone <- err
	}()
	select {
	case conn := <-accepted:
		defer conn.Close()
	case <-time.After(time.Second):
		t.Fatal("no connection")
	}
	closeDone := make(chan struct{})
	go func() { client.Close(); close(closeDone) }()
	select {
	case <-closeDone:
	case <-time.After(time.Second):
		t.Error("Close does not cancel an in-flight enrollment; it blocks behind mux access lock until caller timeout")
	}
	cancel()
	select {
	case <-closeDone:
	case <-time.After(time.Second):
		t.Fatal("Close stuck even after cancel")
	}
	select {
	case <-dialDone:
	case <-time.After(time.Second):
		t.Fatal("dial did not stop")
	}
}

func TestListenerFailureReleasesLeaseLock(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg := config.Config{Mode: "server", Listen: listener.Addr().String(), JoinKey: "public-review-join-key", StateFile: filepath.Join(t.TempDir(), "lease.json"), TLS: config.TLS{InsecurePlaintext: true}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if server, err := NewServer(cfg, log); err == nil {
		server.Close()
		t.Fatal("listen unexpectedly succeeded")
	}
	cfg.Listen = "127.0.0.1:0"
	server, err := NewServer(cfg, log)
	if err != nil {
		t.Fatal("startup failure retained lease lock", err)
	}
	server.Close()
}

func TestLiveClientReconnectsAcrossNetworkChange(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Config{Mode: "server", Listen: "127.0.0.1:0", JoinKey: "public-review-join-key", StateFile: filepath.Join(dir, "leases.json"), TLS: config.TLS{InsecurePlaintext: true}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server, err := NewServer(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() { done <- server.Serve(ctx) }()
	cfg.Listen = server.Addr().String()
	client, err := NewClient(config.Config{Mode: "client", Server: cfg.Listen, JoinKey: cfg.JoinKey, StateFile: filepath.Join(dir, "a.json"), TLS: cfg.TLS}, log)
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	clientDone := make(chan error, 1)
	go func() { clientDone <- client.Run(ctx) }()
	defer func() { cancel(); client.Close(); server.Close(); <-clientDone; <-done }()
	wait := func(expected uint64) {
		t.Helper()
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for client.Stats().ReverseTransports < expected {
			select {
			case <-ticker.C:
			case <-ctx.Done():
				t.Fatal("client did not reconnect", ctx.Err())
			}
		}
	}
	wait(1)
	previous := server.leases.Leases()[client.carrier.uuid]
	server.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	cfg.Network = "10.242.83.0/24"
	server, err = NewServer(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	go func() { done <- server.Serve(ctx) }()
	wait(2)
	current := server.leases.Leases()[client.carrier.uuid]
	if previous == current || !netip.MustParsePrefix(cfg.Network).Contains(current) {
		t.Fatal("unchanged/out-of-network IP", current)
	}
	conn, err := server.DialContext(ctx, "tcp", M.Socksaddr{Addr: current, Port: tcpEcho(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("live")); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 4)
	if _, err = io.ReadFull(conn, response); err != nil {
		t.Fatal(err)
	}
	if string(response) != "live" {
		t.Fatal("bad relay response")
	}
}

func TestConcurrentEnrollmentOfSameIdentity(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{Mode: "server", Listen: "127.0.0.1:0", JoinKey: "public-review-join-key", StateFile: filepath.Join(t.TempDir(), "leases.json"), TLS: config.TLS{InsecurePlaintext: true}}
	server, err := NewServer(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	defer func() { cancel(); server.Close(); <-done }()
	client, err := NewClient(config.Config{Mode: "client", Server: server.Addr().String(), UUID: testUUID, JoinKey: cfg.JoinKey, TLS: cfg.TLS}, log)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := client.carrier.exchange(ctx, M.ParseSocksaddr("join.crow.arpa:443"), true)
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
		}()
	}
	wg.Wait()
	server.peerMu.RLock()
	peers := len(server.peers)
	server.peerMu.RUnlock()
	if peers != 1 || len(server.leases.Leases()) != 1 {
		t.Fatal("same identity was enrolled twice")
	}
}
