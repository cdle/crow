package tunnel

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"crow/internal/config"
	"crow/internal/dashboard"

	M "github.com/sagernet/sing/common/metadata"
)

// Observe real enrollment and both physical carrier kinds, including idle
// reverse disconnects. Mocking callbacks would miss integration lifetime bugs.
func TestDashboardTracksEnrollmentAndLiveCarriers(t *testing.T) {
	dir := t.TempDir()
	credentialFile := filepath.Join(dir, "admin.credential")
	if err := os.WriteFile(credentialFile, []byte("public-dashboard-test-credential\n"), 0600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{Mode: "server", Listen: "127.0.0.1:0", JoinKey: "public-enrollment-test-key",
		StateFile: filepath.Join(dir, "leases.json"), TLS: config.TLS{InsecurePlaintext: true},
		Dashboard: config.Dashboard{Listen: "127.0.0.1:0", PasswordFile: credentialFile, StateFile: filepath.Join(dir, "dashboard.json")}}
	server, err := NewServer(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	done := make(chan error, 2)
	go func() { done <- server.Serve(ctx) }()
	var client *Client
	clientRunning := false
	t.Cleanup(func() {
		cancel()
		if client != nil {
			client.Close()
		}
		server.Close()
		count := 1
		if clientRunning {
			count++
		}
		for i := 0; i < count; i++ {
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(3 * time.Second):
				t.Error("dashboard server did not shut down")
			}
		}
	})
	wait := func(condition func(dashboard.Status) bool) dashboard.Status {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for {
			status := server.dashboard.Snapshot()
			if condition(status) {
				return status
			}
			if time.Now().After(deadline) {
				t.Fatalf("dashboard never reached expected state: %+v", status)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wrong, err := NewClient(config.Config{Mode: "client", Server: server.Addr().String(),
		JoinKey: "wrong-enrollment-test-key", StateFile: filepath.Join(dir, "wrong.json"), TLS: cfg.TLS}, log)
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := wrong.DialContext(ctx, "tcp", M.ParseSocksaddr("10.253.240.1:80")); err == nil {
		conn.Close()
		t.Fatal("wrong enrollment credential accepted")
	}
	wrong.Close()
	wrongStatus := wait(func(s dashboard.Status) bool {
		return s.Summary.Total == 0 && len(s.Events) >= 1 && s.Events[0].Type == "rejected"
	})
	// The mux dialer may retry a failed handshake. Each real rejection should
	// appear without ever creating an authenticated node or allocating a lease.
	rejectionCount := len(wrongStatus.Events)
	client, err = NewClient(config.Config{Mode: "client", Server: server.Addr().String(),
		JoinKey: cfg.JoinKey, StateFile: filepath.Join(dir, "client.json"), TLS: cfg.TLS}, log)
	if err != nil {
		t.Fatal(err)
	}
	go func() { done <- client.Run(ctx) }()
	clientRunning = true
	wait(func(s dashboard.Status) bool { return s.Summary.Online == 1 && s.Nodes[0].ReverseCarriers > 0 })
	port := tcpEcho(t)
	conn, err := client.DialContext(ctx, "tcp", M.Socksaddr{Addr: netip.MustParseAddr("10.253.240.1"), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("panel")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	wait(func(s dashboard.Status) bool {
		return s.Summary.Online == 1 && s.Nodes[0].ForwardCarriers > 0 && s.Nodes[0].ReverseCarriers > 0
	})
	client.Close()
	status := wait(func(s dashboard.Status) bool { return s.Summary.Online == 0 && s.Summary.ActiveCarriers == 0 })
	if status.Nodes[0].ID != client.carrier.uuid.String() || status.Nodes[0].VirtualIP != "10.253.240.2" {
		t.Fatal("node does not match durable lease")
	}
	counts := make(map[string]int)
	for _, event := range status.Events {
		counts[event.Type]++
	}
	if counts["joined"] != 1 || counts["rejoined"] < 1 || counts["rejected"] != rejectionCount || counts["online"] != 1 || counts["offline"] != 1 {
		t.Fatalf("unexpected events: %v", counts)
	}
	server.Close()
	monitor, err := dashboard.New(dashboard.Options{StateFile: cfg.Dashboard.StateFile, Password: "public-dashboard-test-credential"})
	if err != nil {
		t.Fatal(err)
	}
	defer monitor.Close()
	loaded := monitor.Snapshot()
	if len(loaded.Events) != len(status.Events) || loaded.Summary.Total != 1 || loaded.Summary.Online != 0 {
		t.Fatal("history did not survive server shutdown")
	}
}
