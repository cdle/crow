//go:build unix

package upgrade

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if os.Getenv("CROW_TEST_SUPERVISOR_WAIT") == "1" && len(os.Args) > 1 && os.Args[1] == "worker" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestSupervisorStopsAndRollsBackUnconfirmedWorker(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("CROW_TEST_SUPERVISOR_WAIT", "1")
	txn := Transaction{ID: "unconfirmed", Version: "v0.2.0", Status: "restarting", Candidate: executable, Previous: "base"}
	if err := write(dir, txn); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	manager := &testManager{path: executable, rollbackFn: func() error { cancel(); return nil }}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := supervise(ctx, dir, "base", "config", false, io.Discard, io.Discard, log, manager, 200*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	result, err := Read(dir)
	if err != nil || result.Status != "rolled_back" || !strings.Contains(result.Error, "未获 B 确认") || manager.rollback.Load() != 1 {
		t.Fatalf("unconfirmed worker did not roll back: %+v, %v; rollbacks=%d", result, err, manager.rollback.Load())
	}
}
