package upgrade

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"crow/internal/updater"
)

type testManager struct {
	prepared   atomic.Int32
	active     atomic.Int32
	rollback   atomic.Int32
	path       string
	err        error
	pathFn     func() (string, error)
	rollbackFn func() error
}

func (m *testManager) Prepare(_ context.Context, command updater.Command) (updater.Result, error) {
	m.prepared.Add(1)
	return updater.Result{ID: command.ID, Version: command.Version, Status: "prepared", Path: "candidate"}, nil
}
func (m *testManager) Activate(updater.Result) error { m.active.Add(1); return nil }
func (m *testManager) ActivePath() (string, error) {
	if m.pathFn != nil {
		return m.pathFn()
	}
	return m.path, m.err
}
func (m *testManager) Rollback() error {
	m.rollback.Add(1)
	m.err = nil
	if m.rollbackFn != nil {
		return m.rollbackFn()
	}
	return nil
}

func TestHandleRetriesAfterInitialJournalWriteFailure(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "state-file")
	if err := os.WriteFile(dir, []byte("obstruction"), 0600); err != nil {
		t.Fatal(err)
	}
	manager := &testManager{path: "base"}
	agent := &Agent{dir: dir, current: "v0.1.0", manager: manager, check: func(context.Context, updater.Result) error { return nil }}
	command := &updater.Command{ID: "job", Version: "v0.2.0"}
	if err := agent.Handle(context.Background(), command, ""); err == nil {
		t.Fatal("expected the obstructed state directory to reject the journal")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if got := agent.Snapshot(); got.ID != "" {
		t.Fatalf("failed journal write changed in-memory transaction: %+v", got)
	}
	if err := agent.Handle(context.Background(), command, ""); err != nil {
		t.Fatal(err)
	}
	agent.Wait()
	if manager.prepared.Load() != 1 {
		t.Fatalf("retry did not prepare exactly once: %d", manager.prepared.Load())
	}
}

func TestPrepareCancellationBeforeActivationDoesNotSelect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager := &testManager{pathFn: func() (string, error) { cancel(); return "base", nil }}
	agent := &Agent{dir: t.TempDir(), current: "v0.1.0", manager: manager, txn: Transaction{ID: "job", Version: "v0.2.0", Status: "downloading"}, check: func(context.Context, updater.Result) error { return nil }}
	agent.prepare(ctx, updater.Command{ID: "job", Version: "v0.2.0"})
	if manager.active.Load() != 0 {
		t.Fatal("cancelled candidate was activated")
	}
	if agent.txn.Status != "failed" {
		t.Fatalf("cancelled transaction status = %q", agent.txn.Status)
	}
}

func TestSupervisorRollsBackUnreadablePendingCandidate(t *testing.T) {
	dir := t.TempDir()
	transaction := Transaction{ID: "job", Version: "v0.2.0", Status: "restarting", Candidate: "candidate", Previous: "base"}
	if err := write(dir, transaction); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager := &testManager{err: errors.New("candidate integrity failure"), rollbackFn: func() error { cancel(); return nil }}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	err := supervise(ctx, dir, "base", "config", false, io.Discard, io.Discard, log, manager, time.Second)
	if err != nil {
		t.Fatalf("supervisor should recover and retry base: %v", err)
	}
	if manager.rollback.Load() != 1 {
		t.Fatalf("rollback calls = %d", manager.rollback.Load())
	}
	if got, err := Read(dir); err != nil || got.Status != "rolled_back" {
		t.Fatalf("transaction after recovery = %+v, %v", got, err)
	}
}
