// Package upgrade coordinates a verified update with the client supervisor.
package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"crow/internal/updater"
)

var ErrRestart = errors.New("restart client with selected release")

const RestartExitCode = 75

type Transaction struct {
	ID        string `json:"id"`
	Version   string `json:"version"`
	Status    string `json:"status"`
	Error     string `json:"error,omitempty"`
	Candidate string `json:"candidate,omitempty"`
	Previous  string `json:"previous,omitempty"`
}

func (t Transaction) Result() updater.Result {
	return updater.Result{ID: t.ID, Version: t.Version, Status: t.Status, Error: t.Error}
}
func (t Transaction) Pending() bool {
	switch t.Status {
	case "activating", "restarting", "starting":
		return true
	}
	return false
}
func journalPath(dir string) string { return filepath.Join(dir, "transaction.json") }
func Read(dir string) (Transaction, error) {
	var value Transaction
	info, err := os.Lstat(journalPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return value, nil
	}
	if err != nil {
		return value, err
	}
	if !info.Mode().IsRegular() || info.Size() > 16<<10 {
		return value, errors.New("upgrade journal must be a bounded regular file")
	}
	raw, err := os.ReadFile(journalPath(dir))
	if err != nil {
		return value, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&value); err != nil {
		return value, err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return value, errors.New("invalid upgrade journal")
	}
	if value.ID == "" || len(value.ID) > 128 || len(value.Version) > 128 {
		return value, errors.New("invalid upgrade transaction identity")
	}
	switch value.Status {
	case "downloading", "activating", "restarting", "starting", "applied", "failed", "rolled_back":
	default:
		return value, errors.New("invalid upgrade transaction status")
	}
	return value, nil
}
func write(dir string, value Transaction) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("upgrade state must be a real directory")
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".transaction-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := replaceFile(name, journalPath(dir)); err != nil {
		return err
	}
	return syncDir(dir)
}

type Manager interface {
	Prepare(context.Context, updater.Command) (updater.Result, error)
	Activate(updater.Result) error
	ActivePath() (string, error)
	Rollback() error
}
type Agent struct {
	mu                   sync.Mutex
	manager              Manager
	dir, config, current string
	txn                  Transaction
	busy                 bool
	closed               bool
	wg                   sync.WaitGroup
	check                func(context.Context, updater.Result) error
}

func NewAgent(dir, base, current, config string) (*Agent, error) {
	m, err := updater.New(dir, base, current)
	if err != nil {
		return nil, err
	}
	return newAgent(dir, current, config, m)
}
func newAgent(dir, current, config string, m Manager) (*Agent, error) {
	txn, err := Read(dir)
	if err != nil {
		return nil, err
	}
	a := &Agent{manager: m, dir: dir, config: config, current: current, txn: txn}
	a.check = a.smokecheck
	if txn.Pending() && txn.Version != current {
		return nil, errors.New("candidate build does not match pending upgrade")
	}
	if txn.Pending() && txn.Version == current {
		a.txn.Status = "starting"
		if err := write(dir, a.txn); err != nil {
			return nil, err
		}
	}
	return a, nil
}
func (a *Agent) Snapshot() updater.Result { a.mu.Lock(); defer a.mu.Unlock(); return a.txn.Result() }
func (a *Agent) RestartRequested() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.txn.Status == "restarting"
}

// Wait prevents new work before joining the last preparation goroutine.
func (a *Agent) Wait() { a.mu.Lock(); a.closed = true; a.mu.Unlock(); a.wg.Wait() }

// Handle is called only for requests from the authenticated B control stream.
func (a *Agent) Handle(ctx context.Context, command *updater.Command, confirm string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return errors.New("upgrade agent is stopping")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if confirm != "" && confirm == a.txn.ID && a.txn.Status == "starting" && a.current == a.txn.Version {
		next := a.txn
		next.Status = "applied"
		if err := write(a.dir, next); err != nil {
			return err
		}
		a.txn = next
	}
	if command == nil || command.ID == a.txn.ID || a.busy {
		return nil
	}
	if a.txn.Pending() {
		return errors.New("previous upgrade is still pending confirmation")
	}
	if command.ID == "" || len(command.ID) > 128 || len(command.Version) > 128 {
		return errors.New("invalid upgrade command")
	}
	next := Transaction{ID: command.ID, Version: command.Version, Status: "downloading"}
	if err := write(a.dir, next); err != nil {
		return err
	}
	a.txn = next
	a.busy = true
	a.wg.Add(1)
	copy := *command
	go func() { defer a.wg.Done(); a.prepare(ctx, copy) }()
	return nil
}
func (a *Agent) prepare(ctx context.Context, command updater.Command) {
	result, err := a.manager.Prepare(ctx, command)
	if err == nil {
		err = a.check(ctx, result)
	}
	previous := ""
	if err == nil {
		previous, err = a.manager.ActivePath()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() { a.busy = false }()
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		next := a.txn
		next.Status = "activating"
		next.Candidate = result.Path
		next.Previous = previous
		if err = write(a.dir, next); err == nil {
			a.txn = next
			err = a.manager.Activate(result)
		}
	}
	if err != nil {
		// Activate may have renamed its manifest before a directory-sync error.
		// Recover against the committed selection before exposing a failed job.
		if a.txn.Pending() {
			if recoverErr := Recover(a.dir, a.manager, trimError(err)); recoverErr != nil {
				a.txn.Status = "restarting"
				a.txn.Error = trimError(fmt.Errorf("%w; recover activation: %v", err, recoverErr))
				return
			}
			value, readErr := Read(a.dir)
			if readErr != nil {
				a.txn.Status = "restarting"
				a.txn.Error = trimError(readErr)
				return
			}
			a.txn = value
			return
		}
		a.txn.Status = "failed"
		a.txn.Error = trimError(err)
		if saveErr := write(a.dir, a.txn); saveErr != nil {
			a.txn.Error = trimError(fmt.Errorf("%w; record result: %v", err, saveErr))
		}
		return
	}
	a.txn.Status = "restarting"
	if err := write(a.dir, a.txn); err != nil {
		a.txn.Error = trimError(err)
	}
}
func trimError(err error) string {
	s := err.Error()
	if len(s) > 1024 {
		s = s[:1024]
	}
	return s
}

type boundedBuffer struct{ bytes.Buffer }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.Len() < 16<<10 {
		take := min(n, (16<<10)-b.Len())
		_, _ = b.Buffer.Write(p[:take])
	}
	return n, nil
}
func (a *Agent) smokecheck(ctx context.Context, result updater.Result) error {
	for _, args := range [][]string{{"version"}, {"check", "-config", a.config}} {
		testCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		cmd := exec.CommandContext(testCtx, result.Path, args...)
		var out boundedBuffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		cancel()
		if err != nil {
			return fmt.Errorf("candidate %s failed: %w: %s", args[0], err, out.String())
		}
		if args[0] == "version" && strings.TrimSpace(out.String()) != "crow "+result.Version {
			return errors.New("candidate reports a different build version")
		}
	}
	return nil
}

// Recover rolls back an unconfirmed candidate after its worker has stopped.
func Recover(dir string, m Manager, reason string) error {
	txn, err := Read(dir)
	if err != nil {
		return err
	}
	if txn.ID == "" {
		return nil
	}
	if txn.Pending() {
		path, err := m.ActivePath()
		if err != nil {
			// A corrupt candidate must not prevent restoration of a verified prior
			// selection; Manager.Rollback validates that target independently.
			if rollbackErr := m.Rollback(); rollbackErr != nil {
				return fmt.Errorf("selected update: %v; rollback: %w", err, rollbackErr)
			}
		} else if path == txn.Candidate {
			if err := m.Rollback(); err != nil {
				return err
			}
		} else if path != txn.Previous {
			return errors.New("selected executable does not match upgrade transaction")
		}
		txn.Status = "rolled_back"
	} else if txn.Status == "downloading" {
		txn.Status = "failed"
	} else {
		return nil
	}
	txn.Error = reason
	return write(dir, txn)
}
