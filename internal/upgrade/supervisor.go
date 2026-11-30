package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"time"

	"crow/internal/updater"
)

const confirmationTimeout = 30 * time.Second

// Supervise keeps the installed executable as the stable launcher. A worker
// exits 75 only after a verified release has been selected and reported to B.
func Supervise(ctx context.Context, dir, base, current, config string, debug bool, out, stderr io.Writer, log *slog.Logger) error {
	m, err := updater.New(dir, base, current)
	if err != nil {
		return err
	}
	if err := Recover(dir, m, "启动器重启前升级未确认，已恢复上一版本"); err != nil {
		return err
	}
	return supervise(ctx, dir, base, config, debug, out, stderr, log, m, confirmationTimeout)
}
func supervise(ctx context.Context, dir, base, config string, debug bool, out, stderr io.Writer, log *slog.Logger, m Manager, healthTimeout time.Duration) error {
	for ctx.Err() == nil {
		txn, err := Read(dir)
		if err != nil {
			return err
		}
		selected, err := m.ActivePath()
		if err != nil {
			if txn.Pending() {
				if err := Recover(dir, m, "新版本完整性检查失败，已恢复上一版本: "+err.Error()); err != nil {
					return err
				}
				continue
			}
			return err
		}
		candidate := txn.Pending()
		args := []string{"worker", "-config", config, "-base", base}
		if debug {
			args = append(args, "-debug")
		}
		worker := exec.Command(selected, args...)
		worker.Stdin = os.Stdin
		worker.Stdout = out
		worker.Stderr = stderr
		if err := worker.Start(); err != nil {
			if candidate {
				if err := Recover(dir, m, "新版本无法启动: "+err.Error()); err != nil {
					return err
				}
				continue
			}
			return err
		}
		done := make(chan error, 1)
		go func() { done <- worker.Wait() }()
		timer := time.NewTimer(healthTimeout)
		ticker := time.NewTicker(200 * time.Millisecond)
		running := true
		timedOut := false
		var exitErr error
		for running {
			select {
			case exitErr = <-done:
				running = false
			case <-ctx.Done():
				_ = stopWorker(worker)
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					_ = worker.Process.Kill()
					<-done
				}
				timer.Stop()
				ticker.Stop()
				return nil
			case <-ticker.C:
				if candidate {
					value, err := Read(dir)
					if err != nil {
						_ = worker.Process.Kill()
						<-done
						timer.Stop()
						ticker.Stop()
						return err
					}
					if value.Status == "applied" {
						candidate = false
						timer.Stop()
						log.Info("client upgrade confirmed by B", "version", value.Version, "id", value.ID)
					}
				}
			case <-timer.C:
				if candidate {
					timedOut = true
					_ = stopWorker(worker)
					select {
					case exitErr = <-done:
					case <-time.After(5 * time.Second):
						_ = worker.Process.Kill()
						exitErr = <-done
					}
					running = false
				}
			}
		}
		timer.Stop()
		ticker.Stop()
		if ctx.Err() != nil {
			return nil
		}
		latest, err := Read(dir)
		if err != nil {
			return err
		}
		if candidate && latest.Status != "applied" {
			reason := "新版本在 B 确认前退出，已恢复上一版本"
			if timedOut {
				reason = "新版本 30 秒内未获 B 确认，已恢复上一版本"
			}
			if err := Recover(dir, m, reason); err != nil {
				return err
			}
			log.Warn(reason, "version", latest.Version)
			continue
		}
		var exit *exec.ExitError
		if errors.As(exitErr, &exit) && exit.ExitCode() == RestartExitCode && latest.Status == "restarting" {
			log.Info("starting verified client release", "version", latest.Version)
			continue
		}
		if exitErr != nil {
			return fmt.Errorf("client worker exited: %w", exitErr)
		}
		return nil
	}
	return nil
}
