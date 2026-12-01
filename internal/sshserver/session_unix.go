//go:build unix

package sshserver

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

type ptyRequest struct {
	Term          string
	Columns, Rows uint32
	Width, Height uint32
	Modes         string
}

type execRequest struct{ Command string }

const sessionPath = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

func executableShell(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	_, err = exec.LookPath(path)
	return err == nil
}

// Interactive logins prefer Bash even when Crow was started by a service with
// SHELL=/bin/sh. Search only the same fixed system path exposed to the session.
func interactiveShell(configured, path string) string {
	for _, directory := range filepath.SplitList(path) {
		candidate := filepath.Join(directory, "bash")
		if filepath.IsAbs(directory) && executableShell(candidate) {
			return candidate
		}
	}
	if executableShell(configured) {
		return configured
	}
	return "/bin/sh"
}

func killCommand(command *exec.Cmd, terminal bool) error {
	if command == nil || command.Process == nil {
		return os.ErrProcessDone
	}
	if terminal {
		// PTY login shells own a session, but job control gives background and
		// foreground jobs separate process groups. Terminate those groups before
		// the login shell so its children cannot survive session revocation.
		for group, member := range terminalSessionGroups(command.Process.Pid) {
			if group == command.Process.Pid || group <= 1 {
				continue
			}
			// Recheck membership before signaling a process group from a snapshot.
			if session, err := unix.Getsid(member); err == nil && session == command.Process.Pid {
				_ = syscall.Kill(-group, syscall.SIGKILL)
			}
		}
	}
	err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

func (s *Server) serveSession(parent context.Context, channel ssh.Channel, requests <-chan *ssh.Request) {
	ctx, cancel := context.WithCancel(parent)
	var terminal *ptyRequest
	var command *exec.Cmd
	var terminalFile *os.File
	var input io.WriteCloser
	var commandDone chan error
	var waited chan struct{}
	defer func() {
		cancel()
		_ = channel.Close()
		_ = killCommand(command, terminal != nil)
		if terminalFile != nil {
			_ = terminalFile.Close()
		}
		if input != nil {
			_ = input.Close()
		}
		if waited != nil {
			<-waited
		}
	}()

	reply := func(request *ssh.Request, accepted bool) {
		if request.WantReply {
			_ = request.Reply(accepted, nil)
		}
	}
	start := func(shellCommand string, interactive bool) error {
		if command != nil {
			return errors.New("SSH session already started")
		}
		current, err := user.Current()
		if err != nil {
			return err
		}
		shell := os.Getenv("SHELL")
		if shell == "" || !filepath.IsAbs(shell) {
			shell = "/bin/sh"
		}
		if interactive {
			shell = interactiveShell(shell, sessionPath)
			command = exec.CommandContext(ctx, shell, "-l")
		} else {
			command = exec.CommandContext(ctx, shell, "-c", shellCommand)
		}
		home := current.HomeDir
		if info, err := os.Stat(home); err != nil || !info.IsDir() {
			home, _ = os.Getwd()
		}
		if home == "" {
			home = "/"
		}
		command.Dir = home
		// Do not expose the Crow process's credentials or enrollment environment.
		command.Env = []string{"PATH=" + sessionPath, "HOME=" + home,
			"USER=" + current.Username, "LOGNAME=" + current.Username, "SHELL=" + shell}
		// Readline interprets non-ASCII input as meta-key sequences in the C
		// locale. Use a UTF-8 character locale without inheriting service secrets.
		locale := "C.UTF-8"
		if runtime.GOOS == "darwin" {
			locale = "UTF-8"
		}
		command.Env = append(command.Env, "LC_CTYPE="+locale)
		command.Cancel = func() error { return killCommand(command, terminal != nil) }
		command.WaitDelay = time.Second
		var outputDone chan struct{}
		if terminal != nil {
			term := terminal.Term
			if len(term) == 0 || len(term) > 128 || strings.ContainsAny(term, "\x00\r\n") {
				term = "xterm"
			}
			command.Env = append(command.Env, "TERM="+term)
			rows, cols := terminal.Rows, terminal.Columns
			if rows == 0 {
				rows = 24
			}
			if cols == 0 {
				cols = 80
			}
			terminalFile, err = pty.StartWithSize(command, &pty.Winsize{Rows: uint16(min(rows, 65535)), Cols: uint16(min(cols, 65535)), X: uint16(min(terminal.Width, 65535)), Y: uint16(min(terminal.Height, 65535))})
			if err == nil {
				master := terminalFile
				outputDone = make(chan struct{})
				go func() { _, _ = io.Copy(master, channel) }()
				go func() {
					_, _ = io.Copy(channel, master)
					close(outputDone)
				}()
			}
		} else {
			command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			input, err = command.StdinPipe()
			if err == nil {
				command.Stdout, command.Stderr = channel, channel.Stderr()
				err = command.Start()
			}
			if err == nil {
				stdin := input
				go func() {
					_, _ = io.Copy(stdin, channel)
					_ = stdin.Close()
				}()
			}
		}
		if err != nil {
			return err
		}
		commandDone = make(chan error, 1)
		waited = make(chan struct{})
		go func() {
			defer close(waited)
			err := command.Wait()
			_ = killCommand(command, terminal != nil)
			if outputDone != nil {
				// After the last slave closes, the master returns EOF (or EIO on
				// Linux). Drain terminal output before sending exit-status.
				select {
				case <-outputDone:
				case <-ctx.Done():
				}
			}
			commandDone <- err
		}()
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			return
		case request, ok := <-requests:
			if !ok {
				return
			}
			switch request.Type {
			case "pty-req":
				var parsed ptyRequest
				if command == nil && terminal == nil && ssh.Unmarshal(request.Payload, &parsed) == nil && parsed.Term != "" {
					terminal = &parsed
					reply(request, true)
				} else {
					reply(request, false)
				}
			case "window-change":
				var size struct{ Columns, Rows, Width, Height uint32 }
				if terminal != nil && ssh.Unmarshal(request.Payload, &size) == nil {
					terminal.Rows, terminal.Columns = size.Rows, size.Columns
					terminal.Width, terminal.Height = size.Width, size.Height
					if terminalFile != nil {
						_ = pty.Setsize(terminalFile, &pty.Winsize{Rows: uint16(min(size.Rows, 65535)), Cols: uint16(min(size.Columns, 65535)), X: uint16(min(size.Width, 65535)), Y: uint16(min(size.Height, 65535))})
					}
				}
			case "shell":
				if len(request.Payload) != 0 || command != nil {
					reply(request, false)
					continue
				}
				err := start("", true)
				reply(request, err == nil)
				if err != nil {
					s.log.Warn("start embedded SSH shell", "error", err)
					return
				}
			case "exec":
				var parsed execRequest
				if command != nil || len(request.Payload) > 64<<10 || ssh.Unmarshal(request.Payload, &parsed) != nil || strings.ContainsRune(parsed.Command, '\x00') {
					reply(request, false)
					continue
				}
				err := start(parsed.Command, false)
				reply(request, err == nil)
				if err != nil {
					s.log.Warn("start embedded SSH command", "error", err)
					return
				}
			default:
				reply(request, false)
			}
		case err := <-commandDone:
			status := uint32(0)
			if err != nil {
				status = 255
				var exit *exec.ExitError
				if errors.As(err, &exit) && exit.ExitCode() >= 0 {
					status = uint32(exit.ExitCode())
				}
			}
			payload := make([]byte, 4)
			binary.BigEndian.PutUint32(payload, status)
			_, _ = channel.SendRequest("exit-status", false, payload)
			return
		}
	}
}
