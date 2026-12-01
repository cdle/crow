//go:build unix

package tunnel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"crow/internal/config"
	"crow/internal/dashboard"
	"github.com/coder/websocket"
)

func TestBrowserShellRealTunnelPTYAndCleanup(t *testing.T) {
	dir := t.TempDir()
	credential := filepath.Join(dir, "credential")
	const password = "shell-integration-test-password"
	if err := os.WriteFile(credential, []byte(password), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Mode: "server", Listen: "127.0.0.1:0", JoinKey: "shell-integration-test-join", StateFile: filepath.Join(dir, "leases.json"), TLS: config.TLS{InsecurePlaintext: true}, Dashboard: config.Dashboard{Listen: "127.0.0.1:0", PasswordFile: credential, StateFile: filepath.Join(dir, "dashboard.json")}}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewServer(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	client, err := NewClient(config.Config{Mode: "client", Server: server.Addr().String(), JoinKey: cfg.JoinKey, StateFile: filepath.Join(dir, "identity.json"), TLS: cfg.TLS}, logger)
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() { done <- server.Serve(ctx) }()
	go func() { done <- client.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		client.Close()
		server.Close()
		for range 2 {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("tunnel did not stop")
			}
		}
	})
	var node dashboard.Node
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		nodes := server.dashboard.Snapshot().Nodes
		if len(nodes) == 1 && nodes[0].Online && nodes[0].ShellSupported {
			node = nodes[0]
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if node.ID == "" {
		t.Fatalf("shell capability not reported: %+v", server.dashboard.Snapshot())
	}
	if node.SSH.Enabled || client.ssh.Status().Enabled {
		t.Fatal("web shell should not require virtual-port SSH")
	}
	web := httptest.NewServer(server.dashboard.Handler())
	defer web.Close()
	open := func() *websocket.Conn {
		t.Helper()
		path := "/api/nodes/" + node.ID + "/shell"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, web.URL+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", password)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Crow-Request", "1")
		req.Header.Set("Origin", web.URL)
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var ticket struct {
			Token string `json:"token"`
		}
		err = json.NewDecoder(response.Body).Decode(&ticket)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || err != nil || ticket.Token == "" {
			t.Fatalf("ticket: %d %v", response.StatusCode, err)
		}
		conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(web.URL, "http")+path, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {web.URL}, "Authorization": {req.Header.Get("Authorization")}}, Subprotocols: []string{"crow-shell-v1"}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.CloseNow() })
		writeBrowserMessage(t, ctx, conn, map[string]any{"type": "open", "token": ticket.Token, "cols": 90, "rows": 28})
		kind, data, err := conn.Read(ctx)
		if err != nil || kind != websocket.MessageText || !strings.Contains(string(data), `"ready"`) {
			t.Fatalf("ready: %s %v", data, err)
		}
		return conn
	}
	conn := open()
	output := make(chan []byte, 128)
	controls := make(chan string, 8)
	go func() {
		defer close(output)
		for {
			kind, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			if kind == websocket.MessageBinary {
				output <- data
			} else {
				controls <- string(data)
			}
		}
	}()
	var transcript strings.Builder
	until := func(needle string) string {
		t.Helper()
		timeout := time.NewTimer(8 * time.Second)
		defer timeout.Stop()
		for !strings.Contains(transcript.String(), needle) {
			select {
			case data, ok := <-output:
				if !ok {
					t.Fatalf("terminal closed before %q; output: %s", needle, transcript.String())
				}
				transcript.Write(data)
			case <-timeout.C:
				t.Fatalf("missing %q; output: %s", needle, transcript.String())
			}
		}
		return transcript.String()
	}
	input := func(text string) { writeBrowserMessage(t, ctx, conn, map[string]any{"type": "input", "data": text}) }
	input("stty -echo; printf '\\n%s\\n' 'SHELL_READY'\r")
	until("\r\nSHELL_READY\r\n")
	transcript.Reset()
	input("printf 'UTF8=%s\\n' '中文终端'; printf 'INITIAL='; stty size\r")
	until("INITIAL=28 90")
	if !strings.Contains(transcript.String(), "UTF8=中文终端") {
		t.Fatal("UTF-8 output lost:", transcript.String())
	}
	writeBrowserMessage(t, ctx, conn, map[string]any{"type": "resize", "cols": 111, "rows": 37})
	input("printf 'RESIZED='; stty size\r")
	until("RESIZED=37 111")
	input("sleep 30\r")
	time.Sleep(100 * time.Millisecond)
	input("\x03")
	input("printf 'INTERRUPT=%s\\n' recovered\r")
	until("INTERRUPT=recovered")
	input("printf 'FINAL_%s\\n' TRAILER; exit 7\r")
	until("FINAL_TRAILER")
	select {
	case message := <-controls:
		if !strings.Contains(message, `"code":7`) {
			t.Fatal("incorrect exit status:", message)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no exit status")
	}
	conn.CloseNow()

	// Closing the browser must end the remote PTY and its foreground process.
	second := open()
	writeBrowserMessage(t, ctx, second, map[string]any{"type": "input", "data": "stty -echo; printf 'CHILD_%s=%s\\n' PID $$; sleep 60\r"})
	var data strings.Builder
	pidPattern := regexp.MustCompile(`CHILD_PID=([0-9]+)`)
	var pid int
	for pid == 0 {
		kind, chunk, err := second.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if kind == websocket.MessageBinary {
			data.Write(chunk)
			if match := pidPattern.FindStringSubmatch(data.String()); len(match) > 1 {
				pid, _ = strconv.Atoi(match[1])
			}
		}
	}
	if pid <= 1 {
		t.Fatal("invalid child pid:", pid)
	}
	second.CloseNow()
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err == syscall.ESRCH {
			pid = 0
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pid != 0 {
		t.Fatalf("remote shell %d survived browser close", pid)
	}

	third := open()
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	readCtx, stop := context.WithTimeout(ctx, 7*time.Second)
	defer stop()
	for {
		_, _, err := third.Read(readCtx)
		if err != nil {
			if readCtx.Err() != nil {
				t.Fatal("A disconnect did not close browser session")
			}
			break
		}
	}
	if client.ssh.Status().WebShellEnabled {
		t.Fatal("A disconnect retained browser key")
	}
	t.Log("PASS: HTTP ticket → WebSocket → reverse h2mux → pinned SSH → real PTY; Unicode, resize, Ctrl+C, exit trailer/status, browser close and A disconnect")
}

func writeBrowserMessage(t *testing.T, ctx context.Context, conn *websocket.Conn, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	sendCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := conn.Write(sendCtx, websocket.MessageText, data); err != nil {
		t.Fatal(fmt.Errorf("terminal write: %w", err))
	}
}
