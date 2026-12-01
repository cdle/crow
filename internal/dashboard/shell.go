package dashboard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"crow/internal/wire"
	"github.com/coder/websocket"
)

// ShellSession represents one remote PTY. Close must interrupt Read, Write and
// Wait, including any shell children; callers never record its terminal data.
// Resize dimensions are columns, then rows.
type ShellSession interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	Wait() error
}

const (
	shellProtocol     = "crow-shell-v1"
	shellTicketLife   = 30 * time.Second
	maximumShells     = 16
	maximumNodeShells = 4
	shellReadLimit    = 64 << 10
	shellIdleLimit    = 30 * time.Minute
)

type shellTicket struct {
	node    string
	expires time.Time
}

type shellSocket struct {
	node     string
	consumed bool
	conn     *websocket.Conn
	cancel   context.CancelFunc
}

type shellMessage struct {
	Type  string `json:"type"`
	Token string `json:"token,omitempty"`
	Data  string `json:"data,omitempty"`
	Cols  int    `json:"cols,omitempty"`
	Rows  int    `json:"rows,omitempty"`
}

// SetShellRuntime accepts only the capability reported over A's authenticated
// control channel. Disk state alone never authorizes a live shell.
func (m *Monitor) SetShellRuntime(id string, supported bool) {
	m.mu.Lock()
	node := m.nodes[id]
	if m.closed || node == nil {
		m.mu.Unlock()
		return
	}
	node.ShellSupported = supported
	m.mu.Unlock()
	if !supported {
		m.cancelNodeShells(id)
	}
}

func (m *Monitor) cancelNodeShells(id string) {
	m.shellMu.Lock()
	defer m.shellMu.Unlock()
	for token, ticket := range m.shellTickets {
		if ticket.node == id {
			delete(m.shellTickets, token)
		}
	}
	for socket := range m.shellSockets {
		if socket.node == id {
			socket.cancel()
		}
	}
}

func (m *Monitor) closeShells() {
	m.shellCancel()
	m.shellMu.Lock()
	clear(m.shellTickets)
	for socket := range m.shellSockets {
		socket.cancel()
		_ = socket.conn.CloseNow()
	}
	m.shellMu.Unlock()
}

func (m *Monitor) shellAvailable(id string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed || m.options.OpenShell == nil {
		return http.StatusServiceUnavailable
	}
	node := m.nodes[id]
	if node == nil {
		return http.StatusNotFound
	}
	if !node.Online || node.ReverseCarriers == 0 {
		return http.StatusConflict
	}
	if !node.ShellSupported {
		return http.StatusConflict
	}
	return http.StatusOK
}

func shellUnavailable(w http.ResponseWriter, status int) {
	if status == http.StatusNotFound {
		http.Error(w, "节点不存在", http.StatusNotFound)
		return
	}
	http.Error(w, "Shell 暂不可用，请确认节点在线且已升级到支持 Web Shell 的版本", status)
}

func (m *Monitor) pruneShellTicketsLocked(now time.Time) {
	for token, ticket := range m.shellTickets {
		if !now.Before(ticket.expires) {
			delete(m.shellTickets, token)
		}
	}
}

func (m *Monitor) shellCountsLocked(id string) (int, int) {
	total, node := len(m.shellTickets), 0
	for _, ticket := range m.shellTickets {
		if ticket.node == id {
			node++
		}
	}
	for socket := range m.shellSockets {
		if socket.consumed {
			total++
			if socket.node == id {
				node++
			}
		}
	}
	return total, node
}

func (m *Monitor) handleShell(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		w.Header().Set("Allow", "POST, GET")
		http.Error(w, "此资源只支持 POST 或 WebSocket GET", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/nodes/"), "/shell")
	if parsed, err := wire.ParseUUID(id); err != nil || parsed.String() != id || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		m.createShellTicket(w, r, id)
		return
	}
	if !validShellOrigin(r) {
		http.Error(w, "拒绝跨站 Shell 连接", http.StatusForbidden)
		return
	}
	offered := false
	for _, protocol := range strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",") {
		if strings.TrimSpace(protocol) == shellProtocol {
			offered = true
		}
	}
	if !offered {
		http.Error(w, "需要 Shell WebSocket 协议", http.StatusBadRequest)
		return
	}
	if status := m.shellAvailable(id); status != http.StatusOK {
		shellUnavailable(w, status)
		return
	}
	m.shellMu.Lock()
	if m.shellContext.Err() != nil || len(m.shellSockets) >= maximumShells {
		m.shellMu.Unlock()
		http.Error(w, "Shell 会话数已达上限", http.StatusTooManyRequests)
		return
	}
	// Keep the lock across Accept so simultaneous handshakes cannot all pass
	// the pending-connection cap before registering their sockets.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{shellProtocol}})
	if err != nil {
		m.shellMu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(m.shellContext, 8*time.Hour)
	socket := &shellSocket{node: id, conn: conn, cancel: cancel}
	m.shellSockets[socket] = struct{}{}
	m.shellMu.Unlock()
	defer func() {
		cancel()
		_ = conn.CloseNow()
		m.shellMu.Lock()
		delete(m.shellSockets, socket)
		m.shellMu.Unlock()
	}()
	stopClose := context.AfterFunc(ctx, func() { _ = conn.CloseNow() })
	defer stopClose()
	conn.SetReadLimit(shellReadLimit)
	m.serveShell(ctx, socket)
}

// The browser cannot attach custom request headers to WebSocket handshakes.
// Require the browser Origin and the exact request scheme/host, in addition to
// the ambient dashboard authentication and single-use POST ticket.
func validShellOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || origin.Host != r.Host || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return origin.Scheme == scheme
}

func (m *Monitor) createShellTicket(w http.ResponseWriter, r *http.Request, id string) {
	if !validSSHWriteRequest(r) {
		http.Error(w, "拒绝跨站或缺少请求标记的 Shell 请求", http.StatusForbidden)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		http.Error(w, "需要 application/json", http.StatusUnsupportedMediaType)
		return
	}
	var input *struct{}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input == nil {
		http.Error(w, "需要空 JSON 对象", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "只允许一个 JSON 对象", http.StatusBadRequest)
		return
	}
	if status := m.shellAvailable(id); status != http.StatusOK {
		shellUnavailable(w, status)
		return
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		http.Error(w, "无法创建 Shell 会话", http.StatusInternalServerError)
		return
	}
	token := base64.RawURLEncoding.EncodeToString(random[:])
	m.shellMu.Lock()
	defer m.shellMu.Unlock()
	if m.shellContext.Err() != nil {
		http.Error(w, "控制面板已关闭", http.StatusServiceUnavailable)
		return
	}
	now := time.Now()
	m.pruneShellTicketsLocked(now)
	total, node := m.shellCountsLocked(id)
	if total >= maximumShells || node >= maximumNodeShells {
		http.Error(w, "Shell 会话数已达上限，请关闭已有终端后重试", http.StatusTooManyRequests)
		return
	}
	m.shellTickets[token] = shellTicket{node: id, expires: now.Add(shellTicketLife)}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(struct {
		Token     string `json:"token"`
		ExpiresIn int    `json:"expires_in"`
	}{token, int(shellTicketLife.Seconds())})
}

func decodeShellMessage(kind websocket.MessageType, data []byte) (shellMessage, error) {
	var message shellMessage
	if kind != websocket.MessageText {
		return message, errors.New("non-text input")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&message); err != nil {
		return message, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return message, errors.New("multiple input values")
	}
	return message, nil
}

func validShellSize(cols, rows int) bool { return cols >= 2 && cols <= 500 && rows >= 1 && rows <= 300 }

func shellWrite(ctx context.Context, conn *websocket.Conn, kind websocket.MessageType, data []byte) error {
	writeContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return conn.Write(writeContext, kind, data)
}

func shellJSON(ctx context.Context, conn *websocket.Conn, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return shellWrite(ctx, conn, websocket.MessageText, data)
}

func shellError(ctx context.Context, conn *websocket.Conn, message string) {
	_ = shellJSON(ctx, conn, struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}{"error", message})
}

func (m *Monitor) serveShell(ctx context.Context, socket *shellSocket) {
	conn := socket.conn
	firstContext, cancelFirst := context.WithTimeout(ctx, 5*time.Second)
	kind, data, err := conn.Read(firstContext)
	cancelFirst()
	if err != nil {
		return
	}
	message, err := decodeShellMessage(kind, data)
	if err != nil || message.Type != "open" || message.Data != "" || !validShellSize(message.Cols, message.Rows) {
		shellError(ctx, conn, "Shell 连接请求无效")
		return
	}
	m.shellMu.Lock()
	m.pruneShellTicketsLocked(time.Now())
	ticket, valid := m.shellTickets[message.Token]
	valid = valid && ticket.node == socket.node
	if valid {
		delete(m.shellTickets, message.Token)
		socket.consumed = true
	}
	m.shellMu.Unlock()
	if !valid {
		shellError(ctx, conn, "Shell 凭据已失效，请重新连接")
		return
	}
	if status := m.shellAvailable(socket.node); status != http.StatusOK {
		shellError(ctx, conn, "节点离线或暂不支持 Shell")
		return
	}
	// The callback uses the lifetime context. A watchdog bounds establishment
	// without accidentally expiring a healthy session ten seconds later.
	watchdog := time.AfterFunc(10*time.Second, socket.cancel)
	remote, err := m.options.OpenShell(ctx, socket.node, message.Cols, message.Rows)
	watchdog.Stop()
	if err != nil {
		if remote != nil {
			_ = remote.Close()
		}
		shellError(ctx, conn, "无法连接节点 Shell，请检查节点状态后重试")
		return
	}
	if remote == nil {
		shellError(ctx, conn, "无法连接节点 Shell")
		return
	}
	defer remote.Close()
	closeRemote := context.AfterFunc(ctx, func() { _ = remote.Close() })
	defer closeRemote()
	if ctx.Err() != nil {
		return
	}
	if err := shellJSON(ctx, conn, struct {
		Type string `json:"type"`
	}{"ready"}); err != nil {
		return
	}

	var lastInput atomic.Int64
	lastInput.Store(time.Now().UnixNano())
	inputDone := make(chan error, 1)
	go func() { inputDone <- readShellInput(ctx, conn, remote, &lastInput) }()
	outputDone := make(chan error, 1)
	go func() {
		buffer := make([]byte, 16<<10)
		for {
			n, readErr := remote.Read(buffer)
			if n > 0 {
				if err := shellWrite(ctx, conn, websocket.MessageBinary, buffer[:n]); err != nil {
					outputDone <- err
					return
				}
			}
			if readErr != nil {
				outputDone <- readErr
				return
			}
		}
	}()
	waitDone := make(chan error, 1)
	go func() { waitDone <- remote.Wait() }()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case err := <-inputDone:
			if err != nil && websocket.CloseStatus(err) == -1 && ctx.Err() == nil {
				shellError(ctx, conn, "Shell 输入已断开")
			}
			return
		case err := <-outputDone:
			if err != nil && !errors.Is(err, io.EOF) {
				return
			}
			outputDone = nil
		case err := <-waitDone:
			// Wait can finish before the final PTY bytes have been forwarded.
			// Drain them before announcing process exit to the terminal.
			if outputDone != nil {
				select {
				case <-outputDone:
				case <-time.After(2 * time.Second):
				case <-ctx.Done():
					return
				}
			}
			code := 0
			if err != nil {
				code = 255
				var status interface{ ExitStatus() int }
				var exit interface{ ExitCode() int }
				if errors.As(err, &status) {
					code = status.ExitStatus()
				} else if errors.As(err, &exit) {
					code = exit.ExitCode()
				}
			}
			_ = shellJSON(ctx, conn, struct {
				Type string `json:"type"`
				Code int    `json:"code"`
			}{"exit", code})
			_ = remote.Close()
			_ = conn.Close(websocket.StatusNormalClosure, "Shell 已结束")
			return
		case <-ping.C:
			if time.Since(time.Unix(0, lastInput.Load())) >= shellIdleLimit {
				shellError(ctx, conn, "Shell 因长时间无输入已关闭")
				return
			}
			pingContext, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := conn.Ping(pingContext)
			cancel()
			if err != nil {
				return
			}
		}
	}
}

func readShellInput(ctx context.Context, conn *websocket.Conn, remote ShellSession, lastInput *atomic.Int64) error {
	for {
		kind, data, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		// xterm's legacy mouse protocol can contain non-UTF-8 bytes. Only an
		// already authenticated PTY accepts these bounded raw input frames.
		if kind == websocket.MessageBinary {
			if len(data) != 0 {
				lastInput.Store(time.Now().UnixNano())
				if _, err := io.Copy(remote, bytes.NewReader(data)); err != nil {
					return err
				}
			}
			continue
		}
		message, err := decodeShellMessage(kind, data)
		if err != nil || message.Token != "" {
			return errors.New("invalid shell input")
		}
		switch message.Type {
		case "input":
			if message.Cols != 0 || message.Rows != 0 {
				return errors.New("unexpected terminal size")
			}
			if message.Data != "" {
				lastInput.Store(time.Now().UnixNano())
				if _, err := io.Copy(remote, strings.NewReader(message.Data)); err != nil {
					return err
				}
			}
		case "resize":
			if message.Data != "" || !validShellSize(message.Cols, message.Rows) {
				return errors.New("invalid terminal size")
			}
			if err := remote.Resize(message.Cols, message.Rows); err != nil {
				return err
			}
		default:
			return errors.New("unknown shell input")
		}
	}
}
