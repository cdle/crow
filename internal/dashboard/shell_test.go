package dashboard

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const shellTestPassword = "test-shell-password-at-least-16-bytes"

type fakeShell struct {
	output *io.PipeReader
	writer *io.PipeWriter
	input  chan string
	sizes  chan [2]int
	closed chan struct{}
	exit   chan error
	once   sync.Once
}

func newFakeShell() *fakeShell {
	r, w := io.Pipe()
	return &fakeShell{output: r, writer: w, input: make(chan string, 32), sizes: make(chan [2]int, 32), closed: make(chan struct{}), exit: make(chan error, 1)}
}
func (s *fakeShell) Read(p []byte) (int, error) { return s.output.Read(p) }
func (s *fakeShell) Write(p []byte) (int, error) {
	select {
	case s.input <- string(p):
		return len(p), nil
	case <-s.closed:
		return 0, net.ErrClosed
	}
}
func (s *fakeShell) Resize(cols, rows int) error {
	select {
	case s.sizes <- [2]int{cols, rows}:
		return nil
	case <-s.closed:
		return net.ErrClosed
	}
}
func (s *fakeShell) Wait() error {
	select {
	case err := <-s.exit:
		return err
	case <-s.closed:
		return net.ErrClosed
	}
}
func (s *fakeShell) Close() error {
	s.once.Do(func() { close(s.closed); _ = s.writer.Close(); _ = s.output.Close() })
	return nil
}

type shellHarness struct {
	m          *Monitor
	server     *httptest.Server
	opens      chan *fakeShell
	count      atomic.Int64
	disconnect func()
}

func newShellHarness(t *testing.T) *shellHarness {
	t.Helper()
	h := &shellHarness{opens: make(chan *fakeShell, 32)}
	m, err := New(Options{Password: shellTestPassword, OpenShell: func(ctx context.Context, id string, cols, rows int) (ShellSession, error) {
		h.count.Add(1)
		s := newFakeShell()
		s.sizes <- [2]int{cols, rows}
		h.opens <- s
		return s, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	h.m = m
	h.disconnect = m.Connect(sshNodeID, "shell node", "10.253.240.2", "192.0.2.1:443", "reverse")
	m.SetShellRuntime(sshNodeID, true)
	h.server = httptest.NewServer(m.Handler())
	t.Cleanup(func() { _ = m.Close(); h.server.Close() })
	return h
}
func (h *shellHarness) path(id string) string { return h.server.URL + "/api/nodes/" + id + "/shell" }
func shellAuth() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:"+shellTestPassword))
}
func (h *shellHarness) ticketRequest(t *testing.T, id string, mutate func(*http.Request)) *http.Response {
	t.Helper()
	r, err := http.NewRequest(http.MethodPost, h.path(id), strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", shellAuth())
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Crow-Request", "1")
	r.Header.Set("Origin", h.server.URL)
	if mutate != nil {
		mutate(r)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	return res
}
func (h *shellHarness) ticket(t *testing.T, id string) string {
	t.Helper()
	res := h.ticketRequest(t, id, nil)
	defer res.Body.Close()
	var value struct {
		Token     string `json:"token"`
		ExpiresIn int    `json:"expires_in"`
	}
	if res.StatusCode != http.StatusOK {
		p, _ := io.ReadAll(res.Body)
		t.Fatalf("ticket status %d: %s", res.StatusCode, p)
	}
	if err := json.NewDecoder(res.Body).Decode(&value); err != nil {
		t.Fatal(err)
	}
	if len(value.Token) != 43 || value.ExpiresIn != 30 {
		t.Fatalf("invalid ticket response: %+v", value)
	}
	return value.Token
}
func (h *shellHarness) dial(t *testing.T, id string, headers http.Header) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if headers == nil {
		headers = http.Header{"Authorization": []string{shellAuth()}, "Origin": []string{h.server.URL}}
	}
	return websocket.Dial(ctx, strings.Replace(h.path(id), "http://", "ws://", 1), &websocket.DialOptions{HTTPHeader: headers, Subprotocols: []string{shellProtocol}})
}
func writeShellTest(t *testing.T, c *websocket.Conn, value any) {
	t.Helper()
	p, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageText, p); err != nil {
		t.Fatal(err)
	}
}
func readShellTest(t *testing.T, c *websocket.Conn) (websocket.MessageType, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	kind, p, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return kind, p
}
func readShellJSON(t *testing.T, c *websocket.Conn, kind string) map[string]any {
	t.Helper()
	typ, p := readShellTest(t, c)
	var value map[string]any
	if typ != websocket.MessageText || json.Unmarshal(p, &value) != nil || value["type"] != kind {
		t.Fatalf("expected %s: type %v %s", kind, typ, p)
	}
	return value
}
func (h *shellHarness) open(t *testing.T, id string) (*websocket.Conn, *fakeShell) {
	t.Helper()
	token := h.ticket(t, id)
	c, _, err := h.dial(t, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	writeShellTest(t, c, shellMessage{Type: "open", Token: token, Cols: 80, Rows: 24})
	readShellJSON(t, c, "ready")
	select {
	case s := <-h.opens:
		return c, s
	case <-time.After(3 * time.Second):
		t.Fatal("remote shell did not open")
		return nil, nil
	}
}
func requireClosedShell(t *testing.T, s *fakeShell) {
	t.Helper()
	select {
	case <-s.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("remote shell was not closed")
	}
}

func TestShellTicketAuthorizationAndAvailability(t *testing.T) {
	h := newShellHarness(t)
	cases := []struct {
		name   string
		mutate func(*http.Request)
		want   int
	}{
		{"unauthenticated", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"wrong credential", func(r *http.Request) { r.SetBasicAuth("admin", "wrong") }, 401},
		{"no request marker", func(r *http.Request) { r.Header.Del("X-Crow-Request") }, 403},
		{"cross origin", func(r *http.Request) { r.Header.Set("Origin", "https://elsewhere.invalid") }, 403},
		{"cross site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 403},
		{"wrong content type", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415},
		{"unknown data", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(`{"command":"id"}`))
			r.ContentLength = 16
		}, 400},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			res := h.ticketRequest(t, sshNodeID, test.mutate)
			defer res.Body.Close()
			if res.StatusCode != test.want {
				t.Fatalf("status %d want %d", res.StatusCode, test.want)
			}
		})
	}
	res := h.ticketRequest(t, otherNodeID, nil)
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatalf("unknown node: %d", res.StatusCode)
	}
	h.m.SetShellRuntime(sshNodeID, false)
	res = h.ticketRequest(t, sshNodeID, nil)
	res.Body.Close()
	if res.StatusCode != 409 {
		t.Fatalf("unsupported node: %d", res.StatusCode)
	}
	if h.count.Load() != 0 {
		t.Fatal("HTTP ticket creation opened a remote process")
	}
}

func TestShellWebSocketOriginAndAuthentication(t *testing.T) {
	h := newShellHarness(t)
	cases := []struct {
		name    string
		headers http.Header
		status  int
	}{
		{"no auth", http.Header{"Origin": []string{h.server.URL}}, 401},
		{"no origin", http.Header{"Authorization": []string{shellAuth()}}, 403},
		{"other origin", http.Header{"Authorization": []string{shellAuth()}, "Origin": []string{"https://elsewhere.invalid"}}, 403},
		{"null origin", http.Header{"Authorization": []string{shellAuth()}, "Origin": []string{"null"}}, 403},
		{"cross site", http.Header{"Authorization": []string{shellAuth()}, "Origin": []string{h.server.URL}, "Sec-Fetch-Site": []string{"cross-site"}}, 403},
		{"wrong scheme", http.Header{"Authorization": []string{shellAuth()}, "Origin": []string{strings.Replace(h.server.URL, "http:", "https:", 1)}}, 403},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			c, res, err := h.dial(t, sshNodeID, test.headers)
			if c != nil {
				c.CloseNow()
			}
			if err == nil || res == nil || res.StatusCode != test.status {
				t.Fatalf("unexpected websocket acceptance: response=%v err=%v", res, err)
			}
		})
	}
	r := httptest.NewRequest(http.MethodGet, "https://crow.example/api/nodes/"+sshNodeID+"/shell", nil)
	r.Header.Set("Origin", "https://crow.example")
	if !validShellOrigin(r) {
		t.Fatal("TLS same-origin rejected")
	}
	r.Header.Set("Origin", "http://crow.example")
	if validShellOrigin(r) {
		t.Fatal("TLS downgrade accepted")
	}
	r = httptest.NewRequest(http.MethodGet, "http://crow.example/", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("Origin", "https://crow.example")
	if !validShellOrigin(r) {
		t.Fatal("HTTPS reverse proxy origin rejected")
	}
}

func TestShellStreamsBytesInputResizeAndExit(t *testing.T) {
	h := newShellHarness(t)
	c, remote := h.open(t, sshNodeID)
	if got := <-remote.sizes; got != [2]int{80, 24} {
		t.Fatalf("open size %v", got)
	}
	writeShellTest(t, c, shellMessage{Type: "input", Data: "printf '中文'\r"})
	select {
	case got := <-remote.input:
		if got != "printf '中文'\r" {
			t.Fatalf("input: %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("input not forwarded")
	}
	writeShellTest(t, c, shellMessage{Type: "resize", Cols: 120, Rows: 40})
	select {
	case got := <-remote.sizes:
		if got != [2]int{120, 40} {
			t.Fatalf("resize: %v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("resize not forwarded")
	}
	// PTY bytes may split a UTF-8 codepoint across websocket messages. Binary
	// framing must preserve every byte so the terminal's decoder can join it.
	chunks := [][]byte{{0xe4, 0xb8}, {0xad, '\r', '\n', 0, 0x1b, '[', '3', '1', 'm'}}
	for _, chunk := range chunks {
		done := make(chan error, 1)
		go func(p []byte) { _, err := remote.writer.Write(p); done <- err }(chunk)
		typ, p := readShellTest(t, c)
		if typ != websocket.MessageBinary || string(p) != string(chunk) {
			t.Fatalf("output bytes %x type %v want %x", p, typ, chunk)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	_ = remote.writer.Close()
	remote.exit <- fakeExitStatus(7)
	exit := readShellJSON(t, c, "exit")
	if exit["code"] != float64(7) {
		t.Fatalf("exit code: %v", exit)
	}
	requireClosedShell(t, remote)
	if len(h.m.Snapshot().Events) != 1 {
		t.Fatal("terminal data polluted event history")
	}
}

type fakeExitStatus int

func (e fakeExitStatus) Error() string   { return "shell failed" }
func (e fakeExitStatus) ExitStatus() int { return int(e) }

func TestShellRawInputBytesRemainUnchanged(t *testing.T) {
	h := newShellHarness(t)
	conn, remote := h.open(t, sshNodeID)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	payload := []byte{0x1b, '[', 'M', 0xff, 0x80, 0}
	if err := conn.Write(ctx, websocket.MessageBinary, payload); err != nil {
		t.Fatal(err)
	}
	select {
	case input := <-remote.input:
		if input != string(payload) {
			t.Fatalf("raw mouse input: %x want %x", input, payload)
		}
	case <-ctx.Done():
		t.Fatal("raw mouse input not forwarded")
	}
}

func TestShellTicketSingleUseExpiredAndNodeBound(t *testing.T) {
	h := newShellHarness(t)
	h.m.Connect(otherNodeID, "other", "10.253.240.3", "192.0.2.2:443", "reverse")
	h.m.SetShellRuntime(otherNodeID, true)
	token := h.ticket(t, sshNodeID)
	attempt := func(id, token string, want string) *websocket.Conn {
		t.Helper()
		c, _, err := h.dial(t, id, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.CloseNow() })
		writeShellTest(t, c, shellMessage{Type: "open", Token: token, Cols: 80, Rows: 24})
		readShellJSON(t, c, want)
		return c
	}
	attempt(otherNodeID, token, "error")
	first := attempt(sshNodeID, token, "ready")
	remote := <-h.opens
	attempt(sshNodeID, token, "error")
	if h.count.Load() != 1 {
		t.Fatal("single-use or node binding failed")
	}
	first.CloseNow()
	requireClosedShell(t, remote)
	expired := h.ticket(t, sshNodeID)
	h.m.shellMu.Lock()
	ticket := h.m.shellTickets[expired]
	ticket.expires = time.Now().Add(-time.Second)
	h.m.shellTickets[expired] = ticket
	h.m.shellMu.Unlock()
	attempt(sshNodeID, expired, "error")
	if h.count.Load() != 1 {
		t.Fatal("expired ticket opened a shell")
	}
}

func TestShellInvalidFramesAndDisconnectCloseRemote(t *testing.T) {
	for _, test := range []struct {
		name string
		kind websocket.MessageType
		data string
	}{
		{"malformed json", websocket.MessageText, "{"},
		{"second open", websocket.MessageText, `{"type":"open","token":"x","cols":80,"rows":24}`},
		{"bad size", websocket.MessageText, `{"type":"resize","cols":100000,"rows":24}`},
		{"unknown command", websocket.MessageText, `{"type":"exec","data":"id"}`},
		{"unknown field", websocket.MessageText, `{"type":"input","data":"a","other":1}`},
		{"two objects", websocket.MessageText, `{"type":"input"}{"type":"input"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newShellHarness(t)
			c, s := h.open(t, sshNodeID)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := c.Write(ctx, test.kind, []byte(test.data)); err != nil {
				t.Fatal(err)
			}
			readShellJSON(t, c, "error")
			requireClosedShell(t, s)
		})
	}
	h := newShellHarness(t)
	c, s := h.open(t, sshNodeID)
	c.CloseNow()
	requireClosedShell(t, s)
}

func TestShellLimitsIncludeTicketsAndReleaseActiveSession(t *testing.T) {
	h := newShellHarness(t)
	c, s := h.open(t, sshNodeID)
	for i := 0; i < maximumNodeShells-1; i++ {
		h.ticket(t, sshNodeID)
	}
	res := h.ticketRequest(t, sshNodeID, nil)
	res.Body.Close()
	if res.StatusCode != 429 {
		t.Fatalf("per node limit: %d", res.StatusCode)
	}
	c.CloseNow()
	requireClosedShell(t, s)
	deadline := time.Now().Add(3 * time.Second)
	for {
		h.m.shellMu.Lock()
		n := len(h.m.shellSockets)
		h.m.shellMu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket slot not released")
		}
		time.Sleep(time.Millisecond)
	}
	h.ticket(t, sshNodeID)
	// Fill other nodes' ticket slots and verify the global cap is independent
	// of a particular node's own four-session allowance.
	ids := []string{"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "cccccccc-cccc-4ccc-8ccc-cccccccccccc", "dddddddd-dddd-4ddd-8ddd-dddddddddddd", "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"}
	for i, id := range ids {
		h.m.Connect(id, "node", "10.253.240."+string(rune('4'+i)), "192.0.2.3:443", "reverse")
		h.m.SetShellRuntime(id, true)
		if i < 3 {
			for j := 0; j < 4; j++ {
				h.ticket(t, id)
			}
		}
	}
	res = h.ticketRequest(t, ids[3], nil)
	res.Body.Close()
	if res.StatusCode != 429 {
		t.Fatalf("global limit: %d", res.StatusCode)
	}
}

func TestShellShutdownAndCapabilityRevocation(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		h := newShellHarness(t)
		c, s := h.open(t, sshNodeID)
		if shutdown {
			if err := h.m.Close(); err != nil {
				t.Fatal(err)
			}
		} else {
			h.m.SetShellRuntime(sshNodeID, false)
		}
		requireClosedShell(t, s)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _, err := c.Read(ctx)
		cancel()
		if err == nil {
			t.Fatal("shutdown kept socket open")
		}
	}
}

func TestShellRuntimeClearedOnRestartAndOffline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	m := newTestMonitor(t, path)
	disconnect := m.Connect(sshNodeID, "node", "10.253.240.2", "192.0.2.1:1", "reverse")
	m.SetShellRuntime(sshNodeID, true)
	if n, _ := m.Node(sshNodeID); !n.ShellSupported {
		t.Fatal("shell capability missing")
	}
	disconnect()
	if n, _ := m.Node(sshNodeID); n.ShellSupported {
		t.Fatal("offline shell capability retained")
	}
	m.SetShellRuntime(sshNodeID, true)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := newTestMonitor(t, path)
	if n, _ := reopened.Node(sshNodeID); n.ShellSupported {
		t.Fatal("disk attestation allowed shell")
	}
}

func TestShellCallbackFailureSanitized(t *testing.T) {
	h := newShellHarness(t)
	h.m.options.OpenShell = func(context.Context, string, int, int) (ShellSession, error) {
		return nil, errors.New("SECRET_UNDERLYING_ERROR")
	}
	token := h.ticket(t, sshNodeID)
	c, _, err := h.dial(t, sshNodeID, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	writeShellTest(t, c, shellMessage{Type: "open", Token: token, Cols: 80, Rows: 24})
	message := readShellJSON(t, c, "error")
	if strings.Contains(message["message"].(string), "SECRET") {
		t.Fatal("underlying callback error exposed")
	}
}

func TestShellNoSubprotocolAndQueryTokenRejected(t *testing.T) {
	h := newShellHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	headers := http.Header{"Authorization": []string{shellAuth()}, "Origin": []string{h.server.URL}}
	c, res, err := websocket.Dial(ctx, strings.Replace(h.path(sshNodeID), "http://", "ws://", 1), &websocket.DialOptions{HTTPHeader: headers})
	if c != nil {
		c.CloseNow()
	}
	if err == nil || res == nil || res.StatusCode != 400 {
		t.Fatalf("no subprotocol response=%v err=%v", res, err)
	}
	u, _ := url.Parse(h.path(sshNodeID))
	u.RawQuery = "token=secret"
	r := httptest.NewRequest(http.MethodGet, u.String(), nil)
	r.Header.Set("Authorization", shellAuth())
	w := httptest.NewRecorder()
	h.m.Handler().ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatalf("query token status=%d", w.Code)
	}
}

func TestShellStaticAssetsAreAuthenticatedAndEmbedded(t *testing.T) {
	h := newShellHarness(t)
	for _, path := range []string{"/shell.js", "/vendor/xterm.js", "/vendor/addon-fit.js", "/vendor/xterm.css", "/vendor/xterm.LICENSE", "/vendor/addon-fit.LICENSE", "/vendor/SHA256SUMS"} {
		req, err := http.NewRequest(http.MethodGet, h.server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Fatalf("unauthenticated %s returned %d", path, res.StatusCode)
		}
		req.Header.Set("Authorization", shellAuth())
		res, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || len(data) == 0 {
			t.Fatalf("asset %s: status=%d err=%v bytes=%d", path, res.StatusCode, err, len(data))
		}
		csp := res.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self';") || !strings.Contains(csp, "style-src 'self' 'unsafe-inline';") {
			t.Fatalf("terminal CSP incompatible or permits inline script: %s", csp)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/vendor/unknown-file", nil)
	req.Header.Set("Authorization", shellAuth())
	w := httptest.NewRecorder()
	h.m.Handler().ServeHTTP(w, req)
	if w.Code != 404 {
		t.Fatalf("nonpublic vendor file served: %d", w.Code)
	}
}

func TestShellLastReverseCarrierDisconnectRevokesActiveAndTicket(t *testing.T) {
	h := newShellHarness(t)
	_, remote := h.open(t, sshNodeID)
	token := h.ticket(t, sshNodeID)
	h.m.Connect(sshNodeID, "shell node", "10.253.240.2", "192.0.2.1:443", "forward")
	h.disconnect()
	requireClosedShell(t, remote)
	node, known := h.m.Node(sshNodeID)
	if !known || !node.Online || node.ReverseCarriers != 0 || node.ShellSupported {
		t.Fatalf("unexpected forward-only state: %+v", node)
	}
	h.m.shellMu.Lock()
	_, retained := h.m.shellTickets[token]
	h.m.shellMu.Unlock()
	if retained {
		t.Fatal("reverse disconnect retained shell ticket")
	}
	res := h.ticketRequest(t, sshNodeID, nil)
	res.Body.Close()
	if res.StatusCode != 409 {
		t.Fatalf("forward-only node allowed shell: %d", res.StatusCode)
	}
}
