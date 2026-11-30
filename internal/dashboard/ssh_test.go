package dashboard

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

const sshNodeID = "ffffffff-ffff-4fff-8fff-ffffffffffff"

func sshPublicKey(t *testing.T) string {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func TestSSHPolicyDefaultsPersistenceAndAcknowledgements(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	m := newTestMonitor(t, path)
	m.Seed(sshNodeID, "node", "10.253.240.2")
	policy, known := m.SSHPolicy(sshNodeID)
	if !known || policy.Enabled || policy.Port != 22 || len(policy.AuthorizedKeys) != 0 || policy.Revision != 0 {
		t.Fatalf("new node should default off: %+v, known=%v", policy, known)
	}
	if _, known := m.SSHPolicy("absent"); known {
		t.Fatal("nonexistent node was accepted")
	}
	key1, key2 := sshPublicKey(t), sshPublicKey(t)
	input := SSHPolicy{Enabled: true, Port: 2022, AuthorizedKeys: []string{key1 + " first laptop", key1, "", key2}, Revision: 100}
	if err := m.SetSSHPolicy(sshNodeID, input); err != nil {
		t.Fatal(err)
	}
	input.AuthorizedKeys[0] = "changed by caller"
	select {
	case <-m.SSHChanges():
	default:
		t.Fatal("successful policy was not announced")
	}
	// The policy is durable before SetSSHPolicy returns, without closing or
	// flushing the monitor's asynchronous writer.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored diskState
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Version != 2 || len(stored.Nodes) != 1 || !stored.Nodes[0].SSH.Enabled || stored.Nodes[0].SSH.Revision != 1 {
		t.Fatalf("durable policy missing: %+v", stored)
	}
	policy, _ = m.SSHPolicy(sshNodeID)
	if !policy.Enabled || policy.Revision != 1 || policy.Port != 2022 || len(policy.AuthorizedKeys) != 2 || policy.AuthorizedKeys[0] != key1 || policy.AuthorizedKeys[1] != key2 {
		t.Fatalf("incorrect canonical policy: %+v", policy)
	}
	policy.AuthorizedKeys[0] = "caller mutation"
	snapshot := m.Snapshot()
	snapshot.Nodes[0].SSH.AuthorizedKeys[0] = "snapshot mutation"
	policy, _ = m.SSHPolicy(sshNodeID)
	if policy.AuthorizedKeys[0] != key1 {
		t.Fatal("policy shares mutable public key storage")
	}
	m.SetSSHDelivery(sshNodeID, 0, "applied", "stale")
	if got := m.Snapshot().Nodes[0].SSHStatus; got != "pending" {
		t.Fatalf("stale acknowledgement changed status to %q", got)
	}
	m.SetSSHDelivery(sshNodeID, 1, "applied", "")
	if got := m.Snapshot().Nodes[0].SSHStatus; got != "applied" {
		t.Fatalf("matching acknowledgement status=%q", got)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := newTestMonitor(t, path)
	reloaded, _ := reopened.SSHPolicy(sshNodeID)
	if !reloaded.Enabled || reloaded.Port != 2022 || reloaded.Revision != 1 || len(reloaded.AuthorizedKeys) != 2 {
		t.Fatalf("restart lost desired policy: %+v", reloaded)
	}
	if node := reopened.Snapshot().Nodes[0]; node.SSHStatus != "offline" || node.SSHError != "" || node.Online {
		t.Fatalf("restart retained stale applied status: %+v", node)
	}
}

func TestSSHPolicyRejectsInvalidKeysAndDoesNotNotify(t *testing.T) {
	m := newTestMonitor(t, "")
	m.Seed(sshNodeID, "node", "10.253.240.2")
	key := sshPublicKey(t)
	for name, keys := range map[string][]string{
		"empty": {}, "invalid": {"not-a-key"},
		"options": {"no-pty " + key}, "multiline": {key + "\n" + key},
		"nul": {key + "\x00"}, "oversized": {strings.Repeat("x", maximumSSHKeyBytes+1)},
		"too many": make([]string, maximumSSHKeys+1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := m.SetSSHPolicy(sshNodeID, SSHPolicy{Enabled: true, AuthorizedKeys: keys}); err == nil {
				t.Fatal("invalid key policy accepted")
			}
		})
	}
	if err := m.SetSSHPolicy("missing", SSHPolicy{}); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("unknown-node error=%v", err)
	}
	select {
	case <-m.SSHChanges():
		t.Fatal("rejected update produced notification")
	default:
	}
	if policy, _ := m.SSHPolicy(sshNodeID); policy.Revision != 0 || policy.Enabled {
		t.Fatalf("rejected policy changed state: %+v", policy)
	}
}

func TestSSHPolicyPersistenceFailurePreservesDesiredPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "history.json")
	m, err := New(Options{StateFile: path, Password: testPassword, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	m.Seed(sshNodeID, "node", "10.253.240.2")
	// Replacing the directory with a regular file reliably rejects writes even
	// when tests are running as root. Restore it before the final flush.
	dir := filepath.Dir(path)
	backup := dir + ".saved"
	if err := os.Rename(dir, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Remove(dir); err != nil {
			t.Error(err)
		}
		if err := os.Rename(backup, dir); err != nil {
			t.Error(err)
		}
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := m.SetSSHPolicy(sshNodeID, SSHPolicy{Enabled: true, Port: 2022, AuthorizedKeys: []string{sshPublicKey(t)}}); err == nil {
		t.Fatal("policy write unexpectedly succeeded")
	}
	if policy, _ := m.SSHPolicy(sshNodeID); policy.Enabled || policy.Revision != 0 {
		t.Fatalf("failed persistence published new policy: %+v", policy)
	}
	select {
	case <-m.SSHChanges():
		t.Fatal("failed persistence notified delivery")
	default:
	}
}

func TestSSHPolicyConcurrentChangesAndSnapshots(t *testing.T) {
	m := newTestMonitor(t, filepath.Join(t.TempDir(), "history.json"))
	m.Seed(sshNodeID, "node", "10.253.240.2")
	key := sshPublicKey(t)
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if err := m.SetSSHPolicy(sshNodeID, SSHPolicy{Enabled: true, Port: 22, AuthorizedKeys: []string{key}}); err != nil {
					t.Error(err)
				}
				policy, _ := m.SSHPolicy(sshNodeID)
				m.SetSSHDelivery(sshNodeID, policy.Revision, "applied", "")
				_ = m.Snapshot()
			}
		}()
	}
	wg.Wait()
	if policy, _ := m.SSHPolicy(sshNodeID); policy.Revision != 40 || !policy.Enabled {
		t.Fatalf("concurrent policy changes lost revision: %+v", policy)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.SetSSHPolicy(sshNodeID, SSHPolicy{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed monitor accepted configuration: %v", err)
	}
}

func TestSSHWriteAPIAuthenticationOriginAndValidation(t *testing.T) {
	m := newTestMonitor(t, "")
	m.Seed(sshNodeID, "node", "10.253.240.2")
	key := sshPublicKey(t)
	body := fmt.Sprintf(`{"enabled":true,"port":2200,"authorized_keys":[%q]}`, key)
	for _, test := range []struct {
		name, method, path, body, origin, fetchSite, contentType, requestHeader string
		authenticated                                                           bool
		status                                                                  int
	}{
		{name: "anonymous", body: body, status: 401},
		{name: "missing CSRF header", body: body, authenticated: true, status: 403},
		{name: "cross origin", body: body, authenticated: true, origin: "https://evil.example", requestHeader: "1", status: 403},
		{name: "cross site", body: body, authenticated: true, fetchSite: "cross-site", requestHeader: "1", status: 403},
		{name: "scheme downgrade", body: body, authenticated: true, origin: "http://panel.example", requestHeader: "1", status: 403},
		{name: "wrong content type", body: body, authenticated: true, contentType: "text/plain", requestHeader: "1", status: 415},
		{name: "preflight", method: "OPTIONS", body: body, authenticated: true, requestHeader: "1", status: 405},
		{name: "unknown node", path: "/api/nodes/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/ssh", body: body, authenticated: true, requestHeader: "1", status: 404},
		{name: "bad node id", path: "/api/nodes/not-uuid/ssh", body: body, authenticated: true, requestHeader: "1", status: 404},
		{name: "null object", body: "null", authenticated: true, requestHeader: "1", status: 400},
		{name: "extra object", body: body + "{}", authenticated: true, requestHeader: "1", status: 400},
		{name: "unknown field", body: `{"shell":"evil"}`, authenticated: true, requestHeader: "1", status: 400},
		{name: "revision field", body: `{"revision":99}`, authenticated: true, requestHeader: "1", status: 400},
		{name: "negative port", body: `{"port":-1}`, authenticated: true, requestHeader: "1", status: 400},
		{name: "large port", body: `{"port":65536}`, authenticated: true, requestHeader: "1", status: 400},
		{name: "empty keys on enable", body: `{"enabled":true}`, authenticated: true, requestHeader: "1", status: 400},
		{name: "size limit", body: strings.Repeat(" ", 1<<20) + body, authenticated: true, requestHeader: "1", status: 400},
		{name: "same origin", body: body, authenticated: true, origin: "https://panel.example", fetchSite: "same-origin", requestHeader: "1", status: 200},
		{name: "command line", body: body, authenticated: true, requestHeader: "1", status: 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			method := test.method
			if method == "" {
				method = http.MethodPut
			}
			path := test.path
			if path == "" {
				path = "/api/nodes/" + sshNodeID + "/ssh"
			}
			req := httptest.NewRequest(method, "https://panel.example"+path, strings.NewReader(test.body))
			if test.authenticated {
				req.SetBasicAuth("admin", testPassword)
			}
			req.Header.Set("Origin", test.origin)
			req.Header.Set("Sec-Fetch-Site", test.fetchSite)
			req.Header.Set("X-Crow-Request", test.requestHeader)
			contentType := test.contentType
			if contentType == "" {
				contentType = "application/json"
			}
			req.Header.Set("Content-Type", contentType)
			recorder := httptest.NewRecorder()
			m.Handler().ServeHTTP(recorder, req)
			if recorder.Code != test.status {
				t.Fatalf("status=%d want=%d body=%s", recorder.Code, test.status, recorder.Body.String())
			}
			if recorder.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatal("write endpoint must not enable CORS")
			}
		})
	}
	if policy, _ := m.SSHPolicy(sshNodeID); policy.Revision != 2 || !policy.Enabled || policy.Port != 2200 {
		t.Fatalf("unexpected policy after valid API writes: %+v", policy)
	}
}

func TestSSHRuntimeMetadataOnlyAcceptsKnownLiveReportsAndResets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	m := newTestMonitor(t, path)
	m.Seed(sshNodeID, "node", "10.253.240.2")
	m.SetSSHRuntime("missing", "SHA256:unknown", "unknown")
	m.SetSSHRuntime(sshNodeID, "SHA256:stable-host", "crow-service")
	if node := m.Snapshot().Nodes[0]; node.SSHHostKeyFingerprint != "SHA256:stable-host" || node.SSHUser != "crow-service" {
		t.Fatalf("runtime metadata missing: %+v", node)
	}
	m.SetSSHRuntime(sshNodeID, "SHA256:bad\nline", "new-user")
	m.SetSSHRuntime(sshNodeID, "SHA256:bad", strings.Repeat("x", 257))
	if node := m.Snapshot().Nodes[0]; node.SSHHostKeyFingerprint != "SHA256:stable-host" || node.SSHUser != "crow-service" {
		t.Fatalf("invalid runtime metadata replaced live values: %+v", node)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := newTestMonitor(t, path)
	if node := reopened.Snapshot().Nodes[0]; node.SSHHostKeyFingerprint != "" || node.SSHUser != "" {
		t.Fatalf("runtime metadata trusted across restart: %+v", node)
	}
}

func TestSSHLoadsLegacyHistoryWithDefaultDisabledPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	legacy := `{"version":1,"nodes":[{"id":"` + sshNodeID + `","name":"legacy","virtual_ip":"10.253.240.2"}],"events":[]}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	m := newTestMonitor(t, path)
	policy, known := m.SSHPolicy(sshNodeID)
	if !known || policy.Enabled || policy.Port != 22 || policy.Revision != 0 || len(policy.AuthorizedKeys) != 0 {
		t.Fatalf("legacy history did not migrate to disabled policy: %+v known=%v", policy, known)
	}
}
