package dashboard

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const otherNodeID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

func TestNodeNoteSurvivesReconnectAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	m := newTestMonitor(t, path)
	m.Enroll(sshNodeID, "reported name", "10.253.240.2", "192.0.2.1:443")
	note := "机房\n<script>alert(1)</script>"
	if err := m.SetNodeNote(sshNodeID, "  "+note+"\r\n"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored diskState
	if err := json.Unmarshal(data, &stored); err != nil || len(stored.Nodes) != 1 || stored.Nodes[0].Note != note {
		t.Fatalf("note was not durable before returning: %s, %v", data, err)
	}
	m.Enroll(sshNodeID, "changed reported name", "10.253.240.2", "192.0.2.1:444")
	disconnect := m.Connect(sshNodeID, "new name", "10.253.240.2", "192.0.2.1:445", "reverse")
	disconnect()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := newTestMonitor(t, path)
	node, _ := reopened.Node(sshNodeID)
	if node.Note != note || node.Name != "new name" {
		t.Fatalf("reconnect or restart changed note/name: %+v", node)
	}
	if err := reopened.SetNodeNote(sshNodeID, ""); err != nil {
		t.Fatal(err)
	}
	if node, _ := reopened.Node(sshNodeID); node.Note != "" {
		t.Fatalf("clear note failed: %q", node.Note)
	}
}

func TestDeletedNodeStaysHiddenAfterOtherWritesAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	m := newTestMonitor(t, path)
	m.Enroll(sshNodeID, "old", "10.253.240.2", "192.0.2.1:1")
	m.Seed(otherNodeID, "other", "10.253.240.3")
	if err := m.SetNodeNote(sshNodeID, "temporary node"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetSSHPolicy(sshNodeID, SSHPolicy{Port: 2022, AuthorizedKeys: []string{sshPublicKey(t)}}); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteNode(sshNodeID); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.SSHPolicy(sshNodeID); ok {
		t.Fatal("deleted node retained SSH configuration")
	}
	// Both synchronous control-setting writes and the asynchronous flush must
	// retain the deletion marker. B seeds its existing leases on every restart.
	if err := m.SetSSHPolicy(otherNodeID, SSHPolicy{}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.BeginUpgrade(otherNodeID, "v0.2.3"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetNodeNote(otherNodeID, "remaining node"); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := newTestMonitor(t, path)
	reopened.Seed(sshNodeID, "old", "10.253.240.2")
	if _, ok := reopened.Node(sshNodeID); ok || reopened.Snapshot().Summary.Total != 1 {
		t.Fatal("startup lease seed resurrected deleted node")
	}
	if len(reopened.Snapshot().Events) == 0 {
		t.Fatal("deleting node removed join history")
	}
	// A real authenticated connection recreates a clean record at the same IP.
	disconnect := reopened.Connect(sshNodeID, "returned", "10.253.240.2", "192.0.2.1:2", "reverse")
	disconnect()
	node, ok := reopened.Node(sshNodeID)
	if !ok || node.Note != "" || node.SSH.Enabled || node.SSH.Port != 22 || len(node.SSH.AuthorizedKeys) != 0 {
		t.Fatalf("reconnected node did not get clean defaults: %+v", node)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	reopenedAgain := newTestMonitor(t, path)
	if _, ok := reopenedAgain.Node(sshNodeID); !ok {
		t.Fatal("restored node retained a deletion marker")
	}
}

func TestDeleteNodeRejectsOnlineAndActiveUpgrade(t *testing.T) {
	m := newTestMonitor(t, "")
	disconnect := m.Connect(sshNodeID, "online", "10.253.240.2", "192.0.2.1:1", "forward")
	if err := m.DeleteNode(sshNodeID); !errors.Is(err, ErrNodeOnline) {
		t.Fatalf("online deletion error: %v", err)
	}
	disconnect()
	if _, err := m.BeginUpgrade(sshNodeID, "v0.2.3"); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteNode(sshNodeID); !errors.Is(err, ErrUpgradeBusy) {
		t.Fatalf("in-flight deletion error: %v", err)
	}
	if err := m.DeleteNode(otherNodeID); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("unknown node error: %v", err)
	}
}

func TestNodeEditsKeepPreviousStateWhenPersistenceFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "history.json")
	m := newTestMonitor(t, path)
	m.Seed(sshNodeID, "node", "10.253.240.2")
	if err := m.SetNodeNote(sshNodeID, "original"); err != nil {
		t.Fatal(err)
	}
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
	}()
	if err := m.SetNodeNote(sshNodeID, "replacement"); err == nil {
		t.Fatal("note save succeeded with an unwritable state path")
	}
	if err := m.DeleteNode(sshNodeID); err == nil {
		t.Fatal("deletion succeeded with an unwritable state path")
	}
	if node, ok := m.Node(sshNodeID); !ok || node.Note != "original" {
		t.Fatalf("failed write changed the visible record: %+v, exists=%v", node, ok)
	}
}

func TestNodeManagementHTTP(t *testing.T) {
	for _, tc := range []struct {
		name, method, suffix, body string
		auth, marker               bool
		origin                     string
		want                       int
	}{
		{"note", "PUT", "/note", `{"note":"机房"}`, true, true, "", 200},
		{"clear note", "PUT", "/note", `{"note":""}`, true, true, "", 200},
		{"missing field", "PUT", "/note", `{}`, true, true, "", 400},
		{"null field", "PUT", "/note", `{"note":null}`, true, true, "", 400},
		{"null object", "PUT", "/note", `null`, true, true, "", 400},
		{"unknown field", "PUT", "/note", `{"note":"x","name":"y"}`, true, true, "", 400},
		{"multiple objects", "PUT", "/note", `{"note":"x"}{}`, true, true, "", 400},
		{"too long", "PUT", "/note", `{"note":"` + strings.Repeat("a", 513) + `"}`, true, true, "", 400},
		{"control character", "PUT", "/note", `{"note":"a\u0000b"}`, true, true, "", 400},
		{"no auth", "PUT", "/note", `{"note":"x"}`, false, true, "", 401},
		{"no marker", "PUT", "/note", `{"note":"x"}`, true, false, "", 403},
		{"cross origin note", "PUT", "/note", `{"note":"x"}`, true, true, "https://evil.example", 403},
		{"wrong note method", "POST", "/note", `{}`, true, true, "", 405},
		{"delete", "DELETE", "", "", true, true, "", 204},
		{"no delete auth", "DELETE", "", "", false, true, "", 401},
		{"no delete marker", "DELETE", "", "", true, false, "", 403},
		{"cross origin deletion", "DELETE", "", "", true, true, "https://evil.example", 403},
		{"wrong delete method", "POST", "", "", true, true, "", 405},
		{"unknown subpath", "DELETE", "/unknown", "", true, true, "", 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newTestMonitor(t, "")
			m.Seed(sshNodeID, "node", "10.253.240.2")
			r := httptest.NewRequest(tc.method, "https://panel.example/api/nodes/"+sshNodeID+tc.suffix, strings.NewReader(tc.body))
			if tc.auth {
				r.SetBasicAuth("admin", testPassword)
			}
			if tc.marker {
				r.Header.Set("X-Crow-Request", "1")
			}
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", tc.origin)
			w := httptest.NewRecorder()
			m.Handler().ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("HTTP status %d, want %d; %s", w.Code, tc.want, w.Body.String())
			}
			if tc.want == http.StatusNoContent {
				if _, ok := m.Node(sshNodeID); ok {
					t.Fatal("HTTP deletion retained node")
				}
			}
		})
	}
}
