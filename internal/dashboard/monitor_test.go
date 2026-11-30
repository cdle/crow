package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testPassword = "dashboard-test-password-123456"

func newTestMonitor(t *testing.T, stateFile string) *Monitor {
	t.Helper()
	m, err := New(Options{StateFile: stateFile, Password: testPassword, Version: "test",
		Network: "10.253.240.0/24", VirtualIP: "10.253.240.1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close monitor: %v", err)
		}
	})
	return m
}

func TestHandlerRequiresAuthenticationAndDoesNotExposeSecret(t *testing.T) {
	m := newTestMonitor(t, "")
	m.Enroll("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "a-node", "10.253.240.2", "198.51.100.2:47000")
	handler := m.Handler()
	for _, test := range []struct {
		name       string
		username   string
		credential string
		status     int
	}{
		{name: "anonymous", status: http.StatusUnauthorized},
		{name: "wrong credential", username: "admin", credential: "wrong", status: http.StatusUnauthorized},
		{name: "wrong user", username: "guest", credential: testPassword, status: http.StatusUnauthorized},
		{name: "authorized", username: "admin", credential: testPassword, status: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
			if test.username != "" {
				req.SetBasicAuth(test.username, test.credential)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != test.status {
				t.Fatalf("status=%d, want %d", response.Code, test.status)
			}
			if test.status == http.StatusOK {
				if strings.Contains(response.Body.String(), testPassword) || strings.Contains(response.Body.String(), "join_key") {
					t.Fatal("response contains an authentication secret")
				}
				var status Status
				if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil {
					t.Fatal(err)
				}
				if status.Summary.Total != 1 || status.Summary.Online != 0 || len(status.Events) != 1 {
					t.Fatalf("unexpected status: %+v", status)
				}
			}
		})
	}
	request := httptest.NewRequest(http.MethodPost, "/api/status", nil)
	request.SetBasicAuth("admin", testPassword)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("write method was not rejected: status=%d Allow=%q", response.Code, response.Header().Get("Allow"))
	}
}

func TestConnectionsTrackCarrierTransitions(t *testing.T) {
	m := newTestMonitor(t, "")
	id := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	m.Seed(id, "peer", "10.253.240.2")
	doneForward := m.Connect(id, "peer", "10.253.240.2", "198.51.100.2:1", "forward")
	doneReverse := m.Connect(id, "peer", "10.253.240.2", "198.51.100.2:2", "reverse")
	status := m.Snapshot()
	if status.Summary.Online != 1 || status.Summary.ActiveCarriers != 2 || len(status.Events) != 1 || status.Events[0].Type != "online" {
		t.Fatalf("two live carriers must produce one online transition: %+v", status)
	}
	doneForward()
	doneForward()
	status = m.Snapshot()
	if status.Summary.Online != 1 || status.Summary.ActiveCarriers != 1 || len(status.Events) != 1 {
		t.Fatalf("one remaining carrier should keep node online: %+v", status)
	}
	doneReverse()
	status = m.Snapshot()
	if status.Summary.Online != 0 || status.Summary.ActiveCarriers != 0 || len(status.Events) != 2 || status.Events[0].Type != "offline" {
		t.Fatalf("last close should emit offline: %+v", status)
	}
}

func TestJoinRejectAndHistoryPersistAsOffline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	id := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	m := newTestMonitor(t, path)
	m.Enroll(id, "peer", "10.253.240.3", "192.0.2.10:9000")
	finish := m.Connect(id, "peer", "10.253.240.3", "192.0.2.10:9000", "reverse")
	finish()
	m.Reject("", "192.0.2.11:9001", "enrollment authentication failed")
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("history permissions=%#o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), testPassword) || strings.Contains(string(data), "join_key") {
		t.Fatal("history contains secret material")
	}
	reloaded, err := New(Options{StateFile: path, Password: testPassword})
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.Close()
	status := reloaded.Snapshot()
	if status.Summary.Total != 1 || status.Summary.Online != 0 || status.Summary.ActiveCarriers != 0 {
		t.Fatalf("reloaded node should be offline but retained: %+v", status)
	}
	if len(status.Events) != 4 || status.Events[0].Type != "rejected" || status.Events[1].Type != "offline" || status.Events[2].Type != "online" || status.Events[3].Type != "joined" {
		t.Fatalf("newest first history is incorrect: %+v", status.Events)
	}
}

func TestEventsRemainBounded(t *testing.T) {
	m := newTestMonitor(t, "")
	for i := 0; i < historyLimit+7; i++ {
		m.Reject("", "192.0.2.1:443", "test")
	}
	status := m.Snapshot()
	if len(status.Events) != historyLimit {
		t.Fatalf("event count=%d, want %d", len(status.Events), historyLimit)
	}
}

func TestConcurrentCallbacksAndSnapshots(t *testing.T) {
	m := newTestMonitor(t, "")
	id := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	var wg sync.WaitGroup
	for worker := 0; worker < 12; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				done := m.Connect(id, "peer", "10.253.240.4", "192.0.2.12:99", "forward")
				_ = m.Snapshot()
				done()
			}
		}()
	}
	wg.Wait()
	status := m.Snapshot()
	if status.Summary.Online != 0 || status.Summary.ActiveCarriers != 0 || status.Summary.Total != 1 {
		t.Fatalf("concurrent transitions left an incorrect state: %+v", status)
	}
}

func TestCorruptHistoryFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	if err := os.WriteFile(path, []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := New(Options{StateFile: path, Password: testPassword})
	if err == nil {
		t.Fatal("corrupt history must stop dashboard startup")
	}
}

func TestRestartClearsPersistedLiveConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	previous := time.Now().UTC().Add(-time.Minute)
	state := diskState{Version: 1, Nodes: []Node{{ID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
		VirtualIP: "10.253.240.5", Online: true, ForwardCarriers: 3, ReverseCarriers: 1,
		FirstSeen: previous, LastSeen: previous, ConnectedAt: &previous}}, Events: []Event{}}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	m := newTestMonitor(t, path)
	snapshot := m.Snapshot()
	if snapshot.Summary.Online != 0 || snapshot.Summary.ActiveCarriers != 0 || len(snapshot.Nodes) != 1 {
		t.Fatalf("restart retained stale live connections: %+v", snapshot)
	}
	node := snapshot.Nodes[0]
	if node.Online || node.ForwardCarriers != 0 || node.ReverseCarriers != 0 || node.DisconnectedAt == nil {
		t.Fatalf("persisted node must restart offline: %+v", node)
	}
	if !node.FirstSeen.Equal(previous) || !node.ConnectedAt.Equal(previous) {
		t.Fatalf("restart lost original node history: %+v", node)
	}
}

func TestSnapshotDoesNotShareMutableTimes(t *testing.T) {
	m := newTestMonitor(t, "")
	done := m.Connect("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", "node", "10.253.240.6", "192.0.2.6:9", "reverse")
	snapshot := m.Snapshot()
	original := *snapshot.Nodes[0].ConnectedAt
	*snapshot.Nodes[0].ConnectedAt = time.Time{}
	if got := m.Snapshot().Nodes[0].ConnectedAt; got == nil || !got.Equal(original) {
		t.Fatal("snapshot mutated live connection time")
	}
	done()
}

func TestEventTimeUsesUTC(t *testing.T) {
	m := newTestMonitor(t, "")
	m.Reject("", "192.0.2.2:1", "denied")
	if got := m.Snapshot().Events[0].Time.Location(); got != time.UTC {
		t.Fatalf("event time location=%v, want UTC", got)
	}
}
