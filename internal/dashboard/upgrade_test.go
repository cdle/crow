package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"crow/internal/updater"
)

func TestUpgradeEndpointValidatesBeforeScheduling(t *testing.T) {
	var receivedID, receivedVersion string
	var scheduleError error
	calls := 0
	m, err := New(Options{Password: testPassword, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), RequestUpgrade: func(ctx context.Context, id, version string) error {
		if ctx.Err() != nil {
			t.Error("scheduling context is already cancelled")
		}
		calls++
		receivedID, receivedVersion = id, version
		return scheduleError
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.Seed(sshNodeID, "node", "10.253.240.2")
	for _, test := range []struct {
		name, method, path, body, contentType, marker, origin, site string
		auth                                                        bool
		err                                                         error
		want                                                        int
		version                                                     string
	}{
		{name: "anonymous", body: `{}`, marker: "1", want: 401},
		{name: "missing marker", body: `{}`, auth: true, want: 403},
		{name: "cross origin", body: `{}`, auth: true, marker: "1", origin: "https://evil.example", want: 403},
		{name: "cross site", body: `{}`, auth: true, marker: "1", site: "cross-site", want: 403},
		{name: "preflight", method: "OPTIONS", body: `{}`, auth: true, marker: "1", want: 405},
		{name: "wrong type", body: `{}`, auth: true, marker: "1", contentType: "text/plain", want: 415},
		{name: "unknown node", path: "/api/nodes/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/upgrade", body: `{}`, auth: true, marker: "1", want: 404},
		{name: "invalid id", path: "/api/nodes/unknown/upgrade", body: `{}`, auth: true, marker: "1", want: 404},
		{name: "null", body: `null`, auth: true, marker: "1", want: 400},
		{name: "array", body: `[]`, auth: true, marker: "1", want: 400},
		{name: "unknown field", body: `{"url":"https://evil.example"}`, auth: true, marker: "1", want: 400},
		{name: "trailing object", body: `{}{}`, auth: true, marker: "1", want: 400},
		{name: "too large", body: strings.Repeat(" ", 4<<10) + `{}`, auth: true, marker: "1", want: 400},
		{name: "newline tag", body: `{"version":"v0.2.0\n"}`, auth: true, marker: "1", want: 400},
		{name: "oversize tag", body: `{"version":"` + strings.Repeat("v", 129) + `"}`, auth: true, marker: "1", want: 400},
		{name: "busy", body: `{"version":"v0.2.0"}`, auth: true, marker: "1", err: ErrUpgradeBusy, want: 409, version: "v0.2.0"},
		{name: "schedule failed", body: `{}`, auth: true, marker: "1", err: errors.New("无法解析请求的发布版本"), want: 400},
		{name: "latest", body: `{}`, auth: true, marker: "1", origin: "https://panel.example", site: "same-origin", want: 202},
		{name: "explicit version", body: `{"version":"v0.2.0-rc.1+build.4"}`, auth: true, marker: "1", want: 202, version: "v0.2.0-rc.1+build.4"},
	} {
		t.Run(test.name, func(t *testing.T) {
			method, path := test.method, test.path
			if method == "" {
				method = http.MethodPost
			}
			if path == "" {
				path = "/api/nodes/" + sshNodeID + "/upgrade"
			}
			req := httptest.NewRequest(method, "https://panel.example"+path, strings.NewReader(test.body))
			if test.auth {
				req.SetBasicAuth("admin", testPassword)
			}
			typeValue := test.contentType
			if typeValue == "" {
				typeValue = "application/json"
			}
			req.Header.Set("Content-Type", typeValue)
			req.Header.Set("X-Crow-Request", test.marker)
			req.Header.Set("Origin", test.origin)
			req.Header.Set("Sec-Fetch-Site", test.site)
			scheduleError = test.err
			before := calls
			recorder := httptest.NewRecorder()
			m.Handler().ServeHTTP(recorder, req)
			if recorder.Code != test.want {
				t.Fatalf("status=%d want=%d: %s", recorder.Code, test.want, recorder.Body.String())
			}
			if recorder.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatal("upgrade endpoint allows CORS")
			}
			shouldSchedule := test.want == 202 || test.want == 409 || test.name == "schedule failed"
			if shouldSchedule {
				if calls != before+1 || receivedID != sshNodeID || receivedVersion != test.version {
					t.Fatalf("incorrect callback: calls=%d id=%q version=%q", calls, receivedID, receivedVersion)
				}
			} else if calls != before {
				t.Fatal("invalid request reached scheduling callback")
			}
			if test.want == 202 {
				var result map[string]string
				if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil || result["status"] != "accepted" {
					t.Fatalf("accepted response=%s err=%v", recorder.Body.String(), err)
				}
			}
		})
	}
	// Reading status must never resolve a release or create a job.
	before := calls
	req := httptest.NewRequest(http.MethodGet, "https://panel.example/api/status", nil)
	req.SetBasicAuth("admin", testPassword)
	m.Handler().ServeHTTP(httptest.NewRecorder(), req)
	if calls != before {
		t.Fatal("GET status scheduled an upgrade")
	}
}

func TestUpgradeEndpointRequiresConfiguredScheduler(t *testing.T) {
	m := newTestMonitor(t, "")
	m.Seed(sshNodeID, "node", "10.253.240.2")
	req := httptest.NewRequest(http.MethodPost, "https://panel.example/api/nodes/"+sshNodeID+"/upgrade", strings.NewReader(`{}`))
	req.SetBasicAuth("admin", testPassword)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Crow-Request", "1")
	recorder := httptest.NewRecorder()
	m.Handler().ServeHTTP(recorder, req)
	if recorder.Code != 503 {
		t.Fatalf("unconfigured upgrade status=%d", recorder.Code)
	}
}

func TestUpgradeRuntimeAndDurableJobs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	m := newTestMonitor(t, path)
	m.Seed(sshNodeID, "node", "10.253.240.2")
	m.SetNodeRuntime("missing", "v9", "linux", "amd64", true)
	m.SetNodeRuntime(sshNodeID, "v0.1.0", "linux", "amd64", true)
	m.SetNodeRuntime(sshNodeID, "bad\nversion", "windows", "arm64", true)
	m.SetNodeRuntime(sshNodeID, "v2", strings.Repeat("x", 33), "arm64", true)
	if node := m.Snapshot().Nodes[0]; node.BuildVersion != "v0.1.0" || node.GOOS != "linux" || node.GOARCH != "amd64" || !node.UpgradeSupported {
		t.Fatalf("invalid runtime overwritten metadata: %+v", node)
	}
	job, err := m.BeginUpgrade(sshNodeID, "v0.2.0")
	if err != nil || job == "" {
		t.Fatalf("begin upgrade: job=%q err=%v", job, err)
	}
	if _, err := m.BeginUpgrade(sshNodeID, "v0.3.0"); !errors.Is(err, ErrUpgradeBusy) {
		t.Fatalf("in-flight job must reject another upgrade: %v", err)
	}
	command := updater.Command{ID: job, Version: "v0.2.0", URL: "https://github.com/cdle/crow/releases/download/v0.2.0/crow_v0.2.0_linux_amd64.tar.gz", SHA256: strings.Repeat("a", 64), GOOS: "linux", GOARCH: "amd64"}
	obsolete := command
	obsolete.ID = "obsolete"
	if err := m.QueueUpgrade(sshNodeID, obsolete); err == nil {
		t.Fatal("queue accepted an obsolete job")
	}
	if err := m.QueueUpgrade(sshNodeID, command); err != nil {
		t.Fatal(err)
	}
	returned := m.UpgradeCommand(sshNodeID)
	if returned == nil || returned.ID != job || returned.Version != "v0.2.0" {
		t.Fatalf("queued command missing: %+v", returned)
	}
	returned.SHA256 = "changed by caller"
	snapshot := m.Snapshot()
	snapshot.Nodes[0].Upgrade.Command.URL = "changed by snapshot caller"
	if actual := m.UpgradeCommand(sshNodeID); actual == nil || actual.SHA256 != command.SHA256 || actual.URL != command.URL {
		t.Fatalf("command shares mutable storage: %+v", actual)
	}
	if err := m.SetUpgradeResult(sshNodeID, updater.Result{ID: "obsolete", Status: "error", Error: "stale failure"}); err != nil {
		t.Fatal(err)
	}
	if node, _ := m.Node(sshNodeID); node.Upgrade.Status != "pending" || node.Upgrade.Error != "" {
		t.Fatalf("obsolete acknowledgement replaced active job: %+v", node.Upgrade)
	}
	if err := m.SetUpgradeResult(sshNodeID, updater.Result{ID: job, Status: "invented"}); err == nil {
		t.Fatal("unknown upgrade status accepted")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := newTestMonitor(t, path)
	if node := reopened.Snapshot().Nodes[0]; node.Online || node.UpgradeSupported || node.Upgrade.Status != "pending" || node.Upgrade.ID != job {
		t.Fatalf("restart lost job or retained live capability: %+v", node)
	}
	if actual := reopened.UpgradeCommand(sshNodeID); actual == nil || *actual != command {
		t.Fatalf("restart lost durable command: %+v", actual)
	}
	if err := reopened.SetUpgradeResult(sshNodeID, updater.Result{ID: job, Status: "downloading", Version: "v0.2.0"}); err != nil {
		t.Fatal(err)
	}
	if err := reopened.SetUpgradeResult(sshNodeID, updater.Result{ID: job, Status: "applied", Version: "v0.2.0"}); err != nil {
		t.Fatal(err)
	}
	completed, _ := reopened.Node(sshNodeID)
	if completed.Upgrade.Status != "applied" || completed.Upgrade.CompletedAt == nil || reopened.UpgradeCommand(sshNodeID) != nil {
		t.Fatalf("completed upgrade is not terminal: %+v", completed.Upgrade)
	}
	if err := reopened.SetUpgradeResult(sshNodeID, updater.Result{ID: job, Status: "downloading"}); err != nil {
		t.Fatal(err)
	}
	if node, _ := reopened.Node(sshNodeID); node.Upgrade.Status != "applied" {
		t.Fatal("late downloading acknowledgement reopened a completed upgrade")
	}
	newJob, err := reopened.BeginUpgrade(sshNodeID, "v0.3.0")
	if err != nil || newJob == job {
		t.Fatalf("terminal job could not be replaced: job=%q err=%v", newJob, err)
	}
	if err := reopened.SetUpgradeResult(sshNodeID, updater.Result{ID: job, Status: "rolled_back", Error: "obsolete rollback"}); err != nil {
		t.Fatal(err)
	}
	if node, _ := reopened.Node(sshNodeID); node.Upgrade.ID != newJob || node.Upgrade.Status != "resolving" {
		t.Fatal("old job rollback changed current job")
	}
}
