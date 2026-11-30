package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type tarEntry struct {
	name, link string
	kind       byte
	body       []byte
}

func releaseArchive(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	gzipWriter := gzip.NewWriter(&buffer)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, entry := range entries {
		if entry.kind == 0 {
			entry.kind = tar.TypeReg
		}
		header := &tar.Header{Name: entry.name, Typeflag: entry.kind, Mode: 0700, Size: int64(len(entry.body)), Linkname: entry.link}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func newTestManager(t *testing.T, handler http.Handler) (*Manager, string) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	directory := filepath.Join(t.TempDir(), "private-state")
	manager, err := New(directory, filepath.Join(t.TempDir(), "base-crow"), "v0.0.0")
	if err != nil {
		t.Fatal(err)
	}
	manager.client = server.Client()
	manager.origin = server.URL
	return manager, server.URL
}

func commandFor(version, origin string, archive []byte) Command {
	return Command{
		ID: "job-" + version, Version: version, SHA256: digest(archive), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		URL: fmt.Sprintf("%s/cdle/crow/releases/download/%s/crow-%s-%s.tar.gz", origin, version, runtime.GOOS, runtime.GOARCH),
	}
}

func TestPrepareActivateRestartAndRollback(t *testing.T) {
	oldBinary, newBinary := []byte("verified-old-release"), []byte("verified-new-release")
	oldArchive := releaseArchive(t, tarEntry{name: executableName(), body: oldBinary})
	newArchive := releaseArchive(t, tarEntry{name: executableName(), body: newBinary})
	manager, origin := newTestManager(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.Contains(request.URL.Path, "/v1.2.3/") {
			writer.Write(oldArchive)
		} else {
			writer.Write(newArchive)
		}
	}))
	if _, err := os.Stat(manager.stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("New created the lazy state directory")
	}
	base, err := manager.ActivePath()
	if err != nil || base != manager.base {
		t.Fatalf("initial selection = %q, %v", base, err)
	}
	old, err := manager.Prepare(context.Background(), commandFor("v1.2.3", origin, oldArchive))
	if err != nil || old.Status != "prepared" {
		t.Fatalf("Prepare: %+v, %v", old, err)
	}
	if actual, err := os.ReadFile(old.Path); err != nil || !bytes.Equal(actual, oldBinary) {
		t.Fatalf("prepared executable = %q, %v", actual, err)
	}
	if active, _ := manager.ActivePath(); active != base {
		t.Fatal("Prepare selected a candidate before activation")
	}
	if err := manager.Activate(old); err != nil {
		t.Fatal(err)
	}
	active, err := manager.ActivePath()
	if err != nil || active != old.Path {
		t.Fatalf("active selection = %q, %v", active, err)
	}
	new, err := manager.Prepare(context.Background(), commandFor("v1.2.4", origin, newArchive))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Activate(new); err != nil {
		t.Fatal(err)
	}
	// A separate manager sees the committed manifest after a process restart.
	restarted, err := New(manager.stateDir, manager.base, "v1.2.4")
	if err != nil {
		t.Fatal(err)
	}
	if active, err := restarted.ActivePath(); err != nil || active != new.Path {
		t.Fatalf("restarted selection = %q, %v", active, err)
	}
	if err := restarted.Rollback(); err != nil {
		t.Fatal(err)
	}
	if active, err := restarted.ActivePath(); err != nil || active != old.Path {
		t.Fatalf("rollback selection = %q, %v", active, err)
	}
	// Once rollback restores the previous release, a second rollback restores
	// the immutable base. No candidate binary is overwritten or deleted.
	if err := restarted.Rollback(); err != nil {
		t.Fatal(err)
	}
	if active, err := restarted.ActivePath(); err != nil || active != base {
		t.Fatalf("base rollback selection = %q, %v", active, err)
	}
	if _, err := os.Stat(new.Path); err != nil {
		t.Fatal("rollback removed the staged binary")
	}
	if runtime.GOOS != "windows" {
		for path, permissions := range map[string]os.FileMode{
			filepath.Join(manager.stateDir, "updates"): 0700,
			old.Path: 0700,
			filepath.Join(manager.stateDir, "updates", "active.json"): 0600,
		} {
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != permissions {
				t.Fatalf("permissions %s: %v, %v", path, info, err)
			}
		}
	}
}

func TestPrepareIsIdempotentAndDetectsTampering(t *testing.T) {
	archive := releaseArchive(t, tarEntry{name: executableName(), body: []byte("immutable-candidate")})
	manager, origin := newTestManager(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.Write(archive) }))
	command := commandFor("v2.0.0", origin, archive)
	first, err := manager.Prepare(context.Background(), command)
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.Prepare(context.Background(), command)
	if err != nil || first.Path != second.Path {
		t.Fatalf("repeated Prepare differs: %v, %v", second, err)
	}
	if err := os.WriteFile(first.Path, []byte("corrupt"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := manager.Activate(second); err == nil {
		t.Fatal("tampered candidate was activated")
	}
	if _, err := manager.Prepare(context.Background(), command); err == nil {
		t.Fatal("tampered candidate was silently replaced")
	}
	if selected, err := manager.ActivePath(); err != nil || selected != manager.base {
		t.Fatal("failed activation changed the active version")
	}
}

func TestCorruptDownloadCannotChangeActiveVersion(t *testing.T) {
	archive := releaseArchive(t, tarEntry{name: executableName(), body: []byte("valid-binary")})
	manager, origin := newTestManager(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.Write(archive) }))
	command := commandFor("v1.0.0", origin, archive)
	command.SHA256 = strings.Repeat("0", 64)
	result, err := manager.Prepare(context.Background(), command)
	if err == nil || result.Status != "failed" || result.Error == "" || result.Path != "" {
		t.Fatalf("bad digest accepted: %+v, %v", result, err)
	}
	assertNoStages(t, manager)
	if _, err := os.Stat(filepath.Join(manager.stateDir, "updates", "active.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("bad download changed the selection manifest")
	}
}

func assertNoStages(t *testing.T, manager *Manager) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(manager.stateDir, "updates"))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".stage-") || strings.HasPrefix(entry.Name(), ".active-") {
			t.Fatalf("partial update transaction remains: %s", entry.Name())
		}
	}
}

func TestRejectUnsafeArchiveContent(t *testing.T) {
	for name, entries := range map[string][]tarEntry{
		"traversal":    {{name: "../crow", body: []byte("bad")}},
		"absolute":     {{name: "/crow", body: []byte("bad")}},
		"subdirectory": {{name: "release/crow", body: []byte("bad")}},
		"symlink":      {{name: executableName(), kind: tar.TypeSymlink, link: "/bin/sh"}},
		"hardlink":     {{name: executableName(), kind: tar.TypeLink, link: "/bin/sh"}},
		"directory":    {{name: executableName(), kind: tar.TypeDir}},
		"extra":        {{name: executableName(), body: []byte("valid")}, {name: "surprise", body: []byte("bad")}},
		"duplicate":    {{name: executableName(), body: []byte("valid")}, {name: executableName(), body: []byte("bad")}},
		"empty":        {{name: executableName()}},
	} {
		t.Run(name, func(t *testing.T) {
			archive := releaseArchive(t, entries...)
			manager, origin := newTestManager(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.Write(archive) }))
			if _, err := manager.Prepare(context.Background(), commandFor("v1.0.0", origin, archive)); err == nil {
				t.Fatal("unsafe archive accepted")
			}
			assertNoStages(t, manager)
		})
	}
}

func TestRejectMalformedCompressedArchive(t *testing.T) {
	valid := releaseArchive(t, tarEntry{name: executableName(), body: []byte("candidate")})
	corruptGzip := append([]byte(nil), valid...)
	corruptGzip[len(corruptGzip)-8] ^= 1
	appended := append(append([]byte(nil), valid...), valid...)
	for _, archive := range [][]byte{[]byte("not-gzip"), valid[:len(valid)/2], corruptGzip, appended} {
		manager, origin := newTestManager(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.Write(archive) }))
		if _, err := manager.Prepare(context.Background(), commandFor("v1.0.0", origin, archive)); err == nil {
			t.Fatal("malformed compressed archive was accepted")
		}
		assertNoStages(t, manager)
	}
}

func TestDownloadOversizeAndExpandedBomb(t *testing.T) {
	t.Run("content-length", func(t *testing.T) {
		manager, origin := newTestManager(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Content-Length", fmt.Sprint(maxArchiveBytes+1))
			writer.WriteHeader(http.StatusOK)
		}))
		if _, err := manager.Prepare(context.Background(), commandFor("v1.0.0", origin, nil)); err == nil {
			t.Fatal("oversized content length was accepted")
		}
		assertNoStages(t, manager)
	})
	t.Run("expanded", func(t *testing.T) {
		var buffer bytes.Buffer
		gz := gzip.NewWriter(&buffer)
		tarWriter := tar.NewWriter(gz)
		if err := tarWriter.WriteHeader(&tar.Header{Name: executableName(), Typeflag: tar.TypeReg, Size: maxExpandedBytes + 1, Mode: 0700}); err != nil {
			t.Fatal(err)
		}
		// A valid gzip stream containing only the overlarge declared tar header
		// is enough: reject it before trying to fill a giant destination file.
		gz.Close()
		archive := buffer.Bytes()
		manager, origin := newTestManager(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.Write(archive) }))
		if _, err := manager.Prepare(context.Background(), commandFor("v1.0.0", origin, archive)); err == nil {
			t.Fatal("oversized expanded binary was accepted")
		}
		assertNoStages(t, manager)
	})
}

func TestConcurrentPrepareAndCancellation(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	manager, origin := newTestManager(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		once.Do(func() { close(entered) })
		select {
		case <-request.Context().Done():
		case <-release:
		}
	}))
	defer close(release)
	command := commandFor("v1.0.0", origin, nil)
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() { _, err := manager.Prepare(ctx, command); finished <- err }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("download did not start")
	}
	if _, err := manager.Prepare(context.Background(), command); !errors.Is(err, ErrBusy) {
		t.Fatalf("concurrent Prepare = %v", err)
	}
	if err := manager.Activate(Result{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("concurrent Activate = %v", err)
	}
	if err := manager.Rollback(); !errors.Is(err, ErrBusy) {
		t.Fatalf("concurrent Rollback = %v", err)
	}
	cancel()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("cancelled download succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation did not stop download")
	}
	assertNoStages(t, manager)
	// Failed/cancelled preparation must release the exclusive operation lock.
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	if _, err := manager.Prepare(cancelled, command); !errors.Is(err, context.Canceled) {
		t.Fatalf("Prepare after cancellation = %v", err)
	}
}

func TestValidateReleaseURLsAndPlatform(t *testing.T) {
	valid := commandFor("v1.2.3", "https://github.com", nil)
	if err := validateCommand(valid, runtime.GOOS, runtime.GOARCH, ""); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Command){
		func(c *Command) { c.URL = strings.Replace(c.URL, "https:", "http:", 1) },
		func(c *Command) { c.URL = strings.Replace(c.URL, "github.com", "github.com.evil.test", 1) },
		func(c *Command) { c.URL = strings.Replace(c.URL, "github.com", "github.com:443", 1) },
		func(c *Command) { c.URL = strings.Replace(c.URL, "github.com", "user:secret@github.com", 1) },
		func(c *Command) { c.URL = strings.Replace(c.URL, "/cdle/crow/", "/attacker/crow/", 1) },
		func(c *Command) { c.URL = strings.Replace(c.URL, "/v1.2.3/", "/v1.2.4/", 1) },
		func(c *Command) { c.URL += "?token=secret" },
		func(c *Command) { c.URL += "#fragment" },
		func(c *Command) { c.URL = strings.Replace(c.URL, "/crow/releases", "/crow/%2e%2e/releases", 1) },
		func(c *Command) { c.GOOS = "wrong" },
		func(c *Command) { c.GOARCH = "wrong" },
		func(c *Command) { c.SHA256 = "short" },
		func(c *Command) { c.ID = "" },
		func(c *Command) { c.Version = "../../v1.2.3" },
	} {
		invalid := valid
		mutate(&invalid)
		if err := validateCommand(invalid, runtime.GOOS, runtime.GOARCH, ""); err == nil {
			t.Fatalf("invalid command accepted: %+v", invalid)
		}
	}
}

func TestRedirectAllowlist(t *testing.T) {
	for _, test := range []struct {
		address string
		valid   bool
	}{
		{"https://objects.githubusercontent.com/asset?signature=test", true},
		{"https://release-assets.githubusercontent.com/asset?signature=test", true},
		{"http://release-assets.githubusercontent.com/asset", false},
		{"https://release-assets.githubusercontent.com.evil.test/asset", false},
		{"https://release-assets.githubusercontent.com:443/asset", false},
		{"https://user:pass@objects.githubusercontent.com/asset", false},
		{"https://github.com/attacker/crow/releases/download/v1.0.0/crow.tar.gz", false},
		{"https://127.0.0.1/asset", false},
	} {
		parsed, err := url.Parse(test.address)
		if err != nil {
			t.Fatal(err)
		}
		err = checkReleaseRedirect(&http.Request{URL: parsed}, []*http.Request{{}})
		if (err == nil) != test.valid {
			t.Fatalf("redirect %s: %v", test.address, err)
		}
	}
}

func TestManifestCorruptionAndTampering(t *testing.T) {
	manager, err := New(t.TempDir(), "/original/crow", "v0.0.0")
	if err != nil {
		t.Fatal(err)
	}
	updates := filepath.Join(manager.stateDir, "updates")
	if err := os.MkdirAll(updates, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(updates, "active.json")
	for _, raw := range []string{
		`{"version":1,"version":1,"active":{},"previous":{}}`,
		`{"version":1,"active":{"version":"../../bad"},"previous":{}}`,
		`{"version":2,"active":{},"previous":{}}`,
		`{"version":1,"active":{},"previous":{},"extra":true}`,
		`{"version":1,"active":{},"previous":{}} {}`,
	} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := manager.ActivePath(); err == nil {
			t.Fatalf("corrupt manifest accepted: %s", raw)
		}
		if _, err := New(manager.stateDir, manager.base, "v0.0.0"); err == nil {
			t.Fatal("New accepted corrupt existing manifest")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "metadata.json")
		if err := os.WriteFile(outside, []byte(`{"version":1,"active":{},"previous":{}}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, path); err != nil {
			t.Fatal(err)
		}
		if _, err := manager.ActivePath(); err == nil {
			t.Fatal("symlinked selection accepted")
		}
	}
}

func TestActivateRequiresLocalPreparation(t *testing.T) {
	manager, err := New(t.TempDir(), "/original/crow", "v0.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Activate(Result{ID: "forged", Status: "prepared", Version: "v1.0.0", Path: "/tmp/anything"}); err == nil {
		t.Fatal("forged preparation proof was accepted")
	}
}

func TestActiveBinaryMustMatchRecordedDigest(t *testing.T) {
	archive := releaseArchive(t, tarEntry{name: executableName(), body: []byte("verified-release")})
	manager, origin := newTestManager(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.Write(archive) }))
	result, err := manager.Prepare(context.Background(), commandFor("v1.0.0", origin, archive))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Activate(result); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(result.Path, []byte("modified"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ActivePath(); err == nil {
		t.Fatal("modified active executable was selected")
	}
	if err := manager.Rollback(); err != nil {
		t.Fatal("rollback to base must work even when active executable was modified:", err)
	}
	if active, err := manager.ActivePath(); err != nil || active != manager.base {
		t.Fatalf("base rollback = %q, %v", active, err)
	}
}

func TestManifestContainsNoDownloadedURL(t *testing.T) {
	value := manifest{Version: 1, Active: selection{Version: "v1.0.0", ArchiveSHA256: strings.Repeat("a", 64), BinarySHA256: strings.Repeat("b", 64)}}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "http") {
		t.Fatal("manifest contains network source")
	}
}

// Ensure malicious tar content is rejected before any path other than the
// updater's private candidate executable could be opened by extraction.
func TestExtractionNeverCreatesArchivePaths(t *testing.T) {
	directory := t.TempDir()
	archive := filepath.Join(directory, "archive")
	if err := os.WriteFile(archive, releaseArchive(t, tarEntry{name: "../../outside", body: []byte("escape")}), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := extractExecutable(context.Background(), archive, filepath.Join(directory, executableName())); err == nil {
		t.Fatal("traversal accepted")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 {
		t.Fatalf("unexpected extraction files: %v, %v", entries, err)
	}
}

var _ io.Reader = contextReader{}
