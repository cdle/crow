// Package updater verifies and stages Crow GitHub release archives. It never
// replaces the running executable or executes a downloaded candidate.
package updater

import (
	"archive/tar"
	"bufio"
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
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"crow/internal/releasehttp"
)

const (
	maxArchiveBytes  = 64 << 20
	maxExpandedBytes = 128 << 20
	maxManifestBytes = 64 << 10
	downloadTimeout  = 5 * time.Minute
)

var (
	ErrBusy       = errors.New("an update operation is already in progress")
	tagPattern    = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)
	digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Command struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	GOOS    string `json:"goos"`
	GOARCH  string `json:"goarch"`
}

type Result struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Version string `json:"version"`
	Error   string `json:"error,omitempty"`
	Path    string `json:"-"`
}

type selection struct {
	Version       string `json:"version,omitempty"`
	ArchiveSHA256 string `json:"archive_sha256,omitempty"`
	BinarySHA256  string `json:"binary_sha256,omitempty"`
}

type manifest struct {
	Version  int       `json:"version"`
	Active   selection `json:"active"`
	Previous selection `json:"previous"`
}

type Manager struct {
	stateDir string
	base     string
	current  string
	mu       sync.Mutex
	busy     bool
	client   *http.Client
	origin   string // Set only by package tests to a private httptest origin.
	prepared map[string]selection
}

// New validates existing metadata without creating files. The caller supplies
// a private state directory and the stable original executable for rollback.
func New(stateDir, baseExecutable, currentVersion string) (*Manager, error) {
	if stateDir == "" || baseExecutable == "" {
		return nil, errors.New("update state directory and base executable are required")
	}
	base, err := filepath.Abs(baseExecutable)
	if err != nil {
		return nil, err
	}
	stateDir, err = filepath.Abs(stateDir)
	if err != nil {
		return nil, err
	}
	stateDir, err = resolvePath(stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve update state directory: %w", err)
	}
	manager := &Manager{
		stateDir: stateDir, base: base, current: currentVersion,
		client:   &http.Client{Transport: releasehttp.Transport(), Timeout: downloadTimeout, CheckRedirect: checkReleaseRedirect},
		prepared: make(map[string]selection),
	}
	if _, err := manager.readManifest(); err != nil {
		return nil, err
	}
	return manager, nil
}

// resolvePath follows legitimate OS aliases while preserving a missing suffix.
// It creates nothing, so New remains lazy.
func resolvePath(path string) (string, error) {
	var suffix []string
	for {
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil {
			for index := len(suffix) - 1; index >= 0; index-- {
				resolved = filepath.Join(resolved, suffix[index])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return "", err
		}
		suffix = append(suffix, filepath.Base(path))
		path = parent
	}
}

func checkReleaseRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many GitHub asset redirects")
	}
	if request.URL.Scheme != "https" || request.URL.User != nil || request.URL.Fragment != "" || request.URL.Port() != "" {
		return errors.New("release redirected to an invalid HTTPS URL")
	}
	switch request.URL.Host {
	case "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return nil // GitHub signs these download URLs using query parameters.
	default:
		return errors.New("release redirected outside the GitHub asset hosts")
	}
}

func (m *Manager) lock() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.busy {
		return ErrBusy
	}
	m.busy = true
	return nil
}

func (m *Manager) unlock() {
	m.mu.Lock()
	m.busy = false
	m.mu.Unlock()
}

// Prepare downloads, verifies, and atomically stages one executable. The caller
// must smokecheck Result.Path before Activate. Cancellation leaves no partial
// candidate or selection change. Repeating Prepare is safe after a restart.
func (m *Manager) Prepare(ctx context.Context, command Command) (result Result, err error) {
	result = Result{ID: command.ID, Version: command.Version, Status: "failed"}
	defer func() {
		if err != nil {
			result.Error = err.Error()
		}
	}()
	if err = m.lock(); err != nil {
		return result, err
	}
	defer m.unlock()
	command.SHA256 = strings.ToLower(command.SHA256)
	if err = validateCommand(command, runtime.GOOS, runtime.GOARCH, m.origin); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if command.Version == m.current {
		return result, errors.New("requested version is already running")
	}
	root := filepath.Join(m.stateDir, "updates")
	if info, statErr := os.Lstat(m.stateDir); statErr == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return result, errors.New("update state path is not a real directory")
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return result, statErr
	}
	if err = ensurePrivateDir(root); err != nil {
		return result, err
	}
	temporary, err := os.MkdirTemp(root, ".stage-*")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(temporary)
	archivePath := filepath.Join(temporary, "archive.tar.gz")
	if err = m.download(ctx, command, archivePath); err != nil {
		return result, err
	}
	binaryPath := filepath.Join(temporary, executableName())
	binaryDigest, err := extractExecutable(ctx, archivePath, binaryPath)
	if err != nil {
		return result, err
	}
	if err = os.Remove(archivePath); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	candidate := selection{Version: command.Version, ArchiveSHA256: command.SHA256, BinarySHA256: binaryDigest}
	destination := filepath.Join(root, selectionDir(candidate))
	if _, err := os.Lstat(destination); err == nil {
		// Never overwrite a previously prepared or active executable.
		if _, err = m.selectionPath(candidate); err != nil {
			return result, fmt.Errorf("existing candidate failed integrity verification: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, err
	} else {
		if err = syncDir(temporary); err != nil {
			return result, err
		}
		if err = os.Rename(temporary, destination); err != nil {
			return result, fmt.Errorf("commit staged executable: %w", err)
		}
		if err = syncDir(root); err != nil {
			return result, err
		}
	}
	result.Status, result.Path = "prepared", filepath.Join(destination, executableName())
	m.mu.Lock()
	// Keep only the latest successful candidate proof, bounding memory even if
	// the caller prepares multiple releases without selecting any.
	m.prepared = map[string]selection{preparedKey(result): candidate}
	m.mu.Unlock()
	return result, nil
}

func preparedKey(result Result) string { return result.ID + "\x00" + result.Path }

func validateCommand(command Command, goos, goarch, testOrigin string) error {
	if command.ID == "" || len(command.ID) > 128 || strings.ContainsAny(command.ID, "\r\n\x00") {
		return errors.New("invalid update command id")
	}
	if !tagPattern.MatchString(command.Version) || len(command.Version) > 128 {
		return errors.New("release version must be a valid v-prefixed semantic version")
	}
	if command.GOOS != goos || command.GOARCH != goarch {
		return fmt.Errorf("release platform %s/%s does not match this client %s/%s", command.GOOS, command.GOARCH, goos, goarch)
	}
	if !digestPattern.MatchString(strings.ToLower(command.SHA256)) {
		return errors.New("release SHA256 must contain 64 hexadecimal characters")
	}
	parsed, err := url.Parse(command.URL)
	if err != nil || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
		return errors.New("release URL must be a plain GitHub asset URL")
	}
	if testOrigin != "" {
		origin, err := url.Parse(testOrigin)
		if err != nil || parsed.Scheme != "http" || parsed.Host != origin.Host {
			return errors.New("test release URL has an unexpected origin")
		}
	} else if parsed.Scheme != "https" || parsed.Host != "github.com" {
		return errors.New("release URL must use HTTPS github.com")
	}
	asset := fmt.Sprintf("crow-%s-%s.tar.gz", goos, goarch)
	wantPath := "/cdle/crow/releases/download/" + command.Version + "/" + asset
	if parsed.EscapedPath() != wantPath {
		return errors.New("release URL does not match the requested Crow version and platform")
	}
	return nil
}

func (m *Manager) download(ctx context.Context, command Command, path string) error {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, command.URL, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := m.client.Do(request)
	if err != nil {
		return fmt.Errorf("download release archive: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("download release archive: HTTP %d", response.StatusCode)
	}
	if response.ContentLength > maxArchiveBytes {
		return errors.New("release archive exceeds 64 MiB")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	length, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(response.Body, maxArchiveBytes+1))
	if err != nil {
		return fmt.Errorf("read release archive: %w", err)
	}
	if length > maxArchiveBytes {
		return errors.New("release archive exceeds 64 MiB")
	}
	if hex.EncodeToString(hash.Sum(nil)) != command.SHA256 {
		return errors.New("release archive SHA256 mismatch")
	}
	return file.Close()
}

func executableName() string {
	if runtime.GOOS == "windows" {
		return "crow.exe"
	}
	return "crow"
}

type contextReader struct {
	ctx context.Context
	io.Reader
}

func (reader contextReader) Read(buffer []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.Reader.Read(buffer)
}

func extractExecutable(ctx context.Context, archivePath, binaryPath string) (string, error) {
	archive, err := os.Open(archivePath)
	if err != nil {
		return "", err
	}
	defer archive.Close()
	compressed := bufio.NewReader(contextReader{ctx, archive})
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return "", fmt.Errorf("open release archive: %w", err)
	}
	defer gz.Close()
	gz.Multistream(false)
	limited := &io.LimitedReader{R: contextReader{ctx, gz}, N: maxExpandedBytes + 1}
	reader := tar.NewReader(limited)
	header, err := reader.Next()
	if err != nil {
		return "", fmt.Errorf("read release archive entry: %w", err)
	}
	if header.Name != executableName() || header.Typeflag != tar.TypeReg || header.Linkname != "" || header.Size < 1 || header.Size > maxExpandedBytes {
		return "", errors.New("release archive must contain exactly one root-level Crow executable")
	}
	file, err := os.OpenFile(binaryPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	length, err := io.Copy(io.MultiWriter(file, hash), reader)
	if err != nil || length != header.Size {
		return "", errors.New("release executable is truncated or unreadable")
	}
	if _, err := reader.Next(); !errors.Is(err, io.EOF) {
		return "", errors.New("release archive contains unexpected additional entries")
	}
	// Finish the gzip stream to validate its checksum and reject appended
	// non-padding tar data or concatenated gzip archives hidden after tar EOF.
	var trailing [32 << 10]byte
	for {
		n, err := limited.Read(trailing[:])
		if !allZero(trailing[:n]) {
			return "", errors.New("release archive has unexpected trailing data")
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return "", fmt.Errorf("validate release archive trailer: %w", err)
			}
			break
		}
	}
	if limited.N <= 0 {
		return "", errors.New("decompressed release archive exceeds 128 MiB")
	}
	if _, err := compressed.Peek(1); !errors.Is(err, io.EOF) {
		return "", errors.New("release archive contains an appended compressed stream")
	}
	if err := file.Sync(); err != nil {
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func allZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

func ensurePrivateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return fmt.Errorf("create update directory: %w", err)
	}
	if err := checkDirectory(path); err != nil {
		return err
	}
	return os.Chmod(path, 0700)
}

func checkDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("update path is not a real directory: %s", path)
	}
	return nil
}

func hashFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxExpandedBytes {
		return "", errors.New("candidate executable is not a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, maxExpandedBytes+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func emptySelection(value selection) bool { return value == (selection{}) }

func selectionDir(value selection) string { return value.Version + "-" + value.ArchiveSHA256 }

func validSelection(value selection) bool {
	return emptySelection(value) || tagPattern.MatchString(value.Version) && len(value.Version) <= 128 &&
		digestPattern.MatchString(value.ArchiveSHA256) && digestPattern.MatchString(value.BinarySHA256)
}

func (m *Manager) readManifest() (manifest, error) {
	var value manifest
	root := filepath.Join(m.stateDir, "updates")
	if err := checkDirectory(root); errors.Is(err, os.ErrNotExist) {
		return value, nil
	} else if err != nil {
		return value, err
	}
	path := filepath.Join(root, "active.json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return value, nil
	}
	if err != nil {
		return value, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxManifestBytes {
		return value, errors.New("update manifest is not a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return value, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxManifestBytes+1))
	if err != nil {
		return value, err
	}
	if len(raw) > maxManifestBytes {
		return value, errors.New("update manifest is too large")
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return value, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, fmt.Errorf("decode update manifest: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return value, errors.New("update manifest must contain one JSON object")
	}
	if value.Version != 1 || !validSelection(value.Active) || !validSelection(value.Previous) {
		return value, errors.New("invalid update manifest version or selection")
	}
	return value, nil
}

func rejectDuplicateKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var parse func() error
	parse = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			keys := make(map[string]bool)
			for decoder.More() {
				token, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := token.(string)
				if !ok || keys[key] {
					return errors.New("duplicate key in update manifest")
				}
				keys[key] = true
				if err := parse(); err != nil {
					return err
				}
			}
		case '[':
			for decoder.More() {
				if err := parse(); err != nil {
					return err
				}
			}
		default:
			return errors.New("invalid update manifest JSON")
		}
		_, err = decoder.Token()
		return err
	}
	return parse()
}

// ActivePath verifies the selected executable every time before returning it.
// When no update is selected, it returns the original executable.
func (m *Manager) ActivePath() (string, error) {
	value, err := m.readManifest()
	if err != nil {
		return "", err
	}
	if emptySelection(value.Active) {
		return m.base, nil
	}
	return m.selectionPath(value.Active)
}

func (m *Manager) selectionPath(value selection) (string, error) {
	if !validSelection(value) || emptySelection(value) {
		return "", errors.New("invalid update manifest selection")
	}
	directory := filepath.Join(m.stateDir, "updates", selectionDir(value))
	if err := checkDirectory(filepath.Dir(directory)); err != nil {
		return "", err
	}
	if err := checkDirectory(directory); err != nil {
		return "", err
	}
	path := filepath.Join(directory, executableName())
	actual, err := hashFile(path)
	if err != nil || actual != value.BinarySHA256 {
		return "", errors.New("selected update executable failed integrity verification")
	}
	return path, nil
}

// Activate commits a successful result from this manager. The caller is
// responsible for stopping/restarting the client after acknowledging B.
func (m *Manager) Activate(prepared Result) error {
	if err := m.lock(); err != nil {
		return err
	}
	defer m.unlock()
	if prepared.Status != "prepared" || prepared.Path == "" {
		return errors.New("only a prepared update can be activated")
	}
	m.mu.Lock()
	candidate, ok := m.prepared[preparedKey(prepared)]
	m.mu.Unlock()
	if !ok || candidate.Version != prepared.Version {
		return errors.New("update was not prepared by this manager")
	}
	if _, err := m.selectionPath(candidate); err != nil {
		return err
	}
	current, err := m.readManifest()
	if err != nil {
		return err
	}
	if !emptySelection(current.Active) {
		if _, err := m.selectionPath(current.Active); err != nil {
			return fmt.Errorf("current update is invalid; refusing activation: %w", err)
		}
	}
	if current.Active == candidate {
		return nil // Preserve the previous rollback target on repeated activation.
	}
	if err := m.writeManifest(manifest{Version: 1, Active: candidate, Previous: current.Active}); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.prepared, preparedKey(prepared))
	m.mu.Unlock()
	return nil
}

// Rollback selects the previous verified release or the original executable.
// It keeps candidate files so the caller can inspect or retry them later.
func (m *Manager) Rollback() error {
	if err := m.lock(); err != nil {
		return err
	}
	defer m.unlock()
	current, err := m.readManifest()
	if err != nil {
		return err
	}
	if emptySelection(current.Active) {
		return errors.New("no active update can be rolled back")
	}
	if !emptySelection(current.Previous) {
		if _, err := m.selectionPath(current.Previous); err != nil {
			return fmt.Errorf("previous update is invalid: %w", err)
		}
	}
	current.Active, current.Previous = current.Previous, selection{}
	return m.writeManifest(current)
}

func (m *Manager) writeManifest(value manifest) error {
	directory := filepath.Join(m.stateDir, "updates")
	if err := ensurePrivateDir(directory); err != nil {
		return err
	}
	path := filepath.Join(directory, "active.json")
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errors.New("update manifest is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".active-*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	defer file.Close()
	if err := file.Chmod(0600); err != nil {
		return err
	}
	if _, err := file.Write(append(raw, '\n')); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := replaceFile(name, path); err != nil {
		return err
	}
	return syncDir(directory)
}
