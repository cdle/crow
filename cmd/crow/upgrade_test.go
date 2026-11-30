package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"crow/internal/dashboard"
	"golang.org/x/crypto/ssh"
)

// TestMain allows the ordinary CLI, launcher and downloaded worker to run in
// separate real processes. Only this test executable has HTTP fixture routing
// and a deliberately broken candidate; the shipped CLI has neither hook.
func TestMain(m *testing.M) {
	if origin := os.Getenv("CROW_TEST_RELEASE_ORIGIN"); origin != "" {
		version = "v0.1.0"
		executable, _ := os.Executable()
		for _, candidate := range []string{"v0.2.0", "v0.3.0", "v0.4.0"} {
			if strings.HasPrefix(filepath.Base(filepath.Dir(executable)), candidate+"-") {
				version = candidate
			}
		}
		if version == "v0.3.0" && len(os.Args) > 1 && os.Args[1] == "worker" {
			os.Exit(23)
		}
		http.DefaultTransport = fixtureTransport{origin: origin, base: http.DefaultTransport}
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type fixtureTransport struct {
	origin string
	base   http.RoundTripper
}

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "github.com" && r.URL.Host != "api.github.com" {
		return f.base.RoundTrip(r)
	}
	copy := r.Clone(r.Context())
	u := *r.URL
	origin, err := url.Parse(f.origin)
	if err != nil {
		return nil, err
	}
	u.Scheme, u.Host = origin.Scheme, origin.Host
	copy.URL = &u
	copy.Host = origin.Host
	return f.base.RoundTrip(copy)
}

func TestCLIUpgradeAndRollbackPreserveIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process signal and embedded SSH integration runs on Unix")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	var packed bytes.Buffer
	gz := gzip.NewWriter(&packed)
	tarWriter := tar.NewWriter(gz)
	if err := tarWriter.WriteHeader(&tar.Header{Name: "crow", Typeflag: tar.TypeReg, Mode: 0700, Size: int64(len(binary))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tarWriter.Write(binary); err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	binary = nil
	digest := sha256.Sum256(packed.Bytes())
	archiveSHA := hex.EncodeToString(digest[:])
	assetName := fmt.Sprintf("crow-%s-%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tag := "v0.2.0"
		for _, value := range []string{"v0.2.0", "v0.3.0", "v0.4.0"} {
			if strings.Contains(r.URL.Path, "/"+value+"/") || strings.HasSuffix(r.URL.Path, "/"+value) {
				tag = value
			}
		}
		sum := archiveSHA
		if tag == "v0.4.0" {
			sum = strings.Repeat("0", 64)
		}
		prefix := "https://github.com/cdle/crow/releases/download/" + tag + "/"
		switch {
		case strings.HasPrefix(r.URL.Path, "/repos/cdle/crow/releases/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": tag, "draft": false, "prerelease": false, "assets": []map[string]string{
				{"name": assetName, "browser_download_url": prefix + assetName, "digest": "sha256:" + sum},
				{"name": "SHA256SUMS", "browser_download_url": prefix + "SHA256SUMS"},
			}})
		case strings.HasSuffix(r.URL.Path, "/SHA256SUMS"):
			_, _ = fmt.Fprintf(w, "%s  %s\n", sum, assetName)
		case strings.HasSuffix(r.URL.Path, "/"+assetName):
			_, _ = w.Write(packed.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	defer fixture.Close()
	dir := t.TempDir()
	writeJSON := func(name string, value any) string {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	freeAddress := func() string {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := listener.Addr().String()
		listener.Close()
		return address
	}
	serverAddr, panelAddr, socksAddr := freeAddress(), freeAddress(), freeAddress()
	password := "cli-upgrade-test-password"
	credential := filepath.Join(dir, "credential")
	if err := os.WriteFile(credential, []byte(password), 0600); err != nil {
		t.Fatal(err)
	}
	tlsConfig := map[string]bool{"insecure_plaintext": true}
	serverConfig := writeJSON("server.json", map[string]any{
		"mode": "server", "listen": serverAddr, "join_key": "cli-test-enrollment-key", "state_file": "leases.json", "tls": tlsConfig,
		"dashboard": map[string]string{"listen": panelAddr, "credential_file": credential, "state_file": "history.json"},
	})
	clientConfig := writeJSON("client.json", map[string]any{
		"mode": "client", "server": serverAddr, "join_key": "cli-test-enrollment-key", "state_file": "identity.json", "socks_listen": socksAddr, "tls": tlsConfig,
	})
	start := func(name, config string) func() {
		t.Helper()
		log, err := os.Create(filepath.Join(dir, name+".log"))
		if err != nil {
			t.Fatal(err)
		}
		command := exec.Command(executable, "run", "-config", config)
		command.Env = append(os.Environ(), "CROW_TEST_RELEASE_ORIGIN="+fixture.URL)
		command.Stdout, command.Stderr = log, log
		if err := command.Start(); err != nil {
			log.Close()
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- command.Wait() }()
		stopped := false
		stop := func() {
			if stopped {
				return
			}
			stopped = true
			_ = command.Process.Signal(os.Interrupt)
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("%s shutdown: %v", name, err)
				}
			case <-time.After(8 * time.Second):
				_ = command.Process.Kill()
				<-done
				t.Errorf("%s did not stop its worker", name)
			}
			log.Close()
		}
		t.Cleanup(func() {
			stop()
			if t.Failed() {
				data, _ := os.ReadFile(filepath.Join(dir, name+".log"))
				t.Logf("%s log:\n%s", name, data)
			}
		})
		return stop
	}
	start("server", serverConfig)
	client := &http.Client{Timeout: 2 * time.Second}
	request := func(method, path, body string) (int, []byte, error) {
		r, err := http.NewRequest(method, "http://"+panelAddr+path, strings.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		r.SetBasicAuth("admin", password)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Crow-Request", "1")
		response, err := client.Do(r)
		if err != nil {
			return 0, nil, err
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		return response.StatusCode, data, err
	}
	waitNode := func(check func(dashboard.Node) bool) dashboard.Node {
		t.Helper()
		var last []byte
		deadline := time.Now().Add(50 * time.Second)
		for time.Now().Before(deadline) {
			_, data, err := request("GET", "/api/status", "")
			last = data
			var value struct {
				Nodes []dashboard.Node `json:"nodes"`
			}
			if err == nil && json.Unmarshal(data, &value) == nil && len(value.Nodes) == 1 && check(value.Nodes[0]) {
				return value.Nodes[0]
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("node status did not converge: %s", last)
		return dashboard.Node{}
	}
	stopA := start("client", clientConfig)
	node := waitNode(func(n dashboard.Node) bool { return n.Online && n.UpgradeSupported && n.BuildVersion == "v0.1.0" })
	initialIdentity, err := os.ReadFile(filepath.Join(dir, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	policy, _ := json.Marshal(map[string]any{"enabled": true, "port": 22442, "authorized_keys": []string{publicKey}})
	if code, data, err := request("PUT", "/api/nodes/"+node.ID+"/ssh", string(policy)); err != nil || code != 200 {
		t.Fatalf("enable SSH: %d %s %v", code, data, err)
	}
	node = waitNode(func(n dashboard.Node) bool { return n.SSHStatus == "applied" && n.SSHHostKeyFingerprint != "" })
	hostKey, err := os.ReadFile(filepath.Join(dir, "identity.json.ssh_host_key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ tag, status, running string }{
		{"v0.2.0", "applied", "v0.2.0"},
		{"v0.3.0", "rolled_back", "v0.2.0"},
		{"v0.4.0", "failed", "v0.2.0"},
	} {
		t.Run(test.tag, func(t *testing.T) {
			code, data, err := request("POST", "/api/nodes/"+node.ID+"/upgrade", `{"version":"`+test.tag+`"}`)
			if err != nil || code != http.StatusAccepted {
				t.Fatalf("request upgrade: %d %s %v", code, data, err)
			}
			updated := waitNode(func(n dashboard.Node) bool {
				return n.Online && n.Upgrade.Version == test.tag && n.Upgrade.Status == test.status && n.BuildVersion == test.running && n.SSHStatus == "applied"
			})
			if updated.ID != node.ID || updated.VirtualIP != node.VirtualIP || updated.SSHHostKeyFingerprint != node.SSHHostKeyFingerprint {
				t.Fatalf("upgrade changed identity, virtual IP or SSH host key: %+v", updated)
			}
			if test.status != "applied" && updated.Upgrade.Error == "" {
				t.Fatal("failed upgrade has no diagnostic")
			}
		})
		if t.Failed() {
			return
		}
	}
	stopA()
	start("client-restarted", clientConfig)
	waitNode(func(n dashboard.Node) bool { return n.Online && n.BuildVersion == "v0.2.0" && n.SSHStatus == "applied" })
	actualIdentity, _ := os.ReadFile(filepath.Join(dir, "identity.json"))
	actualHostKey, _ := os.ReadFile(filepath.Join(dir, "identity.json.ssh_host_key"))
	if !bytes.Equal(initialIdentity, actualIdentity) || !bytes.Equal(hostKey, actualHostKey) {
		t.Fatal("upgrade or launcher restart rewrote persistent identity or host key")
	}
}
