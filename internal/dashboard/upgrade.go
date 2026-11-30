package dashboard

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"crow/internal/updater"
	"crow/internal/wire"
)

var ErrUpgradeBusy = errors.New("节点已有升级任务")

type UpgradeState struct {
	ID          string           `json:"id,omitempty"`
	Version     string           `json:"version,omitempty"`
	Status      string           `json:"status"`
	Error       string           `json:"error,omitempty"`
	RequestedAt time.Time        `json:"requested_at,omitempty"`
	CompletedAt *time.Time       `json:"completed_at,omitempty"`
	Command     *updater.Command `json:"command,omitempty"`
}

func copyUpgrade(value UpgradeState) UpgradeState {
	if value.Command != nil {
		v := *value.Command
		value.Command = &v
	}
	if value.CompletedAt != nil {
		v := *value.CompletedAt
		value.CompletedAt = &v
	}
	return value
}
func upgradeInFlight(status string) bool {
	switch status {
	case "resolving", "pending", "downloading", "prepared", "restarting", "starting":
		return true
	}
	return false
}
func (m *Monitor) Node(id string) (Node, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := m.nodes[id]
	if n == nil {
		return Node{}, false
	}
	return copyNode(n), true
}
func (m *Monitor) SetNodeRuntime(id, version, goos, goarch string, supported bool) {
	if len(version) > 128 || len(goos) > 32 || len(goarch) > 32 || strings.ContainsAny(version+goos+goarch, "\x00\r\n") {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.nodes[id]
	if n == nil || m.closed {
		return
	}
	if n.BuildVersion == version && n.GOOS == goos && n.GOARCH == goarch && n.UpgradeSupported == supported {
		return
	}
	n.BuildVersion, n.GOOS, n.GOARCH, n.UpgradeSupported = version, goos, goarch, supported
	m.changedLocked()
}

// changeUpgrade saves a candidate before exposing any command to A.
func (m *Monitor) changeUpgrade(id string, change func(*UpgradeState) error) error {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return net.ErrClosed
	}
	n := m.nodes[id]
	if n == nil {
		return ErrUnknownNode
	}
	next := copyUpgrade(n.Upgrade)
	if err := change(&next); err != nil {
		return err
	}
	candidate := diskState{Version: 2, Nodes: m.nodesLocked(), Events: append([]Event{}, m.events...)}
	for i := range candidate.Nodes {
		if candidate.Nodes[i].ID == id {
			candidate.Nodes[i].Upgrade = copyUpgrade(next)
		}
	}
	if err := m.persistState(candidate); err != nil {
		m.persistErr = err
		return err
	}
	n.Upgrade = next
	m.persistErr = nil
	m.changedLocked()
	return nil
}
func (m *Monitor) BeginUpgrade(id, tag string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	job := hex.EncodeToString(raw[:])
	err := m.changeUpgrade(id, func(value *UpgradeState) error {
		if upgradeInFlight(value.Status) {
			return ErrUpgradeBusy
		}
		*value = UpgradeState{ID: job, Version: tag, Status: "resolving", RequestedAt: time.Now().UTC()}
		return nil
	})
	return job, err
}
func (m *Monitor) QueueUpgrade(id string, command updater.Command) error {
	return m.changeUpgrade(id, func(value *UpgradeState) error {
		if value.ID != command.ID {
			return errors.New("升级任务已过期")
		}
		value.Version = command.Version
		value.Status = "pending"
		value.Error = ""
		value.Command = &command
		return nil
	})
}
func (m *Monitor) SetUpgradeResult(id string, result updater.Result) error {
	switch result.Status {
	case "pending", "downloading", "prepared", "restarting", "starting", "applied", "error", "failed", "rolled_back":
	default:
		return errors.New("unknown upgrade status")
	}
	if len(result.Error) > 1024 {
		result.Error = result.Error[:1024]
	}
	n, ok := m.Node(id)
	if !ok {
		return ErrUnknownNode
	}
	if n.Upgrade.ID != result.ID {
		return nil
	}
	if n.Upgrade.Status == result.Status && n.Upgrade.Error == result.Error {
		return nil
	}
	return m.changeUpgrade(id, func(value *UpgradeState) error {
		if value.ID != result.ID {
			return nil
		}
		if !upgradeInFlight(value.Status) && value.Status != "" && result.Status != "rolled_back" {
			return nil
		}
		value.Status, value.Error = result.Status, result.Error
		if result.Version != "" {
			value.Version = result.Version
		}
		if !upgradeInFlight(result.Status) {
			now := time.Now().UTC()
			value.CompletedAt = &now
		}
		return nil
	})
}
func (m *Monitor) UpgradeCommand(id string) *updater.Command {
	n, ok := m.Node(id)
	if !ok || !upgradeInFlight(n.Upgrade.Status) || n.Upgrade.Command == nil {
		return nil
	}
	value := *n.Upgrade.Command
	return &value
}
func (m *Monitor) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "此资源只支持 POST", 405)
		return
	}
	if !validSSHWriteRequest(r) {
		http.Error(w, "拒绝跨站或缺少请求标记的升级请求", 403)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		http.Error(w, "需要 application/json", 415)
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/nodes/"), "/upgrade")
	parsed, err := wire.ParseUUID(id)
	if err != nil || parsed.String() != id {
		http.NotFound(w, r)
		return
	}
	var input *struct {
		Version string `json:"version"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input == nil {
		http.Error(w, "升级请求不是有效 JSON 对象", 400)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "只允许一个 JSON 对象", 400)
		return
	}
	if len(input.Version) > 128 || strings.ContainsAny(input.Version, "\r\n\x00") {
		http.Error(w, "版本格式无效", 400)
		return
	}
	if _, ok := m.Node(id); !ok {
		http.NotFound(w, r)
		return
	}
	if m.options.RequestUpgrade == nil {
		http.Error(w, "B 未启用升级管理", 503)
		return
	}
	if err := m.options.RequestUpgrade(r.Context(), id, input.Version); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, ErrUpgradeBusy) {
			code = http.StatusConflict
		}
		http.Error(w, fmt.Sprint(err), code)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "accepted"})
}
