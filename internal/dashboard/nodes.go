package dashboard

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"crow/internal/wire"
)

const maximumNoteRunes = 512
const maximumNoteBytes = 2048

var ErrNodeOnline = errors.New("节点仍在线，请先停止 A 客户端再删除")

func normalizeNodeNote(note string) (string, error) {
	if !utf8.ValidString(note) {
		return "", errors.New("备注必须是有效 UTF-8 文本")
	}
	note = strings.TrimSpace(strings.ReplaceAll(note, "\r\n", "\n"))
	if len(note) > maximumNoteBytes || utf8.RuneCountInString(note) > maximumNoteRunes {
		return "", errors.New("备注最多 512 个字符、2048 字节")
	}
	for _, r := range note {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return "", errors.New("备注不能包含控制字符")
		}
	}
	return note, nil
}

// SetNodeNote makes the change durable before publishing it to readers.
// Notes are deliberately separate from A's self-reported name and event text.
func (m *Monitor) SetNodeNote(id, note string) error {
	note, err := normalizeNodeNote(note)
	if err != nil {
		return err
	}
	m.persistMu.Lock()
	defer m.persistMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return net.ErrClosed
	}
	node := m.nodes[id]
	if node == nil {
		return ErrUnknownNode
	}
	if node.Note == note {
		return nil
	}
	candidate := m.diskStateLocked()
	for i := range candidate.Nodes {
		if candidate.Nodes[i].ID == id {
			candidate.Nodes[i].Note = note
		}
	}
	if err := m.persistState(candidate); err != nil {
		m.persistErr = err
		return err
	}
	node.Note = note
	m.persistErr = nil
	return nil
}

// DeleteNode forgets an offline dashboard record, not its address lease or
// authentication identity. A real subsequent enrollment/carrier restores a new
// row with default settings; merely seeding leases on B startup does not.
func (m *Monitor) DeleteNode(id string) error {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return net.ErrClosed
	}
	node := m.nodes[id]
	if node == nil {
		return ErrUnknownNode
	}
	if node.Online || node.ForwardCarriers != 0 || node.ReverseCarriers != 0 {
		return ErrNodeOnline
	}
	if upgradeInFlight(node.Upgrade.Status) {
		return ErrUpgradeBusy
	}
	candidate := m.diskStateLocked()
	for i := range candidate.Nodes {
		if candidate.Nodes[i].ID == id {
			candidate.Nodes = append(candidate.Nodes[:i], candidate.Nodes[i+1:]...)
			break
		}
	}
	candidate.Deleted = append(candidate.Deleted, id)
	sort.Strings(candidate.Deleted)
	if err := m.persistState(candidate); err != nil {
		m.persistErr = err
		return err
	}
	delete(m.nodes, id)
	m.deleted[id] = true
	m.persistErr = nil
	return nil
}

func nodeIDFromPath(path, suffix string) (string, bool) {
	id := strings.TrimSuffix(strings.TrimPrefix(path, "/api/nodes/"), suffix)
	parsed, err := wire.ParseUUID(id)
	return id, err == nil && parsed.String() == id
}

func (m *Monitor) handleNodeNote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", "PUT")
		http.Error(w, "此资源只支持 PUT", 405)
		return
	}
	if !validSSHWriteRequest(r) {
		http.Error(w, "拒绝跨站或缺少请求标记的设置请求", 403)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		http.Error(w, "需要 application/json", 415)
		return
	}
	id, valid := nodeIDFromPath(r.URL.Path, "/note")
	if !valid {
		http.NotFound(w, r)
		return
	}
	var input *struct {
		Note *string `json:"note"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input == nil || input.Note == nil {
		http.Error(w, "需要包含 note 字符串的 JSON 对象", 400)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "只允许一个 JSON 对象", 400)
		return
	}
	note, err := normalizeNodeNote(*input.Note)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := m.SetNodeNote(id, note); err != nil {
		if errors.Is(err, ErrUnknownNode) {
			http.NotFound(w, r)
		} else {
			http.Error(w, "备注未保存，请检查 B 端状态目录和日志", 500)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]string{"note": note})
}

func (m *Monitor) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	id, valid := nodeIDFromPath(r.URL.Path, "")
	if !valid {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "DELETE")
		http.Error(w, "此资源只支持 DELETE", 405)
		return
	}
	if !validSSHWriteRequest(r) {
		http.Error(w, "拒绝跨站或缺少请求标记的删除请求", 403)
		return
	}
	if err := m.DeleteNode(id); err != nil {
		switch {
		case errors.Is(err, ErrUnknownNode):
			http.NotFound(w, r)
		case errors.Is(err, ErrNodeOnline), errors.Is(err, ErrUpgradeBusy):
			http.Error(w, err.Error(), 409)
		default:
			http.Error(w, "节点未删除，请检查 B 端状态目录和日志", 500)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
