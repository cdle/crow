// Package dashboard provides the authenticated B control panel.
package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const historyLimit = 500
const maximumStateBytes = 32 << 20

// Options does not expose the join key or either TLS private key to the panel.
type Options struct {
	StateFile      string
	Password       string
	Version        string
	Network        string
	VirtualIP      string
	Logger         *slog.Logger
	RequestUpgrade func(context.Context, string, string) error
	OpenShell      func(context.Context, string, int, int) (ShellSession, error)
}

type Node struct {
	Note                  string       `json:"note,omitempty"`
	BuildVersion          string       `json:"build_version,omitempty"`
	GOOS                  string       `json:"goos,omitempty"`
	GOARCH                string       `json:"goarch,omitempty"`
	UpgradeSupported      bool         `json:"upgrade_supported"`
	ShellSupported        bool         `json:"shell_supported"`
	Upgrade               UpgradeState `json:"upgrade"`
	ID                    string       `json:"id"`
	Name                  string       `json:"name"`
	VirtualIP             string       `json:"virtual_ip"`
	RemoteAddr            string       `json:"remote_addr"`
	Online                bool         `json:"online"`
	ForwardCarriers       int          `json:"forward_carriers"`
	ReverseCarriers       int          `json:"reverse_carriers"`
	FirstSeen             time.Time    `json:"first_seen"`
	LastSeen              time.Time    `json:"last_seen"`
	ConnectedAt           *time.Time   `json:"connected_at,omitempty"`
	DisconnectedAt        *time.Time   `json:"disconnected_at,omitempty"`
	SSH                   SSHPolicy    `json:"ssh"`
	SSHStatus             string       `json:"ssh_status"`
	SSHError              string       `json:"ssh_error,omitempty"`
	SSHHostKeyFingerprint string       `json:"ssh_host_key_fingerprint,omitempty"`
	SSHUser               string       `json:"ssh_user,omitempty"`
}

type Event struct {
	Type       string    `json:"type"`
	Time       time.Time `json:"time"`
	ID         string    `json:"id"`
	Name       string    `json:"name,omitempty"`
	VirtualIP  string    `json:"virtual_ip"`
	RemoteAddr string    `json:"remote_addr"`
	Message    string    `json:"message"`
}

type Summary struct {
	Online           int       `json:"online"`
	Total            int       `json:"total"`
	ActiveCarriers   int       `json:"active_carriers"`
	Version          string    `json:"version"`
	Network          string    `json:"network"`
	VirtualIP        string    `json:"virtual_ip"`
	StartedAt        time.Time `json:"started_at"`
	HistoryLimit     int       `json:"history_limit"`
	PersistenceError string    `json:"persistence_error,omitempty"`
}

type Status struct {
	Summary Summary `json:"summary"`
	Nodes   []Node  `json:"nodes"`
	Events  []Event `json:"events"`
}

type diskState struct {
	Version int      `json:"version"`
	Deleted []string `json:"deleted,omitempty"`
	Nodes   []Node   `json:"nodes"`
	Events  []Event  `json:"events"` // Oldest first, bounded by historyLimit.
}

// Monitor keeps tunnel callbacks short. Its single writer coalesces updates and
// serializes file replacement; a slow filesystem does not block tunnel joins.
type Monitor struct {
	options      Options
	startedAt    time.Time
	mu           sync.RWMutex
	nodes        map[string]*Node
	deleted      map[string]bool
	events       []Event
	persistErr   error
	closed       bool
	dirty        chan struct{}
	stop         chan struct{}
	done         chan struct{}
	closeOnce    sync.Once
	persistMu    sync.Mutex
	sshChanges   chan struct{}
	shellMu      sync.Mutex
	shellTickets map[string]shellTicket
	shellSockets map[*shellSocket]struct{}
	shellContext context.Context
	shellCancel  context.CancelFunc
}

func New(options Options) (*Monitor, error) {
	if len(options.Password) < 16 {
		return nil, errors.New("dashboard credential must contain at least 16 bytes")
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	m := &Monitor{options: options, startedAt: time.Now().UTC(), nodes: make(map[string]*Node), deleted: make(map[string]bool),
		events: make([]Event, 0), dirty: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}), sshChanges: make(chan struct{}, 1)}
	m.shellContext, m.shellCancel = context.WithCancel(context.Background())
	m.shellTickets = make(map[string]shellTicket)
	m.shellSockets = make(map[*shellSocket]struct{})
	if options.StateFile != "" {
		if err := m.load(); err != nil {
			return nil, err
		}
		// Verify the destination before a production listener is opened. This
		// also saves the reset offline state after a process restart.
		if err := m.persist(); err != nil {
			return nil, err
		}
	}
	go m.writer()
	return m, nil
}

func (m *Monitor) load() error {
	path := m.options.StateFile
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("prepare dashboard history: %w", err)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect dashboard history: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("dashboard history must be a regular file, not a symlink")
	}
	if info.Size() > maximumStateBytes {
		return errors.New("dashboard history exceeds the 32 MiB limit")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read dashboard history: %w", err)
	}
	var state diskState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return fmt.Errorf("decode dashboard history: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("dashboard history must contain one JSON object")
	}
	if (state.Version != 1 && state.Version != 2) || state.Nodes == nil || state.Events == nil {
		return errors.New("invalid dashboard history version or collections")
	}
	for _, node := range state.Nodes {
		if node.ID == "" || m.nodes[node.ID] != nil {
			return errors.New("invalid or duplicate dashboard node identity")
		}
		if _, err := normalizeNodeNote(node.Note); err != nil {
			return fmt.Errorf("invalid persisted node note: %w", err)
		}
		policy, err := normalizeSSHPolicy(node.SSH)
		if err != nil {
			return fmt.Errorf("invalid persisted SSH policy: %w", err)
		}
		node.SSH, node.SSHStatus, node.SSHError = policy, "offline", ""
		node.SSHHostKeyFingerprint, node.SSHUser = "", ""
		node.BuildVersion, node.GOOS, node.GOARCH = "", "", ""
		node.UpgradeSupported, node.ShellSupported = false, false
		if node.Upgrade.Status == "resolving" {
			node.Upgrade.Status = "error"
			node.Upgrade.Error = "B 在解析版本期间重启，请重新发起升级"
		}
		node.Online = false
		node.ForwardCarriers, node.ReverseCarriers = 0, 0
		// A prior process's live session is never carried into a new one.
		if node.ConnectedAt != nil && node.DisconnectedAt == nil {
			value := m.startedAt
			node.DisconnectedAt = &value
		}
		copy := node
		m.nodes[node.ID] = &copy
	}
	for _, id := range state.Deleted {
		if id == "" || m.deleted[id] || m.nodes[id] != nil {
			return errors.New("invalid or conflicting deleted dashboard node")
		}
		m.deleted[id] = true
	}
	if len(state.Events) > historyLimit {
		state.Events = state.Events[len(state.Events)-historyLimit:]
	}
	m.events = append(m.events, state.Events...)
	return nil
}

func (m *Monitor) nodeLocked(id, name, virtualIP, remoteAddr string) *Node {
	n := m.nodes[id]
	if n == nil {
		n = &Node{ID: id, SSH: SSHPolicy{Port: 22, AuthorizedKeys: []string{}}, SSHStatus: "offline", Upgrade: UpgradeState{Status: "idle"}}
		m.nodes[id] = n
	}
	if name != "" {
		n.Name = name
	}
	if virtualIP != "" {
		n.VirtualIP = virtualIP
	}
	if remoteAddr != "" {
		n.RemoteAddr = remoteAddr
	}
	return n
}

func (m *Monitor) eventLocked(kind string, now time.Time, n *Node, message string) {
	event := Event{Type: kind, Time: now, ID: n.ID, Name: n.Name, VirtualIP: n.VirtualIP,
		RemoteAddr: n.RemoteAddr, Message: message}
	if len(m.events) == historyLimit {
		copy(m.events, m.events[1:])
		m.events[len(m.events)-1] = event
	} else {
		m.events = append(m.events, event)
	}
}

func (m *Monitor) changedLocked() {
	if m.options.StateFile == "" {
		return
	}
	select {
	case m.dirty <- struct{}{}:
	default:
	}
}

// Seed adds durable leases as offline nodes without claiming they have joined
// this process or inventing a historical first connection time.
func (m *Monitor) Seed(id, name, virtualIP string) {
	if id == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	if m.deleted[id] {
		return
	}
	m.nodeLocked(id, name, virtualIP, "")
	m.changedLocked()
}

func (m *Monitor) Enroll(id, name, virtualIP, remoteAddr string) {
	if id == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	now := time.Now().UTC()
	delete(m.deleted, id)
	n := m.nodeLocked(id, name, virtualIP, remoteAddr)
	kind, message := "rejoined", "节点重新加入，保留原虚拟地址"
	if n.FirstSeen.IsZero() {
		n.FirstSeen = now
		kind, message = "joined", "新节点加入"
	}
	n.LastSeen = now
	m.eventLocked(kind, now, n, message)
	m.changedLocked()
}

// Reject records an enrollment failure without adding an unauthenticated node.
// Callers supply a fixed reason, never a credential, join key or raw request.
func (m *Monitor) Reject(id, remoteAddr, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 512 {
		reason = reason[:512]
	}
	if reason == "" {
		reason = "加入认证失败"
	}
	m.eventLocked("rejected", time.Now().UTC(), &Node{ID: id, RemoteAddr: remoteAddr}, reason)
	m.changedLocked()
}

// Connect observes an authenticated physical carrier, not an individual mux
// stream. The returned completion function is safe to call more than once.
func (m *Monitor) Connect(id, name, virtualIP, remoteAddr, kind string) func() {
	if id == "" || (kind != "forward" && kind != "reverse") {
		return func() {}
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return func() {}
	}
	now := time.Now().UTC()
	delete(m.deleted, id)
	n := m.nodeLocked(id, name, virtualIP, remoteAddr)
	wasOnline := n.ForwardCarriers+n.ReverseCarriers > 0
	if n.FirstSeen.IsZero() {
		n.FirstSeen = now
	}
	n.LastSeen = now
	if kind == "forward" {
		n.ForwardCarriers++
	} else {
		n.ReverseCarriers++
	}
	n.Online = true
	if !wasOnline {
		value := now
		n.ConnectedAt, n.DisconnectedAt = &value, nil
		m.eventLocked("online", now, n, "节点连接已建立")
	}
	m.changedLocked()
	m.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.closed {
				return
			}
			if kind == "forward" {
				n.ForwardCarriers--
			} else {
				n.ReverseCarriers--
			}
			if n.ReverseCarriers == 0 {
				n.ShellSupported = false
				m.cancelNodeShells(id)
			}
			now := time.Now().UTC()
			n.LastSeen = now
			if n.ForwardCarriers+n.ReverseCarriers == 0 {
				n.Online = false
				n.ShellSupported = false
				value := now
				n.DisconnectedAt = &value
				m.eventLocked("offline", now, n, "节点全部连接已断开")
			}
			m.changedLocked()
		})
	}
}

func copyNode(n *Node) Node {
	copy := *n
	copy.Upgrade = copyUpgrade(n.Upgrade)
	copy.SSH = copySSHPolicy(n.SSH)
	if n.ConnectedAt != nil {
		value := *n.ConnectedAt
		copy.ConnectedAt = &value
	}
	if n.DisconnectedAt != nil {
		value := *n.DisconnectedAt
		copy.DisconnectedAt = &value
	}
	return copy
}

func (m *Monitor) nodesLocked() []Node {
	nodes := make([]Node, 0, len(m.nodes))
	for _, n := range m.nodes {
		nodes = append(nodes, copyNode(n))
	}
	sort.Slice(nodes, func(i, j int) bool {
		a, aErr := netip.ParseAddr(nodes[i].VirtualIP)
		b, bErr := netip.ParseAddr(nodes[j].VirtualIP)
		if aErr == nil && bErr == nil && a != b {
			return a.Compare(b) < 0
		}
		return nodes[i].ID < nodes[j].ID
	})
	return nodes
}

// Snapshot returns independent values; callers cannot mutate live state.
func (m *Monitor) Snapshot() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	summary := Summary{Version: m.options.Version, Network: m.options.Network, VirtualIP: m.options.VirtualIP,
		StartedAt: m.startedAt, Total: len(m.nodes), HistoryLimit: historyLimit}
	if m.persistErr != nil {
		summary.PersistenceError = m.persistErr.Error()
	}
	nodes := m.nodesLocked()
	for _, n := range nodes {
		if n.Online {
			summary.Online++
		}
		summary.ActiveCarriers += n.ForwardCarriers + n.ReverseCarriers
	}
	events := make([]Event, len(m.events))
	for i := range m.events {
		events[len(m.events)-1-i] = m.events[i]
	}
	return Status{Summary: summary, Nodes: nodes, Events: events}
}

// diskStateLocked includes deletion markers in every synchronous and background
// transaction so lease seeding cannot resurrect a deleted row after restart.
// Caller holds mu (read or write).
func (m *Monitor) diskStateLocked() diskState {
	deleted := make([]string, 0, len(m.deleted))
	for id := range m.deleted {
		deleted = append(deleted, id)
	}
	sort.Strings(deleted)
	return diskState{Version: 2, Nodes: m.nodesLocked(), Events: append([]Event{}, m.events...), Deleted: deleted}
}

func (m *Monitor) persist() error {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()
	m.mu.RLock()
	state := m.diskStateLocked()
	m.mu.RUnlock()
	return m.persistState(state)
}

// persistState runs under persistMu, keeping background snapshots from replacing
// a newer synchronous configuration transaction.
func (m *Monitor) persistState(state diskState) error {
	if m.options.StateFile == "" {
		return nil
	}
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode dashboard history: %w", err)
	}
	data = append(data, '\n')
	directory := filepath.Dir(m.options.StateFile)
	file, err := os.CreateTemp(directory, ".dashboard-")
	if err != nil {
		return fmt.Errorf("create dashboard history: %w", err)
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return fmt.Errorf("protect dashboard history: %w", err)
	}
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write dashboard history: %w", err)
	}
	if err := os.Rename(temporary, m.options.StateFile); err != nil {
		return fmt.Errorf("replace dashboard history: %w", err)
	}
	directoryFile, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open dashboard directory: %w", err)
	}
	defer directoryFile.Close()
	if err := directoryFile.Sync(); err != nil {
		return fmt.Errorf("sync dashboard directory: %w", err)
	}
	return nil
}

func (m *Monitor) flush() {
	err := m.persist()
	m.mu.Lock()
	previous := m.persistErr
	m.persistErr = err
	m.mu.Unlock()
	if err != nil && (previous == nil || previous.Error() != err.Error()) {
		m.options.Logger.Error("dashboard history could not be saved", "error", err)
	}
}

func (m *Monitor) writer() {
	defer close(m.done)
	for {
		select {
		case <-m.stop:
			m.flush()
			return
		case <-m.dirty:
			// Coalesce reconnect bursts without extending a quiet update's
			// flush delay indefinitely. Close always forces a final flush.
			timer := time.NewTimer(200 * time.Millisecond)
			select {
			case <-m.stop:
				timer.Stop()
				m.flush()
				return
			case <-timer.C:
				m.flush()
			}
		}
	}
}

func (m *Monitor) Close() error {
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		m.mu.Unlock()
		m.closeShells()
		close(m.stop)
	})
	<-m.done
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.persistErr
}
