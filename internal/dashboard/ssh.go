package dashboard

import (
	"bytes"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const maximumSSHKeys = 64
const maximumSSHKeyBytes = 16 << 10

var ErrUnknownNode = errors.New("node not found")

// SSHPolicy is the desired per-node SSH service configuration. Revision is
// assigned by B and lets acknowledgements for older settings be ignored.
type SSHPolicy struct {
	Enabled        bool     `json:"enabled"`
	Port           uint16   `json:"port"`
	AuthorizedKeys []string `json:"authorized_keys"`
	Revision       uint64   `json:"revision"`
}

func copySSHPolicy(policy SSHPolicy) SSHPolicy {
	policy.AuthorizedKeys = append([]string{}, policy.AuthorizedKeys...)
	return policy
}

func normalizeSSHPolicy(policy SSHPolicy) (SSHPolicy, error) {
	if policy.Port == 0 {
		policy.Port = 22
	}
	if len(policy.AuthorizedKeys) > maximumSSHKeys {
		return SSHPolicy{}, fmt.Errorf("最多允许 %d 把 SSH 公钥", maximumSSHKeys)
	}
	keys := make([]string, 0, len(policy.AuthorizedKeys))
	seen := make(map[string]bool)
	for _, line := range policy.AuthorizedKeys {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) > maximumSSHKeyBytes || strings.ContainsAny(line, "\r\n\x00") {
			return SSHPolicy{}, errors.New("每项必须是一行有效的 SSH 公钥")
		}
		key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || len(bytes.TrimSpace(rest)) != 0 || len(options) != 0 {
			return SSHPolicy{}, errors.New("公钥格式无效；请使用不带 authorized_keys 选项的公钥")
		}
		if _, isCert := key.(*ssh.Certificate); isCert || key.Type() == ssh.InsecureKeyAlgoDSA {
			return SSHPolicy{}, errors.New("请使用普通 SSH 公钥，暂不支持 SSH 证书或 DSA 公钥")
		}
		if cryptoKey, ok := key.(ssh.CryptoPublicKey); ok {
			if rsaKey, ok := cryptoKey.CryptoPublicKey().(*rsa.PublicKey); ok && rsaKey.N.BitLen() < 2048 {
				return SSHPolicy{}, errors.New("RSA 公钥至少需要 2048 位")
			}
		}
		canonical := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
		if !seen[canonical] {
			keys = append(keys, canonical)
			seen[canonical] = true
		}
	}
	if policy.Enabled && len(keys) == 0 {
		return SSHPolicy{}, errors.New("开启 SSH 前至少添加一把受信任公钥")
	}
	policy.AuthorizedKeys = keys
	return policy, nil
}

// SSHPolicy returns independent values, including a disabled policy for a
// known node that has never been configured.
func (m *Monitor) SSHPolicy(id string) (SSHPolicy, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	node := m.nodes[id]
	if node == nil {
		return SSHPolicy{}, false
	}
	return copySSHPolicy(node.SSH), true
}

// SSHChanges coalesces successful changes. A control-channel manager should
// read the latest policies after a notification; it must not close this channel.
func (m *Monitor) SSHChanges() <-chan struct{} { return m.sshChanges }

// SetSSHPolicy commits a policy before exposing it to the control channel. A
// failed write leaves both the previous policy and its revision unchanged.
func (m *Monitor) SetSSHPolicy(id string, policy SSHPolicy) error {
	policy, err := normalizeSSHPolicy(policy)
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
	if node.SSH.Revision == ^uint64(0) {
		return errors.New("SSH configuration revision exhausted")
	}
	policy.Revision = node.SSH.Revision + 1
	candidate := diskState{Version: 2, Nodes: m.nodesLocked(), Events: append([]Event{}, m.events...)}
	for i := range candidate.Nodes {
		if candidate.Nodes[i].ID == id {
			candidate.Nodes[i].SSH = copySSHPolicy(policy)
			candidate.Nodes[i].SSHStatus = "pending"
			candidate.Nodes[i].SSHError = ""
		}
	}
	now := time.Now().UTC()
	event := Event{Type: "ssh_updated", Time: now, ID: node.ID, Name: node.Name,
		VirtualIP: node.VirtualIP, RemoteAddr: node.RemoteAddr, Message: "SSH 设置已更新，等待节点应用"}
	candidate.Events = append(candidate.Events, event)
	if len(candidate.Events) > historyLimit {
		candidate.Events = candidate.Events[len(candidate.Events)-historyLimit:]
	}
	if err := m.persistState(candidate); err != nil {
		m.persistErr = err
		return err
	}
	node.SSH, node.SSHStatus, node.SSHError = policy, "pending", ""
	m.events = candidate.Events
	m.persistErr = nil
	select {
	case m.sshChanges <- struct{}{}:
	default:
	}
	return nil
}

// SetSSHDelivery records live delivery results, rejecting stale responses. The
// settings themselves are already durable; a restart resets delivery to offline.
func (m *Monitor) SetSSHDelivery(id string, revision uint64, status, detail string) {
	switch status {
	case "pending", "applied", "error", "unsupported", "offline":
	default:
		return
	}
	detail = strings.TrimSpace(detail)
	if len(detail) > 512 {
		detail = detail[:512]
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	node := m.nodes[id]
	if m.closed || node == nil || node.SSH.Revision != revision {
		return
	}
	if node.SSHStatus == status && node.SSHError == detail {
		return
	}
	node.SSHStatus, node.SSHError = status, detail
	if status == "applied" || status == "error" {
		message := "节点已应用 SSH 设置"
		if status == "error" {
			message = "节点应用 SSH 设置失败"
		}
		m.eventLocked("ssh_"+status, time.Now().UTC(), node, message)
	}
	m.changedLocked()
}

// SetSSHRuntime records metadata reported by an authenticated node control
// stream. These values are never accepted from the policy HTTP endpoint and
// reset on restart instead of being treated as a live attestation from disk.
func (m *Monitor) SetSSHRuntime(id string, fingerprint, user string) {
	fingerprint = strings.TrimSpace(fingerprint)
	user = strings.TrimSpace(user)
	if len(fingerprint) > 128 || len(user) > 256 || strings.ContainsAny(fingerprint+user, "\r\n\x00") {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	node := m.nodes[id]
	if m.closed || node == nil || (node.SSHHostKeyFingerprint == fingerprint && node.SSHUser == user) {
		return
	}
	node.SSHHostKeyFingerprint, node.SSHUser = fingerprint, user
	m.changedLocked()
}
