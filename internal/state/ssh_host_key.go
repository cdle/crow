package state

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/ssh"
)

// LoadOrCreateSSHHostKey preserves a node's SSH host identity independently of
// its current enabled policy. A corrupt existing key is never regenerated.
func LoadOrCreateSSHHostKey(path string) (ssh.Signer, error) {
	if err := preparePath(path); err != nil {
		return nil, err
	}
	lock, err := lockState(path)
	if err != nil {
		return nil, err
	}
	defer lock.close()
	file, err := os.Open(path)
	if err == nil {
		defer file.Close()
		if err := file.Chmod(0600); err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(file, 64<<10+1))
		if err != nil {
			return nil, err
		}
		if len(raw) > 64<<10 {
			return nil, errors.New("SSH host key exceeds maximum size")
		}
		signer, err := ssh.ParsePrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid SSH host key; restore a valid backup: %w", err)
		}
		return signer, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(private, "crow embedded SSH host key")
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(path, pem.EncodeToMemory(block)); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(private)
}
