package state

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"

	"crow/internal/wire"
)

type identityFile struct {
	Version int    `json:"version"`
	UUID    string `json:"uuid"`
}

// LoadOrCreateIdentity returns a persistent random UUID. Invalid or unreadable
// existing files are errors; they never silently produce a new device identity.
func LoadOrCreateIdentity(path string) (wire.UUID, error) {
	var zero wire.UUID
	if err := preparePath(path); err != nil {
		return zero, err
	}
	lock, err := lockState(path)
	if err != nil {
		return zero, err
	}
	defer lock.close()
	var stored identityFile
	_, err = readState(path, &stored)
	if err == nil {
		if stored.Version != 1 {
			return zero, errors.New("unsupported identity state version")
		}
		id, err := wire.ParseUUID(stored.UUID)
		if err != nil {
			return zero, fmt.Errorf("invalid stored identity; restore a valid backup: %w", err)
		}
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return zero, err
	}
	var id wire.UUID
	if _, err := rand.Read(id[:]); err != nil {
		return zero, err
	}
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	if err := writeState(path, identityFile{Version: 1, UUID: id.String()}); err != nil {
		return zero, err
	}
	return id, nil
}
