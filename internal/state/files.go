// Package state persists client identities and server address leases.
package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var (
	// ErrLocked indicates another process owns this state file.
	ErrLocked = errors.New("state file is already in use")
	// ErrPoolExhausted indicates every usable address has been reserved.
	ErrPoolExhausted = errors.New("virtual address pool exhausted")
	// ErrClosed indicates the store has released its process lock.
	ErrClosed = errors.New("lease store is closed")
)

const maxStateSize = 16 << 20

func preparePath(path string) error {
	if path == "" {
		return errors.New("state_file path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	return rejectSymlink(path)
}

func rejectSymlink(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("state path must be a regular file: %s", path)
	}
	return nil
}

func readState(path string, destination any) ([]byte, error) {
	if err := rejectSymlink(path); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxStateSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxStateSize {
		return nil, errors.New("state file exceeds maximum size")
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return nil, fmt.Errorf("invalid state JSON: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return nil, fmt.Errorf("decode state; restore a valid backup instead of regenerating: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("state file must contain exactly one JSON object")
	}
	if err := file.Chmod(0600); err != nil {
		return nil, fmt.Errorf("restrict state permissions: %w", err)
	}
	return raw, nil
}

func writeState(path string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(raw, '\n'))
}

// writeAtomic never truncates the currently committed state. The temporary
// file lives in the same directory so rename is an atomic replacement.
func writeAtomic(path string, raw []byte) error {
	if err := rejectSymlink(path); err != nil {
		return err
	}
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create state transaction: %w", err)
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	defer file.Close()
	if err := file.Chmod(0600); err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		return fmt.Errorf("write state transaction: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync state transaction: %w", err)
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := replaceFile(temporary, path); err != nil {
		return fmt.Errorf("commit state transaction: %w", err)
	}
	return syncDirectory(directory)
}

// Duplicate JSON fields can silently alter an identity or lease when decoded
// into a map. Treat them as corruption instead of choosing the final value.
func rejectDuplicateKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var value func() error
	value = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, nested := token.(json.Delim)
		if !nested {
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
					return errors.New("duplicate or invalid object key")
				}
				keys[key] = true
				if err := value(); err != nil {
					return err
				}
			}
		case '[':
			for decoder.More() {
				if err := value(); err != nil {
					return err
				}
			}
		default:
			return errors.New("unexpected JSON delimiter")
		}
		_, err = decoder.Token()
		return err
	}
	return value()
}
