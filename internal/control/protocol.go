// Package control defines the bounded internal B-to-A control protocol. It is
// carried only over authenticated reverse h2mux streams, never a public port.
package control

import (
	"crow/internal/updater"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

const Host = "control.crow.arpa"
const Port uint16 = 443
const EchoHost = "echo.crow.arpa"
const EchoPort uint16 = 7

// ShellHost is an internal reverse stream, never an OS or virtual IP listener.
// A requires the ephemeral B key delivered on the authenticated control stream.
const ShellHost = "shell.crow.arpa"
const ShellPort uint16 = 443
const MaxFrame = 128 << 10
const MaxEcho = 65531

type SSHPolicy struct {
	Enabled        bool     `json:"enabled"`
	Port           uint16   `json:"port"`
	AuthorizedKeys []string `json:"authorized_keys"`
	Revision       uint64   `json:"revision"`
}

type Request struct {
	Version        int              `json:"version"`
	SSH            SSHPolicy        `json:"ssh"`
	Upgrade        *updater.Command `json:"upgrade,omitempty"`
	ConfirmUpgrade string           `json:"confirm_upgrade,omitempty"`
	WebShellKey    string           `json:"web_shell_key,omitempty"`
}

type Response struct {
	UpgradeSupported   bool            `json:"upgrade_supported"`
	Upgrade            *updater.Result `json:"upgrade,omitempty"`
	Version            int             `json:"version"`
	Revision           uint64          `json:"revision"`
	Error              string          `json:"error,omitempty"`
	User               string          `json:"user,omitempty"`
	HostKeyFingerprint string          `json:"host_key_fingerprint,omitempty"`
	BuildVersion       string          `json:"build_version,omitempty"`
	GOOS               string          `json:"goos,omitempty"`
	GOARCH             string          `json:"goarch,omitempty"`
	ShellSupported     bool            `json:"shell_supported"`
}

func Write(w io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > MaxFrame {
		return errors.New("control frame is too large")
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(data)))
	if err := writeFull(w, header[:]); err != nil {
		return err
	}
	return writeFull(w, data)
}
func Read(r io.Reader, value any) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > MaxFrame {
		return errors.New("invalid control frame size")
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}
func WriteEcho(w io.Writer, payload []byte) error {
	if len(payload) > MaxEcho {
		return errors.New("echo payload is too large")
	}
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(payload)))
	if err := writeFull(w, header[:]); err != nil {
		return err
	}
	return writeFull(w, payload)
}
func ReadEcho(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n > MaxEcho {
		return nil, errors.New("echo payload is too large")
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return p, err
}
func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}
