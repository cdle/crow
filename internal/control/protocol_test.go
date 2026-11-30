package control

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

type shortWriter struct{ bytes.Buffer }

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > 3 {
		p = p[:3]
	}
	return w.Buffer.Write(p)
}
func TestBoundedFramesAndShortWrites(t *testing.T) {
	var w shortWriter
	want := Request{Version: 1, SSH: SSHPolicy{Enabled: true, Port: 2222, AuthorizedKeys: []string{"key"}, Revision: 9}}
	if err := Write(&w, want); err != nil {
		t.Fatal(err)
	}
	var got Request
	if err := Read(&w, &got); err != nil {
		t.Fatal(err)
	}
	if got.SSH.Revision != 9 || got.SSH.Port != 2222 || !got.SSH.Enabled {
		t.Fatalf("bad frame: %+v", got)
	}
	for _, n := range []uint32{0, MaxFrame + 1} {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], n)
		if err := Read(bytes.NewReader(header[:]), &got); err == nil {
			t.Fatal("unbounded frame accepted")
		}
	}
	if err := Read(bytes.NewReader([]byte{0, 0, 0, 2, '{'}), &got); err == nil {
		t.Fatal("truncated frame accepted")
	}
	if err := Write(io.Discard, make([]byte, MaxFrame)); err == nil {
		t.Fatal("oversized JSON accepted")
	}
}
func TestEchoBounds(t *testing.T) {
	for _, body := range [][]byte{nil, []byte("echo"), make([]byte, MaxEcho)} {
		var b shortWriter
		if err := WriteEcho(&b, body); err != nil {
			t.Fatal(err)
		}
		got, err := ReadEcho(&b)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("echo mismatch: %v", err)
		}
	}
	if err := WriteEcho(io.Discard, make([]byte, MaxEcho+1)); err == nil {
		t.Fatal("oversized echo accepted")
	}
}
