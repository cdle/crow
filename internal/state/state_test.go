package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"crow/internal/wire"
)

func testID(index byte) wire.UUID {
	id, _ := wire.ParseUUID("00112233-4455-4677-8899-aabbccddeeff")
	id[0] = index
	return id
}

func testStore(t *testing.T, path, subnet string, reserved ...string) *Store {
	t.Helper()
	addresses := make([]netip.Addr, len(reserved))
	for i, address := range reserved {
		addresses[i] = netip.MustParseAddr(address)
	}
	store, err := Open(path, netip.MustParsePrefix(subnet), addresses, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func TestIdentityPersistsAndCorruptionDoesNotRegenerate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "identity.json")
	first, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	if first[6]>>4 != 4 || first[8]&0xc0 != 0x80 {
		t.Fatal("identity is not an RFC 4122 variant UUIDv4")
	}
	second, err := LoadOrCreateIdentity(path)
	if err != nil || second != first {
		t.Fatalf("identity changed across reload: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("identity permissions: %v %v", info, err)
		}
	}
	corrupt := []byte(`{"version":1,"uuid":"invalid"}`)
	if err := os.WriteFile(path, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateIdentity(path); err == nil {
		t.Fatal("corrupt identity regenerated")
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, corrupt) {
		t.Fatal("corrupt identity was modified")
	}
}

func TestConcurrentIdentityCreation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	results := make(chan wire.UUID, 16)
	var group sync.WaitGroup
	for range 16 {
		group.Add(1)
		go func() {
			defer group.Done()
			deadline := time.Now().Add(3 * time.Second)
			for {
				id, err := LoadOrCreateIdentity(path)
				if err == nil {
					results <- id
					return
				}
				if !errors.Is(err, ErrLocked) || time.Now().After(deadline) {
					t.Error(err)
					return
				}
				time.Sleep(time.Millisecond)
			}
		}()
	}
	group.Wait()
	close(results)
	var first wire.UUID
	count := 0
	for id := range results {
		if count > 0 && id != first {
			t.Fatal("parallel creation produced multiple identities")
		}
		first = id
		count++
	}
	if count != 16 {
		t.Fatalf("only %d identities loaded", count)
	}
}

func TestLeasesSurviveRestartAndParallelAllocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	store := testStore(t, path, "10.253.240.0/24", "10.253.240.1", "10.253.240.254")
	var group sync.WaitGroup
	for index := range byte(32) {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := store.Allocate(testID(index)); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	before := store.Leases()
	if len(before) != 32 {
		t.Fatalf("%d leases, wanted 32", len(before))
	}
	seen := make(map[netip.Addr]bool)
	for _, address := range before {
		if seen[address] || address == netip.MustParseAddr("10.253.240.1") {
			t.Fatalf("duplicate or reserved address: %v", address)
		}
		seen[address] = true
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Allocate(testID(100)); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed store accepted allocation: %v", err)
	}
	reopened := testStore(t, path, "10.253.240.0/24", "10.253.240.1", "10.253.240.254")
	for index := 31; index >= 0; index-- {
		id := testID(byte(index))
		got, err := reopened.Allocate(id)
		if err != nil || got != before[id] {
			t.Fatalf("lease changed when join order reversed: %v %v", got, err)
		}
	}
	snapshot := reopened.Leases()
	delete(snapshot, testID(0))
	if len(reopened.Leases()) != 32 {
		t.Fatal("Leases exposed the internal map")
	}
}

func TestFullPoolNeverReusesOfflineLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leases.json")
	store := testStore(t, path, "10.253.240.0/29", "10.253.240.1", "10.253.240.6")
	for index := byte(0); index < 4; index++ {
		address, err := store.Allocate(testID(index))
		if err != nil || address.String() != "10.253.240."+string('2'+index) {
			t.Fatalf("unexpected pool allocation %v: %v", address, err)
		}
	}
	if _, err := store.Allocate(testID(5)); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("pool overflow returned %v", err)
	}
	if len(store.Leases()) != 4 {
		t.Fatal("failed allocation changed the lease table")
	}
}

func TestNetworkChangeReassignsAndBacksUp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leases.json")
	store := testStore(t, path, "10.253.240.0/29", "10.253.240.1", "10.253.240.6")
	for _, index := range []byte{9, 2, 5} {
		if _, err := store.Allocate(testID(index)); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := os.ReadFile(path)
	store.Close()
	next := testStore(t, path, "10.253.241.0/29", "10.253.241.1", "10.253.241.6")
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || !bytes.Equal(before, backup) {
		t.Fatalf("previous network state not backed up: %v", err)
	}
	for i, index := range []byte{2, 5, 9} {
		got := next.Leases()[testID(index)]
		expected := netip.AddrFrom4([4]byte{10, 253, 241, byte(i + 2)})
		if got != expected {
			t.Fatalf("network migration not deterministic: %v != %v", got, expected)
		}
	}
}

func TestReservedOrPinnedChangesCannotMoveLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leases.json")
	network := netip.MustParsePrefix("10.253.240.0/24")
	store := testStore(t, path, network.String())
	address, err := store.Allocate(testID(1))
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	before, _ := os.ReadFile(path)
	cases := []struct {
		reserved []netip.Addr
		pinned   map[wire.UUID]netip.Addr
	}{
		{reserved: []netip.Addr{address}},
		{pinned: map[wire.UUID]netip.Addr{testID(1): address.Next()}},
		{pinned: map[wire.UUID]netip.Addr{testID(2): address}},
	}
	for _, test := range cases {
		opened, err := Open(path, network, test.reserved, test.pinned)
		if err == nil {
			opened.Close()
			t.Fatal("same-network existing lease conflict accepted")
		}
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed reconfiguration modified state")
	}
	reopened := testStore(t, path, network.String())
	if reopened.Leases()[testID(1)] != address {
		t.Fatal("state lock or lease not preserved after error")
	}
}

func TestCorruptLeaseStateIsNotOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leases.json")
	corruptions := []string{
		`not-json`,
		`{"version":1,"version":2,"network":"10.253.240.0/24","leases":{}}`,
		`{"version":99,"network":"10.253.240.0/24","leases":{}}`,
		`{"version":1,"network":"10.253.240.0/24","leases":{"bad":"10.253.240.2"}}`,
		`{"version":1,"network":"10.253.240.0/24","leases":{"00112233-4455-4677-8899-aabbccddeeff":"192.0.2.1"}}`,
	}
	for _, corrupt := range corruptions {
		if err := os.WriteFile(path, []byte(corrupt), 0600); err != nil {
			t.Fatal(err)
		}
		if store, err := Open(path, netip.MustParsePrefix("10.253.240.0/24"), nil, nil); err == nil {
			store.Close()
			t.Fatal("corrupt state accepted")
		}
		after, _ := os.ReadFile(path)
		if string(after) != corrupt {
			t.Fatal("corrupt lease state changed")
		}
	}
}

func TestFailedCommitDoesNotPublishLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leases.json")
	store := testStore(t, path, "10.253.240.0/24")
	// A directory at the destination reliably rejects atomic replacement even
	// when the test process is root; chmod-based write failure tests do not.
	saved := path + ".saved"
	if err := os.Rename(path, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Allocate(testID(1)); err == nil {
		t.Fatal("allocation reported success after failed persistence")
	}
	if len(store.Leases()) != 0 {
		t.Fatal("failed commit published a lease")
	}
	os.Remove(path)
	os.Rename(saved, path)
	address, err := store.Allocate(testID(1))
	if err != nil || address != netip.MustParseAddr("10.253.240.1") {
		t.Fatalf("failed allocation consumed an address: %v %v", address, err)
	}
}

func TestPinnedAndIPv6Allocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leases.json")
	network := netip.MustParsePrefix("fd42:6372:6f77::/120")
	pinned := netip.MustParseAddr("fd42:6372:6f77::2")
	store, err := Open(path, network, []netip.Addr{netip.MustParseAddr("fd42:6372:6f77::1")},
		map[wire.UUID]netip.Addr{testID(1): pinned})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if got, err := store.Allocate(testID(1)); err != nil || got != pinned {
		t.Fatalf("pinned address mismatch: %v %v", got, err)
	}
	if got, err := store.Allocate(testID(2)); err != nil || got.String() != "fd42:6372:6f77::3" {
		t.Fatalf("IPv6 allocation mismatch: %v %v", got, err)
	}
}

func TestProcessLock(t *testing.T) {
	if path := os.Getenv("CROW_STATE_LOCK_HELPER"); path != "" {
		store, err := Open(path, netip.MustParsePrefix("10.253.240.0/24"), nil, nil)
		if !errors.Is(err, ErrLocked) {
			if store != nil {
				store.Close()
			}
			t.Fatalf("another process acquired an active store: %v", err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "leases.json")
	store := testStore(t, path, "10.253.240.0/24")
	command := exec.Command(os.Args[0], "-test.run=^TestProcessLock$", "-test.v")
	command.Env = append(os.Environ(), "CROW_STATE_LOCK_HELPER="+path)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("lock helper: %v\n%s", err, output)
	}
	store.Close()
	reopened := testStore(t, path, "10.253.240.0/24")
	if reopened == nil {
		t.Fatal("lock not released")
	}
}

func TestLeaseFileReadableByStandardJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leases.json")
	store := testStore(t, path, "10.253.240.0/24")
	_, err := store.Allocate(testID(1))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["network"] != "10.253.240.0/24" {
		t.Fatal("network not persisted")
	}
}
