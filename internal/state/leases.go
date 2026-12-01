package state

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"sync"

	"crow/internal/wire"
)

type leaseFile struct {
	Version int               `json:"version"`
	Network string            `json:"network"`
	Leases  map[string]string `json:"leases"`
}

// Store owns an exclusive process lock for a server's durable leases.
// Leases do not expire: offline clients keep their addresses.
type Store struct {
	mu       sync.Mutex
	path     string
	network  netip.Prefix
	last     netip.Addr
	reserved map[netip.Addr]bool
	leases   map[wire.UUID]netip.Addr
	lock     *fileLock
	closed   bool
}

// Open validates existing state and applies pinned addresses. Changing the
// network preserves the list of client identities and allocates new addresses
// in deterministic UUID order, keeping the previous file at path+".bak".
func Open(path string, network netip.Prefix, reserved []netip.Addr, pinned map[wire.UUID]netip.Addr) (*Store, error) {
	if !network.IsValid() || network != network.Masked() || !network.Addr().IsGlobalUnicast() ||
		network.Addr().Is4In6() || network.Addr().Zone() != "" || network.Bits() > network.Addr().BitLen()-2 {
		return nil, errors.New("lease network must be an aligned unicast prefix with at least four addresses")
	}
	if err := preparePath(path); err != nil {
		return nil, err
	}
	lock, err := lockState(path)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			lock.close()
		}
	}()
	store := &Store{path: path, network: network, last: lastAddress(network),
		reserved: make(map[netip.Addr]bool), leases: make(map[wire.UUID]netip.Addr), lock: lock}
	for _, address := range reserved {
		if !address.IsValid() || address.Is4In6() || address.Zone() != "" {
			return nil, errors.New("invalid reserved address")
		}
		store.reserved[address] = true
	}
	for id, address := range pinned {
		if !store.usable(address) {
			return nil, errors.New("pinned address is outside the pool or reserved")
		}
		for _, other := range store.leases {
			if other == address {
				return nil, errors.New("duplicate pinned address")
			}
		}
		store.leases[id] = address
	}

	var stored leaseFile
	raw, err := readState(path, &stored)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	changedNetwork := false
	if exists {
		oldNetwork, err := netip.ParsePrefix(stored.Network)
		if stored.Version != 1 || err != nil || oldNetwork != oldNetwork.Masked() || stored.Leases == nil ||
			!oldNetwork.Addr().IsGlobalUnicast() || oldNetwork.Addr().Is4In6() ||
			oldNetwork.Addr().Zone() != "" || oldNetwork.Bits() > oldNetwork.Addr().BitLen()-2 {
			return nil, errors.New("invalid lease state version, network or lease table; restore a valid backup")
		}
		oldLeases, err := decodeLeases(stored.Leases, oldNetwork)
		if err != nil {
			return nil, err
		}
		changedNetwork = oldNetwork != network
		if changedNetwork {
			ids := sortedIDs(oldLeases)
			for _, id := range ids {
				if _, fixed := store.leases[id]; fixed {
					continue
				}
				address, err := store.available()
				if err != nil {
					return nil, err
				}
				store.leases[id] = address
			}
		} else {
			for id, address := range oldLeases {
				if !store.usable(address) {
					return nil, errors.New("existing lease conflicts with reserved addresses; change network or restore prior configuration")
				}
				if fixed, ok := pinned[id]; ok && fixed != address {
					return nil, errors.New("pinned address would move an existing lease within the same network")
				}
				for otherID, otherAddress := range store.leases {
					if otherID != id && otherAddress == address {
						return nil, errors.New("pinned address conflicts with an existing lease")
					}
				}
				store.leases[id] = address
			}
		}
	}
	if changedNetwork {
		if err := writeAtomic(path+".bak", raw); err != nil {
			return nil, fmt.Errorf("back up previous network leases: %w", err)
		}
	}
	if err := writeState(path, store.diskState(store.leases)); err != nil {
		return nil, err
	}
	success = true
	return store, nil
}

func decodeLeases(encoded map[string]string, network netip.Prefix) (map[wire.UUID]netip.Addr, error) {
	leases := make(map[wire.UUID]netip.Addr, len(encoded))
	addresses := make(map[netip.Addr]bool, len(encoded))
	for key, value := range encoded {
		id, err := wire.ParseUUID(key)
		if err != nil {
			return nil, errors.New("invalid UUID in lease state")
		}
		if _, duplicate := leases[id]; duplicate {
			return nil, errors.New("duplicate UUID in lease state")
		}
		ip, err := netip.ParseAddr(value)
		if err != nil || !network.Contains(ip) || ip == network.Addr() || ip == lastAddress(network) ||
			ip.Is4In6() || ip.Zone() != "" || addresses[ip] {
			return nil, errors.New("invalid or duplicate virtual IP in lease state")
		}
		leases[id], addresses[ip] = ip, true
	}
	return leases, nil
}

func sortedIDs(leases map[wire.UUID]netip.Addr) []wire.UUID {
	ids := make([]wire.UUID, 0, len(leases))
	for id := range leases {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	return ids
}

func (store *Store) usable(ip netip.Addr) bool {
	return ip.IsValid() && !ip.Is4In6() && ip.Zone() == "" && store.network.Contains(ip) &&
		ip != store.network.Addr() && ip != store.last && !store.reserved[ip]
}

func (store *Store) available() (netip.Addr, error) {
	used := make(map[netip.Addr]bool, len(store.leases))
	for _, address := range store.leases {
		used[address] = true
	}
	for address := store.network.Addr().Next(); address.IsValid() && address != store.last; address = address.Next() {
		if store.usable(address) && !used[address] {
			return address, nil
		}
	}
	return netip.Addr{}, ErrPoolExhausted
}

func (store *Store) diskState(leases map[wire.UUID]netip.Addr) leaseFile {
	encoded := make(map[string]string, len(leases))
	for id, address := range leases {
		encoded[id.String()] = address.String()
	}
	return leaseFile{Version: 1, Network: store.network.String(), Leases: encoded}
}

// Allocate commits a new address before returning it. Failure leaves the
// in-memory lease table unchanged. Repeated UUIDs always receive their lease.
func (store *Store) Allocate(id wire.UUID) (netip.Addr, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.closed {
		return netip.Addr{}, ErrClosed
	}
	if address, ok := store.leases[id]; ok {
		return address, nil
	}
	address, err := store.available()
	if err != nil {
		return netip.Addr{}, err
	}
	next := make(map[wire.UUID]netip.Addr, len(store.leases)+1)
	for id, existing := range store.leases {
		next[id] = existing
	}
	next[id] = address
	if err := writeState(store.path, store.diskState(next)); err != nil {
		return netip.Addr{}, err
	}
	store.leases = next
	return address, nil
}

// Leases returns a snapshot safe for the caller to modify.
func (store *Store) Leases() map[wire.UUID]netip.Addr {
	store.mu.Lock()
	defer store.mu.Unlock()
	result := make(map[wire.UUID]netip.Addr, len(store.leases))
	for id, address := range store.leases {
		result[id] = address
	}
	return result
}

func (store *Store) Close() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.closed {
		return nil
	}
	store.closed = true
	return store.lock.close()
}

func lastAddress(prefix netip.Prefix) netip.Addr {
	raw := prefix.Masked().Addr().AsSlice()
	for bit := prefix.Bits(); bit < len(raw)*8; bit++ {
		raw[bit/8] |= 1 << (7 - bit%8)
	}
	address, _ := netip.AddrFromSlice(raw)
	return address
}
