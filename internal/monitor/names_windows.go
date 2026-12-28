//go:build windows

package monitor

import (
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The log tells the address that a program wanted to reach and not the
// name that it asked for. Windows remembers for a while which addresses
// it found for which names: the list that "ipconfig /displaydns" shows.
// The names come from there. Nothing is asked of the network, so a name
// that Windows forgot, or that the program never looked up, stays
// unknown.

var (
	dnsapi                   = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsGetCacheDataTable = dnsapi.NewProc("DnsGetCacheDataTable")
	procDnsFree              = dnsapi.NewProc("DnsFree")
)

const (
	dnsQueryNoWire   = 0x10 // DNS_QUERY_NO_WIRE_QUERY: only what Windows remembers
	dnsFreeFlat      = 0
	dnsFreeRecords   = 1
	dnsTypeA         = 1
	dnsTypeAAAA      = 28
	maxNames         = 4096
	maxCachedLookups = 512
	// namesEvery is how long the names are kept before Windows is asked
	// again for an address that is not among them.
	namesEvery = 3 * time.Second
)

// dnsCacheEntry is an entry of the list of DnsGetCacheDataTable.
type dnsCacheEntry struct {
	next  *dnsCacheEntry
	name  *uint16
	kind  uint16
	_     uint16
	flags uint32
}

// names finds the name that belongs to an address.
type names struct {
	mu     sync.Mutex
	byAddr map[string]string
	read   time.Time
}

// lookup returns the name that a program looked up and that gave this
// address, or the empty string.
func (n *names) lookup(addr string) string {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return ""
	}
	key := ip.Unmap().WithZone("").String()
	n.mu.Lock()
	defer n.mu.Unlock()
	if name, ok := n.byAddr[key]; ok {
		return name
	}
	if time.Since(n.read) < namesEvery {
		return ""
	}
	n.read = time.Now()
	if n.byAddr == nil || len(n.byAddr) > maxNames {
		n.byAddr = map[string]string{}
	}
	for addr, name := range cachedNames() {
		n.byAddr[addr] = name
	}
	return n.byAddr[key]
}

// cachedNames reads what Windows remembers: the addresses of every name
// that was looked up a short while ago.
func cachedNames() map[string]string {
	out := map[string]string{}
	if procDnsGetCacheDataTable.Find() != nil || procDnsFree.Find() != nil {
		return out
	}
	var head *dnsCacheEntry
	if r, _, _ := procDnsGetCacheDataTable.Call(uintptr(unsafe.Pointer(&head))); r == 0 {
		return out
	}
	type query struct {
		name string
		kind uint16
	}
	var queries []query
	for e := head; e != nil; {
		next := e.next
		if e.name != nil {
			if (e.kind == dnsTypeA || e.kind == dnsTypeAAAA) && len(queries) < maxCachedLookups {
				queries = append(queries, query{windows.UTF16PtrToString(e.name), e.kind})
			}
			procDnsFree.Call(uintptr(unsafe.Pointer(e.name)), dnsFreeFlat)
		}
		procDnsFree.Call(uintptr(unsafe.Pointer(e)), dnsFreeFlat)
		e = next
	}
	for _, q := range queries {
		var records *windows.DNSRecord
		if windows.DnsQuery(q.name, q.kind, dnsQueryNoWire, nil, &records, nil) != nil || records == nil {
			continue
		}
		// The answer has the other names of the server too; every
		// address in it is one that the program got for the name it
		// asked for.
		for r := records; r != nil; r = r.Next {
			var ip netip.Addr
			switch r.Type {
			case dnsTypeA:
				ip = netip.AddrFrom4([4]byte(r.Data[:4]))
			case dnsTypeAAAA:
				ip = netip.AddrFrom16([16]byte(r.Data[:16]))
			default:
				continue
			}
			if key := ip.String(); out[key] == "" {
				out[key] = q.name
			}
		}
		windows.DnsRecordListFree(records, dnsFreeRecords)
	}
	return out
}

// created tells when the file of a program was made, or the zero time.
func created(path string) time.Time {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return time.Time{}
	}
	var data windows.Win32FileAttributeData
	if windows.GetFileAttributesEx(p, windows.GetFileExInfoStandard, (*byte)(unsafe.Pointer(&data))) != nil {
		return time.Time{}
	}
	if data.CreationTime.HighDateTime == 0 && data.CreationTime.LowDateTime == 0 {
		return time.Time{}
	}
	return time.Unix(0, data.CreationTime.Nanoseconds())
}

// Created tells when the file of a program was made, or the zero time when
// that cannot be read, as when the file is gone.
func Created(path string) time.Time { return created(path) }
