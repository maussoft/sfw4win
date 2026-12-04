//go:build windows

package netif

import (
	"net"
	"net/netip"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// List returns the network interfaces of the computer, the connected
// ones first.
func List() ([]Interface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	kinds := adapters()
	var out []Interface
	for _, ni := range all {
		a := kinds[ni.Index]
		up := ni.Flags&net.FlagUp != 0
		if ni.Flags&net.FlagLoopback != 0 || !shown(a.ifType, a.description, up) {
			continue
		}
		i := Interface{Name: ni.Name, Kind: KindOf(a.ifType, ni.Name, a.description), Up: up}
		if addrs, err := ni.Addrs(); err == nil {
			for _, addr := range addrs {
				ipnet, ok := addr.(*net.IPNet)
				if !ok {
					continue
				}
				ip, ok := netip.AddrFromSlice(ipnet.IP)
				if !ok {
					continue
				}
				bits, _ := ipnet.Mask.Size()
				ip = ip.Unmap()
				if bits > ip.BitLen() {
					bits = ip.BitLen()
				}
				i.Addrs = append(i.Addrs, netip.PrefixFrom(ip, bits))
			}
		}
		if !up {
			i.Addrs = nil // what is left of the last time it was connected
		}
		order(i.Addrs)
		out = append(out, i)
	}
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].Up != out[b].Up {
			return out[a].Up
		}
		return strings.ToLower(out[a].Name) < strings.ToLower(out[b].Name)
	})
	return out, nil
}

type adapter struct {
	ifType      uint32
	description string
}

// adapters tells what Windows knows about the interfaces that Go does
// not pass on, by the number of the interface.
func adapters() map[int]adapter {
	out := map[int]adapter{}
	size := uint32(16 * 1024)
	for range 4 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue // size is what it takes now
		}
		if err != nil {
			return out
		}
		for a := first; a != nil; a = a.Next {
			info := adapter{ifType: a.IfType, description: windows.UTF16PtrToString(a.Description)}
			out[int(a.IfIndex)] = info
			if a.Ipv6IfIndex != 0 {
				if _, ok := out[int(a.Ipv6IfIndex)]; !ok {
					out[int(a.Ipv6IfIndex)] = info
				}
			}
		}
		return out
	}
	return out
}
