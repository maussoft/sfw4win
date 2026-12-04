// Package netif lists the network interfaces of the computer: the names
// that Windows gives them, which a rule can be for, their addresses and
// what kind they are.
package netif

import (
	"net/netip"
	"sort"
	"strings"
)

// The kinds of interface.
const (
	Wired     = "Wired"
	Wireless  = "Wireless"
	VPN       = "VPN"
	Virtual   = "Virtual"
	Bluetooth = "Bluetooth"
	Mobile    = "Mobile"
	Other     = "Other"
)

// Interface is a network interface.
type Interface struct {
	Name  string         // as Windows names it: "Ethernet"
	Kind  string         // Wired, Wireless, VPN, Virtual, ...
	Addrs []netip.Prefix // its addresses with the size of their networks, IPv4 first
	Up    bool           // connected
}

// Address is the address to show for the interface: the first of IPv4,
// or else of IPv6, with the size of its network. It is empty without one.
func (i Interface) Address() string {
	if len(i.Addrs) == 0 {
		return ""
	}
	return i.Addrs[0].String()
}

// Network is the network of IPv4 that the interface is in, such as
// 192.168.1.0/24. An interface with only an address of its own, as a VPN
// often has, is in none.
func (i Interface) Network() (netip.Prefix, bool) {
	for _, p := range i.Addrs {
		if p.Addr().Is4() && p.Bits() < 31 && !p.Addr().IsLinkLocalUnicast() {
			return p.Masked(), true
		}
	}
	return netip.Prefix{}, false
}

// Has reports whether an address is one of the interface.
func (i Interface) Has(addr netip.Addr) bool {
	for _, p := range i.Addrs {
		if p.Addr() == addr.WithZone("") {
			return true
		}
	}
	return false
}

// Of finds the interface that has an address.
func Of(list []Interface, addr netip.Addr) (Interface, bool) {
	for _, i := range list {
		if i.Has(addr) {
			return i, true
		}
	}
	return Interface{}, false
}

// Named finds an interface by its name. Capitals do not matter, as in
// Windows.
func Named(list []Interface, name string) (Interface, bool) {
	for _, i := range list {
		if strings.EqualFold(i.Name, name) {
			return i, true
		}
	}
	return Interface{}, false
}

// Short is a short name for an interface: "WSL" for "vEthernet (WSL)".
func Short(name string) string {
	if open := strings.Index(name, "("); open >= 0 && strings.HasSuffix(name, ")") {
		if inner := strings.TrimSpace(name[open+1 : len(name)-1]); inner != "" {
			return inner
		}
	}
	return name
}

// The kinds of interface as Windows numbers them (IANA ifType).
const (
	typeEthernet  = 6
	typePPP       = 23
	typeLoopback  = 24
	typeVirtual   = 53 // "proprietary virtual": what a VPN usually makes
	typeWireless  = 71
	typeTunnel    = 131
	typeMobileGSM = 243
	typeMobileCDM = 244
)

var (
	vpnWords     = []string{"vpn", "tailscale", "wireguard", "wintun", "tap-", "openvpn", "zerotier", "anyconnect", "fortinet", "pangp", "tunnel"}
	virtualWords = []string{"hyper-v", "vethernet", "virtual", "vmware", "wsl", "docker", "npcap", "loopback"}
)

func hasWord(text string, words []string) bool {
	for _, w := range words {
		if strings.Contains(text, w) {
			return true
		}
	}
	return false
}

// KindOf tells what kind an interface is, from the number that Windows
// has for it and from its name and description: a virtual switch and
// many a VPN say that they are a network cable.
func KindOf(ifType uint32, name, description string) string {
	text := strings.ToLower(name + " " + description)
	switch ifType {
	case typeWireless:
		return Wireless
	case typeMobileGSM, typeMobileCDM:
		return Mobile
	case typePPP, typeTunnel:
		return VPN
	case typeVirtual:
		if hasWord(text, virtualWords) && !hasWord(text, vpnWords) {
			return Virtual
		}
		return VPN
	case typeEthernet:
		switch {
		case hasWord(text, vpnWords):
			return VPN
		case hasWord(text, virtualWords):
			return Virtual
		case strings.Contains(text, "bluetooth"):
			return Bluetooth
		}
		return Wired
	}
	return Other
}

// hidden are the interfaces that Windows makes for itself and shows
// nowhere, by a word of their description.
var hidden = []string{"wi-fi direct virtual", "wan miniport", "teredo", "isatap", "6to4", "kernel debug", "ip-https"}

// shown reports whether an interface belongs in the list.
func shown(ifType uint32, description string, up bool) bool {
	if ifType == typeLoopback {
		return false
	}
	return up || !hasWord(strings.ToLower(description), hidden)
}

// order sorts the addresses of an interface: IPv4 first, and of IPv6 the
// addresses that only count on the link last.
func order(addrs []netip.Prefix) {
	rank := func(p netip.Prefix) int {
		switch {
		case p.Addr().Is4():
			return 0
		case p.Addr().IsLinkLocalUnicast():
			return 2
		}
		return 1
	}
	sort.SliceStable(addrs, func(a, b int) bool { return rank(addrs[a]) < rank(addrs[b]) })
}

// Demo are the interfaces of "sfw4win --demo".
func Demo() []Interface {
	p := netip.MustParsePrefix
	return []Interface{
		{Name: "Ethernet", Kind: Wired, Up: true, Addrs: []netip.Prefix{p("192.168.1.23/24")}},
		{Name: "Wi-Fi", Kind: Wireless},
		{Name: "Tailscale", Kind: VPN, Up: true, Addrs: []netip.Prefix{p("100.101.2.3/32")}},
		{Name: "vEthernet (WSL)", Kind: Virtual, Up: true, Addrs: []netip.Prefix{p("172.20.0.1/20")}},
	}
}
