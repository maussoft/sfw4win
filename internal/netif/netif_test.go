package netif

import (
	"net/netip"
	"testing"
)

func TestKindOf(t *testing.T) {
	tests := []struct {
		ifType            uint32
		name, description string
		want              string
	}{
		{6, "Ethernet", "Intel(R) Ethernet Connection I219-V", Wired},
		{71, "Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz", Wireless},
		{6, "vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", Virtual},
		{6, "VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter for VMnet8", Virtual},
		{53, "Tailscale", "Tailscale Tunnel", VPN},
		{53, "wg0", "WireGuard Tunnel", VPN},
		{6, "OpenVPN TAP-Windows6", "TAP-Windows Adapter V9", VPN},
		{131, "Teredo Tunneling Pseudo-Interface", "Microsoft Teredo Tunneling Adapter", VPN},
		{6, "Bluetooth Network Connection", "Bluetooth Device (Personal Area Network)", Bluetooth},
		{243, "Cellular", "Generic Mobile Broadband Adapter", Mobile},
		{1, "Something", "", Other},
	}
	for _, tt := range tests {
		if got := KindOf(tt.ifType, tt.name, tt.description); got != tt.want {
			t.Errorf("KindOf(%d, %q, %q) = %q, want %q", tt.ifType, tt.name, tt.description, got, tt.want)
		}
	}
}

func TestShown(t *testing.T) {
	if shown(24, "Software Loopback Interface 1", true) {
		t.Error("the loopback interface is shown")
	}
	if shown(71, "Microsoft Wi-Fi Direct Virtual Adapter #2", false) {
		t.Error("an interface that Windows hides is shown")
	}
	if !shown(71, "Intel(R) Wi-Fi 6 AX201 160MHz", false) || !shown(6, "Hyper-V Virtual Ethernet Adapter", true) {
		t.Error("an interface of the user is not shown")
	}
}

func TestInterface(t *testing.T) {
	list := Demo()
	eth, ok := Named(list, "ethernet")
	if !ok || eth.Address() != "192.168.1.23/24" {
		t.Fatalf("Ethernet: %+v, %v", eth, ok)
	}
	if n, ok := eth.Network(); !ok || n.String() != "192.168.1.0/24" {
		t.Errorf("the network of Ethernet: %v, %v", n, ok)
	}
	vpn, _ := Named(list, "Tailscale")
	if _, ok := vpn.Network(); ok {
		t.Error("an address of its own is a network")
	}
	wifi, _ := Named(list, "Wi-Fi")
	if wifi.Address() != "" || wifi.Up {
		t.Errorf("Wi-Fi: %+v", wifi)
	}
	if got, ok := Of(list, netip.MustParseAddr("172.20.0.1")); !ok || got.Name != "vEthernet (WSL)" {
		t.Errorf("Of: %+v, %v", got, ok)
	}
	if _, ok := Of(list, netip.MustParseAddr("10.0.0.1")); ok {
		t.Error("Of finds an address that no interface has")
	}
	if Short("vEthernet (WSL)") != "WSL" || Short("Ethernet") != "Ethernet" || Short("Odd ()") != "Odd ()" {
		t.Error("Short")
	}
	addrs := []netip.Prefix{netip.MustParsePrefix("fe80::1/64"), netip.MustParsePrefix("2001:db8::1/64"), netip.MustParsePrefix("10.0.0.2/8")}
	order(addrs)
	if addrs[0].String() != "10.0.0.2/8" || addrs[2].String() != "fe80::1/64" {
		t.Errorf("order: %v", addrs)
	}
}
