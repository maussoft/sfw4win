package listen

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/mevdschee/sfw4win/internal/firewall"
	"github.com/mevdschee/sfw4win/internal/netif"
	"github.com/mevdschee/sfw4win/internal/rule"
)

func settings(in rule.Action, on bool) firewall.Settings {
	var s firewall.Settings
	for i := range s.Profiles {
		s.Profiles[i] = firewall.Profile{Enabled: on, In: in, Out: rule.Allow}
	}
	return s
}

func TestGroup(t *testing.T) {
	list := Group(Demo())
	if len(list) != 3 {
		t.Fatalf("%d listeners, want 3: %+v", len(list), list)
	}
	node, spotify, sshd := list[0], list[1], list[2]
	if rule.Base(sshd.Program) != "sshd.exe" || len(sshd.Addrs) != 2 || !sshd.Everywhere() || sshd.Local() {
		t.Errorf("sshd: %+v", sshd)
	}
	if got := []string{sshd.Addrs[0].String(), sshd.Addrs[1].String()}; !reflect.DeepEqual(got, []string{"0.0.0.0", "::"}) {
		t.Errorf("the addresses of sshd: %q", got)
	}
	if rule.Base(node.Program) != "node.exe" || !node.Local() || node.Everywhere() {
		t.Errorf("node: %+v", node)
	}
	if spotify.Proto != rule.UDP || spotify.Port != 57621 {
		t.Errorf("spotify: %+v", spotify)
	}
	if sshd.Key() == node.Key() || (Listener{}).Local() {
		t.Error("Key or Local")
	}
}

func TestReachable(t *testing.T) {
	ifaces := netif.Demo()
	deny := settings(rule.Deny, true)
	const sshdPath = `C:\Windows\System32\OpenSSH\sshd.exe`
	sshd := Listener{Program: sshdPath, Proto: rule.TCP, Port: 22, Addrs: []netip.Addr{netip.MustParseAddr("0.0.0.0")}}
	local := Listener{Program: `C:\node.exe`, Proto: rule.TCP, Port: 3000, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}}
	lan := Listener{Program: `C:\web.exe`, Proto: rule.TCP, Port: 8080, Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.23")}}
	udp := Listener{Program: `C:\apps\Spotify.exe`, Proto: rule.UDP, Port: 57621, Addrs: []netip.Addr{netip.MustParseAddr("0.0.0.0")}}

	rules := []rule.Rule{
		{Proto: rule.TCP, LocalPort: "22", Iface: "Tailscale"},
		{Proto: rule.TCP, LocalPort: "3389", RemoteAddr: "192.168.1.0/24", Iface: "Ethernet"},
		{Proto: rule.TCP, LocalPort: "445", RemoteAddr: "192.168.1.0/24"},
		{Action: rule.Deny, LocalPort: "23"},
		{Proto: rule.TCP, LocalPort: "8000-8100", Iface: "Tailscale"},
		{Proto: rule.TCP, LocalPort: "8080", LocalAddr: "192.168.1.0/24"},
		{Dir: rule.Out, Program: sshdPath},
		{Proto: rule.TCP, LocalPort: "22", RemoteAddr: "10.0.0.0/8", Disabled: true},
	}
	tests := []struct {
		name   string
		l      Listener
		rules  []rule.Rule
		others []firewall.Foreign
		s      firewall.Settings
		want   Reach
	}{
		{"a rule for an interface", sshd, rules, nil, deny, Reach{Who: ByRule, Rules: []int{0}}},
		{"for this computer only", local, rules, nil, deny, Reach{Who: Itself}},
		{"no rule", udp, rules, nil, deny, Reach{Who: Nobody}},
		{"a rule that blocks", Listener{Program: `C:\telnetd.exe`, Proto: rule.TCP, Port: 23, Addrs: sshd.Addrs},
			append([]rule.Rule{{Proto: rule.TCP, LocalPort: "23"}}, rules...), nil, deny, Reach{Who: Blocked, Rules: []int{4}}},
		// It listens on the address of Ethernet: the rule for Tailscale
		// is not about it, the rule for that address is.
		{"an address of its own", lan, rules, nil, deny, Reach{Who: ByRule, Rules: []int{5}}},
		{"a rule of Windows", udp, rules, []firewall.Foreign{{Name: "Other"}, {Name: "Spotify Music", Program: udp.Program}}, deny,
			Reach{Who: Foreign, Foreign: "Other"}},
		{"a rule of Windows for it", udp, rules, []firewall.Foreign{{Name: "Web", Proto: rule.TCP, Ports: "80"}, {Name: "Spotify Music", Program: udp.Program}}, deny,
			Reach{Who: Foreign, Foreign: "Spotify Music"}},
		{"both", sshd, rules, []firewall.Foreign{{Name: "OpenSSH Server (sshd)", Proto: rule.TCP, Ports: "22"}}, deny,
			Reach{Who: ByRule, Rules: []int{0}, Foreign: "OpenSSH Server (sshd)"}},
		{"incoming connections are allowed", udp, rules, nil, settings(rule.Allow, true), Reach{Who: Anybody}},
		{"the firewall is off", sshd, rules, nil, settings(rule.Deny, false), Reach{Who: Anybody, Off: true}},
		{"a rule for the program", sshd, []rule.Rule{{Program: `c:\windows\system32\openssh\SSHD.exe`}, {Program: `C:\other.exe`}}, nil, deny,
			Reach{Who: ByRule, Rules: []int{0}}},
	}
	for _, tt := range tests {
		if got := Reachable(tt.l, tt.rules, tt.others, ifaces, tt.s); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

func TestHasAddr(t *testing.T) {
	a := netip.MustParseAddr("192.168.1.23")
	for list, want := range map[string]bool{
		"192.168.1.23": true, "192.168.1.0/24": true, "10.0.0.1, 192.168.1.20-192.168.1.30": true,
		"192.168.2.0/24": false, "192.168.1.24": false, "LocalSubnet": false, "": false, "192.168.1.30-192.168.1.40": false,
	} {
		if got := HasAddr(list, a); got != want {
			t.Errorf("HasAddr(%q) = %v, want %v", list, got, want)
		}
	}
}
