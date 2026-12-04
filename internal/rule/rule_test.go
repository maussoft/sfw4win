package rule

import (
	"reflect"
	"strings"
	"testing"
)

// split cuts a command line into words; double quotes keep a path with
// spaces together, as the shell does.
func split(s string) []string {
	var words []string
	var cur strings.Builder
	quoted, has := false, false
	for _, c := range s {
		switch {
		case c == '"':
			quoted, has = !quoted, true
		case c == ' ' && !quoted:
			if has {
				words = append(words, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(c)
			has = true
		}
	}
	if has {
		words = append(words, cur.String())
	}
	return words
}

func TestParse(t *testing.T) {
	const app = `C:\Program Files\App\app.exe`
	tests := []struct {
		in   string
		want Rule
		out  string // what String gives, when not the input
	}{
		{"allow 22/tcp", Rule{Proto: TCP, LocalPort: "22"}, ""},
		{"allow 22", Rule{LocalPort: "22"}, ""},
		{"allow in 22/tcp", Rule{Proto: TCP, LocalPort: "22"}, "allow 22/tcp"},
		{"allow ssh", Rule{Proto: TCP, LocalPort: "22"}, "allow 22/tcp"},
		{"allow dns", Rule{LocalPort: "53"}, "allow 53"},
		{"allow 80,443/tcp", Rule{Proto: TCP, LocalPort: "80,443"}, ""},
		{"allow 6000:6007/udp", Rule{Proto: UDP, LocalPort: "6000-6007"}, ""},
		{"deny out 25/tcp", Rule{Action: Deny, Dir: Out, Proto: TCP, RemotePort: "25"}, ""},
		{`deny out from C:\tools\app.exe`, Rule{Action: Deny, Dir: Out, Program: `C:\tools\app.exe`}, ""},
		{`deny out from "` + app + `"`, Rule{Action: Deny, Dir: Out, Program: app}, ""},
		{`allow out C:\tools\app.exe`, Rule{Dir: Out, Program: `C:\tools\app.exe`}, `allow out from C:\tools\app.exe`},
		{`allow out app C:\tools\setup.exe`, Rule{Dir: Out, Program: `C:\tools\setup.exe`}, `allow out from C:\tools\setup.exe`},
		{`allow in to C:\tools\app.exe`, Rule{Program: `C:\tools\app.exe`}, ""},
		{`allow in proto tcp to C:\tools\app.exe port 8080`, Rule{Proto: TCP, Program: `C:\tools\app.exe`, LocalPort: "8080"}, ""},
		{"allow from 192.168.1.0/24", Rule{RemoteAddr: "192.168.1.0/24"}, "allow in from 192.168.1.0/24"},
		{"allow proto tcp from 192.168.1.0/24 to any port 3389", Rule{Proto: TCP, RemoteAddr: "192.168.1.0/24", LocalPort: "3389"},
			"allow in proto tcp from 192.168.1.0/24 to any port 3389"},
		{"allow in proto udp from any port 53", Rule{Proto: UDP, RemotePort: "53"}, ""},
		{"deny out to 10.0.0.1", Rule{Action: Deny, Dir: Out, RemoteAddr: "10.0.0.1"}, ""},
		{"deny out proto tcp to 10.0.0.0/8 port 80,443", Rule{Action: Deny, Dir: Out, Proto: TCP, RemoteAddr: "10.0.0.0/8", RemotePort: "80,443"}, ""},
		{`deny out proto tcp from C:\tools\app.exe to any port 443`, Rule{Action: Deny, Dir: Out, Proto: TCP, Program: `C:\tools\app.exe`, RemotePort: "443"}, ""},
		{`allow in to 192.168.1.5 app C:\tools\app.exe`, Rule{Program: `C:\tools\app.exe`, LocalAddr: "192.168.1.5"}, ""},
		{"allow in proto tcp to any", Rule{Proto: TCP}, ""},
		{"allow in to any", Rule{}, ""},
		{"allow out from System", Rule{Dir: Out, Program: "System"}, ""},
		{"allow in on Ethernet 22/tcp", Rule{Proto: TCP, LocalPort: "22", Iface: "Ethernet"}, "allow in on Ethernet proto tcp to any port 22"},
		{"allow on Ethernet 22", Rule{LocalPort: "22", Iface: "Ethernet"}, "allow in on Ethernet to any port 22"},
		{"allow in on Ethernet from 192.168.1.0/24 to any port 22 proto tcp", Rule{Proto: TCP, LocalPort: "22", RemoteAddr: "192.168.1.0/24", Iface: "Ethernet"},
			"allow in on Ethernet proto tcp from 192.168.1.0/24 to any port 22"},
		{`allow in on "vEthernet (WSL)" from 172.20.0.0/20`, Rule{RemoteAddr: "172.20.0.0/20", Iface: "vEthernet (WSL)"}, ""},
		{"allow in on Tailscale", Rule{Iface: "Tailscale"}, ""},
		{"deny out on Wi-Fi to 10.0.0.1", Rule{Action: Deny, Dir: Out, RemoteAddr: "10.0.0.1", Iface: "Wi-Fi"}, ""},
		{`deny out on Wi-Fi from C:\tools\app.exe`, Rule{Action: Deny, Dir: Out, Program: `C:\tools\app.exe`, Iface: "Wi-Fi"}, ""},
		{"allow in on any 22/tcp", Rule{Proto: TCP, LocalPort: "22"}, "allow 22/tcp"},
	}
	for _, tt := range tests {
		words := split(tt.in)
		action := Allow
		if words[0] == "deny" {
			action = Deny
		}
		tt.want.Action = action
		got, err := Parse(action, words[1:])
		if err != nil {
			t.Errorf("%s: %v", tt.in, err)
			continue
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", tt.in, got, tt.want)
		}
		out := tt.out
		if out == "" {
			out = tt.in
		}
		if s := got.String(); s != out {
			t.Errorf("%s: String gives %q, want %q", tt.in, s, out)
		}
		// What String gives must read back as the same rule.
		back := split(got.String())
		again, err := Parse(action, back[1:])
		if err != nil || !reflect.DeepEqual(again, got) {
			t.Errorf("%s: %q reads back as %+v (%v)", tt.in, got.String(), again, err)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{
		"",
		"in",
		"on",
		"in on",
		"in on any",
		"in on Ethernet,Wi-Fi 22",
		"in on Ethernet nonsense",
		"22/icmp",
		"0",
		"70000/tcp",
		"10:5/tcp",
		"ssh/udp",
		"22/tcp extra",
		"from",
		"from 300.1.1.1",
		"from 10.0.0.1 from 10.0.0.2",
		"port 22",
		"proto tcp port 22",
		"from 10.0.0.1 port 1 port 2",
		`in from C:\tools\app.exe`,           // the program is at the other end
		`out to C:\tools\app.exe`,            // the same
		`out from C:\tools\app.exe tree`,     // no such word
		`out C:\tools\app.exe tree`,          // the same
		`out from C:\a.exe app C:\b.exe`,     // two programs
		`out from C:\tools\app.exe nonsense`, // unknown word
	} {
		if r, err := Parse(Allow, split(in)); err == nil {
			t.Errorf("%q: no error, got %+v", in, r)
		}
	}
}

func TestNormAddr(t *testing.T) {
	tests := map[string]string{
		"any":                                   "",
		"*":                                     "",
		"Anywhere":                              "",
		"10.0.0.1":                              "10.0.0.1",
		"10.0.0.1/32":                           "10.0.0.1",
		"192.168.1.7/24":                        "192.168.1.0/24",
		"192.168.1.0/255.255.255.0":             "192.168.1.0/24",
		"10.0.0.1/255.255.255.255":              "10.0.0.1",
		"10.0.0.1-10.0.0.9":                     "10.0.0.1-10.0.0.9",
		"10.0.0.1-10.0.0.1":                     "10.0.0.1",
		"fe80::/64":                             "fe80::/64",
		"::1/128":                               "::1",
		"localsubnet":                           "LocalSubnet",
		"10.0.0.1, 192.168.1.0/24":              "10.0.0.1,192.168.1.0/24",
		"10.0.0.1,*":                            "",
		"LocalSubnet,10.0.0.0/255.0.0.0":        "LocalSubnet,10.0.0.0/8",
		"2001:db8::1":                           "2001:db8::1",
		"192.168.1.0/255.255.255.128":           "192.168.1.0/25",
		"172.16.0.0/255.240.0.0":                "172.16.0.0/12",
		"0.0.0.0/0.0.0.0":                       "0.0.0.0/0",
		"192.168.1.10-192.168.1.20,DNS":         "192.168.1.10-192.168.1.20,DNS",
		"2001:db8::/32,2001:db8::1-2001:db8::9": "2001:db8::/32,2001:db8::1-2001:db8::9",
	}
	for in, want := range tests {
		got, err := NormAddr(in)
		if err != nil || got != want {
			t.Errorf("NormAddr(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"nonsense", "10.0.0", "10.0.0.1/33", "10.0.0.1/255.0.255.0", "10.0.0.9-10.0.0.1", "10.0.0.1-::1", "fe80::/255.0.0.0"} {
		if got, err := NormAddr(in); err == nil {
			t.Errorf("NormAddr(%q) = %q, want an error", in, got)
		}
	}
}

func TestNormPorts(t *testing.T) {
	tests := map[string]string{"22": "22", " 80 , 443 ": "80,443", "6000:6007": "6000-6007", "6000-6007,22": "6000-6007,22", "any": "", "*": "", "022": "22"}
	for in, want := range tests {
		got, err := NormPorts(in)
		if err != nil || got != want {
			t.Errorf("NormPorts(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"0", "65536", "a", "1-", "-5", "5:1", "1,,2"} {
		if got, err := NormPorts(in); err == nil {
			t.Errorf("NormPorts(%q) = %q, want an error", in, got)
		}
	}
}

func TestColumns(t *testing.T) {
	tests := []struct {
		r                Rule
		to, action, from string
	}{
		{Rule{Proto: TCP, LocalPort: "22"}, "22/tcp", "ALLOW IN", "Anywhere"},
		{Rule{LocalPort: "53"}, "53", "ALLOW IN", "Anywhere"},
		{Rule{Proto: UDP, LocalPort: "6000-6007"}, "6000:6007/udp", "ALLOW IN", "Anywhere"},
		{Rule{Proto: TCP, LocalPort: "3389", RemoteAddr: "192.168.1.0/24"}, "3389/tcp", "ALLOW IN", "192.168.1.0/24"},
		{Rule{Action: Deny, Dir: Out, Proto: TCP, RemotePort: "25"}, "25/tcp", "DENY OUT", "Anywhere"},
		{Rule{Action: Deny, Dir: Out, Program: `C:\tools\app.exe`}, "Anywhere", "DENY OUT", `C:\tools\app.exe`},
		{Rule{Dir: Out, Program: `C:\tools\app.exe`, SignedBy: "Example Corp"}, "Anywhere", "ALLOW OUT", `C:\tools\app.exe (signed by Example Corp)`},
		{Rule{Program: `C:\tools\app.exe`, Proto: TCP, LocalPort: "8080"}, `C:\tools\app.exe 8080/tcp`, "ALLOW IN", "Anywhere"},
		{Rule{Proto: TCP}, "Anywhere/tcp", "ALLOW IN", "Anywhere"},
		{Rule{Proto: TCP, LocalPort: "22", Disabled: true}, "22/tcp", "ALLOW IN (off)", "Anywhere"},
	}
	for _, tt := range tests {
		to, action, from := tt.r.Columns()
		if to != tt.to || action != tt.action || from != tt.from {
			t.Errorf("%+v: got %q %q %q, want %q %q %q", tt.r, to, action, from, tt.to, tt.action, tt.from)
		}
	}
}

func TestExpandAndMerge(t *testing.T) {
	dns := Rule{LocalPort: "53"}
	both := Expand(dns)
	if len(both) != 2 || both[0].Proto != TCP || both[1].Proto != UDP {
		t.Fatalf("Expand: %+v", both)
	}
	if got := Expand(Rule{Proto: TCP, LocalPort: "22"}); len(got) != 1 {
		t.Errorf("Expand of a TCP rule: %+v", got)
	}
	if got := Expand(Rule{Dir: Out, Program: `C:\a.exe`}); len(got) != 1 || got[0].Proto != AnyProto {
		t.Errorf("Expand of a program rule: %+v", got)
	}

	ssh := Rule{Proto: TCP, LocalPort: "22"}
	app := Rule{Dir: Out, Program: `C:\tools\App.exe`}
	zed := Rule{Dir: Out, Action: Deny, Program: `C:\tools\zed.exe`}
	udpOnly := Rule{Proto: UDP, LocalPort: "123"}
	in := []Rule{zed, both[1], ssh, app, udpOnly, both[0]}
	want := []Rule{ssh, dns, udpOnly, app, zed}
	if got := Merge(in); !reflect.DeepEqual(got, want) {
		t.Errorf("Merge:\n got %+v\nwant %+v", got, want)
	}

	// A pair of which one half is switched off stays a pair.
	off := both[1]
	off.Disabled = true
	if got := Merge([]Rule{both[0], off}); len(got) != 2 {
		t.Errorf("Merge of a half disabled pair: %+v", got)
	}
}

func TestSameTarget(t *testing.T) {
	a := Rule{Dir: Out, Program: `C:\Tools\App.exe`}
	b := Rule{Dir: Out, Action: Deny, Program: `c:\tools\app.exe`}
	if !a.SameTarget(b) || a.Equal(b) {
		t.Errorf("SameTarget %v, Equal %v", a.SameTarget(b), a.Equal(b))
	}
	// The rule that was added for a publisher is another rule than the
	// one that the user made.
	c := a
	c.SignedBy = "Example Corp"
	if !a.SameTarget(c) || a.Equal(c) {
		t.Errorf("signed: SameTarget %v, Equal %v", a.SameTarget(c), a.Equal(c))
	}
	if !a.ProgramOnly() || (Rule{Program: `C:\a.exe`, Proto: TCP}).ProgramOnly() || (Rule{}).ProgramOnly() {
		t.Error("ProgramOnly")
	}
	// The same port on another interface is another rule.
	d := Rule{Proto: TCP, LocalPort: "22", Iface: "Ethernet"}
	e := Rule{Proto: TCP, LocalPort: "22", Iface: "ethernet"}
	if d.SameTarget(Rule{Proto: TCP, LocalPort: "22"}) || !d.SameTarget(e) || (Rule{Dir: Out, Program: `C:\a.exe`, Iface: "Wi-Fi"}).ProgramOnly() {
		t.Error("the interface of a rule")
	}
	if Base(`C:\Program Files\App\app.exe`) != "app.exe" || Base("System") != "System" || Base("") != "" {
		t.Error("Base")
	}
}
