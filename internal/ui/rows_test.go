package ui

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/maussoft/sfw4win/internal/firewall"
	"github.com/maussoft/sfw4win/internal/listen"
	"github.com/maussoft/sfw4win/internal/monitor"
	"github.com/maussoft/sfw4win/internal/netif"
	"github.com/maussoft/sfw4win/internal/rule"
)

var now = time.Date(2026, 12, 3, 14, 2, 30, 0, time.Local)

// demoEntries are the programs that wait in "sfw4win --demo", as the
// design of the window has them.
func demoEntries(t *testing.T) []monitor.Entry {
	t.Helper()
	tr := monitor.NewTracker()
	tr.Now = func() time.Time { return now }
	rules, trusted := monitor.DemoRules(), append([]string{firewall.WindowsPublisher}, monitor.DemoPublishers...)
	for _, ev := range monitor.DemoEvents(tr.Procs, now) {
		tr.Blocked(ev, rules, trusted)
	}
	return tr.Entries()
}

func TestWaitingRow(t *testing.T) {
	list := demoEntries(t)
	want := [][4]string{
		{"photo-editor-setup.exe", "Not signed · in Downloads · new today", "dl.photo-editor.example :443", "14:02"},
		{"powershell.exe", "Runs scripts · started by photo-editor-setup.exe", "192.0.2.44 :443 (no name)", "14:02"},
		{"notes.exe", "Signed by Notes Software Ltd", "sync.notes.example :443", "13:58"},
	}
	if len(list) != len(want) {
		t.Fatalf("%d programs wait, want %d", len(list), len(want))
	}
	for i, e := range list {
		if got := waitingRow(e, now); got != want[i] {
			t.Errorf("row %d:\n got %q\nwant %q", i, got, want[i])
		}
	}
	for i, note := range []string{
		"Not signed, so no publisher to trust",
		"Runs scripts, so Allow is for this program only",
		"Allow trusts Notes Software Ltd and all its programs",
	} {
		if got := allowNote(list[i]); got != note {
			t.Errorf("note %d: %q, want %q", i, got, note)
		}
	}

	e := monitor.Entry{Program: `C:\Windows\System32\svchost.exe`, Publisher: "Microsoft Windows", Detail: "Windows Update",
		RemoteAddr: "2001:db8::1", RemotePort: 53, Proto: "UDP"}
	if got, want := waitingRow(e, now), [4]string{"svchost.exe (Windows Update)", "Signed by Microsoft Windows", "2001:db8::1 :53 udp (no name)", ""}; got != want {
		t.Errorf("row %q, want %q", got, want)
	}
	e = monitor.Entry{Program: `C:\Users\me\AppData\Local\Temp\x\curl.exe`, Tool: true, Chain: []string{`C:\a\run.cmd`}}
	if got := why(e, now); got != "Not signed · connects for others · in a temporary folder · started by run.cmd" {
		t.Errorf("why: %q", got)
	}
	if got := wanted(monitor.Entry{}); got != "" {
		t.Errorf("wanted nothing: %q", got)
	}
	for n, want := range map[int]string{0: "no program waits", 1: "1 program", 3: "3 programs, the ones to check first on top"} {
		if got := waitingText(n); got != want {
			t.Errorf("waitingText(%d) = %q", n, got)
		}
	}
}

func TestOutgoingItems(t *testing.T) {
	// The demo, after the program of Windows that it blocks got its rule.
	demo := append(monitor.DemoRules(), monitor.Derived(`C:\Windows\System32\wermgr.exe`, "Microsoft Windows"))
	items := outgoingItems(rule.Merge(demo), []string{"Microsoft Windows", "Mozilla Corporation"})
	var rows [][3]string
	for _, it := range items {
		rows = append(rows, it.row())
	}
	want := [][3]string{
		{"Trusted publishers · 2", "", ""},
		{indent + "Microsoft Windows", "Allowed", "4 programs, svchost.exe among them"},
		{indent + "Mozilla Corporation", "Allowed", "crashreporter.exe, firefox.exe, updater.exe"},
		{"Your rules · 2", "", ""},
		{indent + "reporter.exe", "Blocked", `C:\Program Files\Telemetry\reporter.exe`},
		{indent + "ssh.exe", "Allowed", `C:\Program Files\Git\usr\bin\ssh.exe`},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("rows:\n got %q\nwant %q", rows, want)
	}
	keys := map[string]bool{}
	for _, it := range items {
		keys[it.key()] = true
	}
	if len(keys) != len(items) {
		t.Errorf("%d keys for %d lines", len(keys), len(items))
	}

	// A rule of a publisher that is not trusted, or that blocks, is a
	// rule of the user. So is a rule that is not for a whole program.
	other := rule.ForProgram(rule.Allow, `C:\App\app.exe`)
	other.SignedBy = "Example Corp"
	blocked := rule.ForProgram(rule.Deny, `C:\Windows\System32\curl.exe`)
	blocked.SignedBy = "Microsoft Windows"
	off := rule.ForProgram(rule.Allow, `C:\App\off.exe`)
	off.Disabled = true
	items = outgoingItems([]rule.Rule{other, blocked, off, {Dir: rule.Out, Action: rule.Deny, Proto: rule.TCP, RemotePort: "25"},
		{Proto: rule.TCP, LocalPort: "22"}}, []string{"Microsoft Windows"})
	rows = rows[:0]
	for _, it := range items {
		rows = append(rows, it.row())
	}
	want = [][3]string{
		{"Trusted publishers · 1", "", ""},
		{indent + "Microsoft Windows", "Allowed", "none of its programs connected yet"},
		{"Your rules · 4", "", ""},
		{indent + "app.exe", "Allowed", `C:\App\app.exe  (signed by Example Corp)`},
		{indent + "curl.exe", "Blocked", `C:\Windows\System32\curl.exe  (signed by Microsoft Windows)`},
		{indent + "off.exe", "Allowed (off)", `C:\App\off.exe`},
		{indent + "to 25/tcp", "Blocked", "from anywhere"},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("rows:\n got %q\nwant %q", rows, want)
	}
	if got := outgoingItems([]rule.Rule{{Proto: rule.TCP, LocalPort: "22"}}, nil); len(got) != 0 {
		t.Errorf("lines without outgoing rules: %+v", got)
	}
}

func TestIncomingRows(t *testing.T) {
	ifaces := netif.Demo()
	var rows [][4]string
	var choices []string
	for _, i := range ifaces {
		rows = append(rows, ifaceRow(i))
		choices = append(choices, ifaceChoice(i))
	}
	if want := [][4]string{
		{"Ethernet", "192.168.1.23/24", "Wired", "Connected"},
		{"Wi-Fi", "none", "Wireless", "Not connected"},
		{"Tailscale", "100.101.2.3/32", "VPN", "Connected"},
		{"vEthernet (WSL)", "172.20.0.1/20", "Virtual", "Connected"},
	}; !reflect.DeepEqual(rows, want) {
		t.Errorf("interfaces:\n got %q\nwant %q", rows, want)
	}
	if want := []string{"Ethernet · 192.168.1.23/24", "Wi-Fi · not connected", "Tailscale · 100.101.2.3", "vEthernet (WSL) · 172.20.0.1/20"}; !reflect.DeepEqual(choices, want) {
		t.Errorf("choices: %q", choices)
	}
	if got, want := fillIns(ifaces), []fillIn{{"Anywhere", ""}, {"192.168.1.0/24 (Ethernet)", "192.168.1.0/24"}, {"172.20.0.0/20 (WSL)", "172.20.0.0/20"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("fillIns: %+v", got)
	}

	rules := rule.Merge(monitor.DemoRules())
	var in [][5]string
	for i, r := range rules {
		if r.Dir == rule.In {
			in = append(in, incomingRow(i+1, r))
		}
	}
	if want := [][5]string{
		{"1", "22/tcp", "ALLOW IN", "Anywhere", "Tailscale"},
		{"2", "23", "DENY IN", "Anywhere", "Any"},
		{"3", "445/tcp", "ALLOW IN", "192.168.1.0/24", "Any"},
		{"4", "3389/tcp", "ALLOW IN", "192.168.1.0/24", "Ethernet"},
	}; !reflect.DeepEqual(in, want) {
		t.Errorf("incoming rules:\n got %q\nwant %q", in, want)
	}

	// The programs that listen, as the design has them.
	var s firewall.Settings
	for i := range s.Profiles {
		s.Profiles[i] = firewall.Profile{Enabled: true, In: rule.Deny, Out: rule.Deny}
	}
	var listening [][4]string
	var nobody []bool
	for _, l := range listen.Group(listen.Demo()) {
		text, dim := reachText(listen.Reachable(l, rules, nil, ifaces, s), rules)
		listening = append(listening, listenRow(l, ifaces, text))
		nobody = append(nobody, dim)
	}
	if want := [][4]string{
		{"node.exe", "3000/tcp", "This computer only (127.0.0.1)", "Nothing else, no rule needed"},
		{"Spotify.exe", "57621/udp", "All interfaces (0.0.0.0)", "Nobody, no rule"},
		{"sshd.exe", "22/tcp", "All interfaces (0.0.0.0, ::)", "Anywhere on Tailscale, by rule 1"},
	}; !reflect.DeepEqual(listening, want) || !reflect.DeepEqual(nobody, []bool{true, true, false}) {
		t.Errorf("listening:\n got %q %v\nwant %q", listening, nobody, want)
	}
}

func TestReachText(t *testing.T) {
	rules := []rule.Rule{
		{Proto: rule.TCP, LocalPort: "22", Iface: "Tailscale"},
		{Proto: rule.TCP, LocalPort: "22", RemoteAddr: "192.168.1.0/24"},
		{Proto: rule.TCP, LocalPort: "22", RemoteAddr: "10.0.0.0/8", Iface: "Ethernet"},
		{Action: rule.Deny, LocalPort: "23"},
	}
	for _, c := range []struct {
		reach  listen.Reach
		want   string
		nobody bool
	}{
		{listen.Reach{Who: listen.ByRule, Rules: []int{1}}, "192.168.1.0/24, by rule 2", false},
		{listen.Reach{Who: listen.ByRule, Rules: []int{0, 1}}, "Anywhere on Tailscale, 192.168.1.0/24, by rules 1 and 2", false},
		{listen.Reach{Who: listen.ByRule, Rules: []int{0, 1, 2}}, "Anywhere on Tailscale, 192.168.1.0/24, more, by rules 1, 2 and 3", false},
		{listen.Reach{Who: listen.ByRule, Rules: []int{0}, Foreign: "OpenSSH"}, "Anywhere on Tailscale, by rule 1, and by a rule of Windows", false},
		{listen.Reach{Who: listen.Blocked, Rules: []int{3}}, "Nobody, by rule 4", true},
		{listen.Reach{Who: listen.Foreign, Foreign: "Spotify Music"}, "By a rule of Windows: Spotify Music", false},
		{listen.Reach{Who: listen.Anybody}, "Anywhere, incoming connections are allowed", false},
		{listen.Reach{Who: listen.Anybody, Off: true}, "Anywhere, the firewall is off", false},
	} {
		if got, nobody := reachText(c.reach, rules); got != c.want || nobody != c.nobody {
			t.Errorf("%+v: %q %v, want %q", c.reach, got, nobody, c.want)
		}
	}
	a := netip.MustParseAddr
	lan := listen.Listener{Addrs: []netip.Addr{a("192.168.1.23"), a("10.9.9.9")}}
	if got := listeningOn(lan, netif.Demo()); got != "Ethernet (192.168.1.23), 10.9.9.9" {
		t.Errorf("listeningOn: %q", got)
	}
	if got := listeningOn(listen.Listener{Addrs: []netip.Addr{a("127.0.0.1"), a("::1")}}, nil); got != "This computer only (127.0.0.1, ::1)" {
		t.Errorf("listeningOn: %q", got)
	}
}

func TestStatus(t *testing.T) {
	var on, off, some firewall.Settings
	for i := range on.Profiles {
		on.Profiles[i] = firewall.Profile{Enabled: true, In: rule.Deny, Out: rule.Deny}
		off.Profiles[i] = firewall.Profile{In: rule.Deny, Out: rule.Allow}
	}
	some = on
	some.Profiles[0].Enabled = false
	for _, c := range []struct {
		s        firewall.Settings
		day      monitor.Day
		watching bool
		want     string
	}{
		{on, monitor.Day{Blocked: 312}, true, "Windows Defender Firewall on · 312 connections blocked today, all by rules"},
		{on, monitor.Day{Blocked: 312, NoRule: 7}, true, "Windows Defender Firewall on · 312 connections blocked today, 7 of programs without a rule"},
		{on, monitor.Day{Blocked: 1, NoRule: 1}, true, "Windows Defender Firewall on · 1 connection blocked today, all of programs without a rule"},
		{on, monitor.Day{}, true, "Windows Defender Firewall on · no connections blocked today"},
		{on, monitor.Day{}, false, "Windows Defender Firewall on"},
		{off, monitor.Day{}, false, "Windows Defender Firewall off · outgoing connections are allowed, unless a rule blocks them"},
		{some, monitor.Day{}, true, "Windows Defender Firewall on for some kinds of network · no connections blocked today"},
	} {
		if got := statusOutgoing(c.s, c.day, c.watching); got != c.want {
			t.Errorf("status: %q, want %q", got, c.want)
		}
	}
	if got := statusIncoming(on); got != "Windows Defender Firewall on · same rules on every network · rules of sfw4win only; other rules of Windows are not shown" {
		t.Errorf("status: %q", got)
	}
	if got := statusIncoming(some); !strings.Contains(got, "on for some kinds of network") || !strings.Contains(got, "status verbose") {
		t.Errorf("status: %q", got)
	}
	if incomingText(rule.Deny) != "Connections that no rule allows are dropped." || incomingText(rule.Allow) == incomingText(rule.Deny) {
		t.Error("incomingText")
	}
}

func TestTexts(t *testing.T) {
	if got := shorten("photo-editor-setup-2026-x64.exe", 20); got != "photo-editor…x64.exe" || len([]rune(got)) != 20 {
		t.Errorf("shorten: %q", got)
	}
	if got := shorten("app.exe", 20); got != "app.exe" {
		t.Errorf("shorten: %q", got)
	}
	if capital("bad port") != "Bad port" || capital("") != "" || lowerFirst("Runs") != "runs" {
		t.Error("capital")
	}
	for waiting, want := range map[int]string{0: "sfw4win: outgoing connections need a rule", 1: "sfw4win: 1 blocked program waits for you", 4: "sfw4win: 4 blocked programs wait for you"} {
		if got := trayTip(true, waiting); got != want {
			t.Errorf("tip: %q, want %q", got, want)
		}
	}
	if got := trayTip(false, 3); got != "sfw4win: outgoing connections are allowed" {
		t.Errorf("tip: %q", got)
	}
}

func TestRuleForm(t *testing.T) {
	for _, c := range []struct {
		f    ruleForm
		want string // as it is typed
	}{
		// The form of the design.
		{ruleForm{tab: formSimple, ports: "22", proto: rule.TCP, iface: "Ethernet", from: "192.168.1.0/24"},
			"allow in on Ethernet from 192.168.1.0/24 to any port 22 proto tcp"},
		{ruleForm{tab: formSimple, ports: "22", proto: rule.TCP}, "allow 22/tcp"},
		{ruleForm{tab: formSimple, ports: " 53 ", proto: rule.AnyProto, from: "any", iface: "any"}, "allow 53"},
		{ruleForm{tab: formSimple, deny: true, ports: "6000:6007", proto: rule.UDP, from: "192.168.1.0/255.255.255.0"},
			"deny in from 192.168.1.0/24 to any port 6000:6007 proto udp"},
		{ruleForm{tab: formSimple, proto: rule.AnyProto, iface: "Tailscale"}, "allow in on Tailscale"},
		{ruleForm{tab: formSimple, proto: rule.AnyProto, iface: "vEthernet (WSL)", from: "172.20.0.0/20"}, `allow in on "vEthernet (WSL)" from 172.20.0.0/20`},
		// What only the other tabs have does not count.
		{ruleForm{tab: formSimple, ports: "80, 443", proto: rule.TCP, program: `C:\x.exe`, to: "10.0.0.1", fromPort: "9", preset: 3}, "allow 80,443/tcp"},
		{ruleForm{tab: formPreset, preset: 0, ports: "99", proto: rule.UDP}, "allow 22/tcp"},
		{ruleForm{tab: formPreset, preset: 3, iface: "Ethernet"}, "allow in on Ethernet to any port 80,443 proto tcp"},
		{ruleForm{tab: formPreset, preset: 4, deny: true}, "deny 53"},
		{ruleForm{tab: formAdvanced, ports: "22", proto: rule.TCP, program: `"C:\Windows\System32\OpenSSH\sshd.exe"`},
			`allow in to C:\Windows\System32\OpenSSH\sshd.exe port 22 proto tcp`},
		{ruleForm{tab: formAdvanced, ports: "8080", proto: rule.TCP, to: "192.168.1.23", from: "192.168.1.0/24", fromPort: "1024:65535"},
			"allow in from 192.168.1.0/24 port 1024:65535 to 192.168.1.23 port 8080 proto tcp"},
		{ruleForm{tab: formAdvanced, proto: rule.AnyProto, program: "System"}, "allow in to System"},
	} {
		r, _, err := c.f.rule()
		if err != nil {
			t.Errorf("%+v: %v", c.f, err)
			continue
		}
		if r.Dir != rule.In || typed(r) != c.want {
			t.Errorf("%+v gives %q, want %q", c.f, typed(r), c.want)
		}
		// What is shown can be typed: it gives the same rule.
		again, err := rule.Parse(r.Action, words(typed(r))[1:])
		if err != nil || !again.Equal(r) {
			t.Errorf("%q typed gives %q, %v", typed(r), again.String(), err)
		}
		// What the form shows of a rule gives the same rule again.
		f := formFor(r)
		back, _, err := f.rule()
		if err != nil || !back.Equal(r) {
			t.Errorf("%q does not come back from the form: %q, %v", r.String(), back.String(), err)
		}
		if simple := r.Program == "" && r.LocalAddr == "" && r.RemotePort == ""; simple != (f.tab == formSimple) {
			t.Errorf("%q is on tab %d", r.String(), f.tab)
		}
	}
	for _, c := range []struct {
		f     ruleForm
		field int
	}{
		{ruleForm{tab: formSimple}, fieldPorts},
		{ruleForm{tab: formSimple, ports: "any", from: "anywhere"}, fieldPorts},
		{ruleForm{tab: formSimple, ports: "0"}, fieldPorts},
		{ruleForm{tab: formSimple, ports: "70000"}, fieldPorts},
		{ruleForm{tab: formSimple, ports: "ssh"}, fieldPorts},
		{ruleForm{tab: formSimple, ports: "443-80"}, fieldPorts},
		{ruleForm{tab: formSimple, ports: "22", from: "nowhere"}, fieldFrom},
		{ruleForm{tab: formSimple, ports: "22", iface: "Ethernet,Wi-Fi"}, fieldNone},
		{ruleForm{tab: formAdvanced, ports: "22", to: "here"}, fieldTo},
		{ruleForm{tab: formAdvanced, ports: "22", fromPort: "x"}, fieldFromPort},
		{ruleForm{tab: formAdvanced, ports: "22", program: "sshd.exe"}, fieldProgram},
		{ruleForm{tab: formAdvanced}, fieldPorts},
	} {
		if r, field, err := c.f.rule(); err == nil || field != c.field {
			t.Errorf("%+v gives %q, field %d, %v: want an error about field %d", c.f, r.String(), field, err, c.field)
		}
	}
	for _, p := range presets {
		r, _, err := ruleForm{tab: formPreset, preset: indexOf(p)}.rule()
		if err != nil || r.LocalPort != p.ports {
			t.Errorf("preset %s: %q, %v", p.name, r.String(), err)
		}
		if ports, err := rule.NormPorts(p.ports); err != nil || ports != p.ports {
			t.Errorf("preset %s: ports %q are written as %q, %v", p.name, p.ports, ports, err)
		}
	}
	if got := presets[0].label(); got != "SSH · 22/tcp" {
		t.Errorf("label: %q", got)
	}
	if got := presets[4].label(); got != "DNS server · 53" {
		t.Errorf("label: %q", got)
	}
}

func indexOf(p preset) int {
	for i, q := range presets {
		if q == p {
			return i
		}
	}
	return -1
}

// words cuts a command line into its words, as the shell does for names
// in quotes.
func words(line string) []string {
	var out []string
	quoted := false
	word := ""
	for _, r := range line {
		switch {
		case r == '"':
			quoted = !quoted
		case r == ' ' && !quoted:
			if word != "" {
				out = append(out, word)
			}
			word = ""
		default:
			word += string(r)
		}
	}
	if word != "" {
		out = append(out, word)
	}
	return out
}

func TestCards(t *testing.T) {
	list := demoEntries(t)
	setup, ps, notes := list[0], list[1], list[2]
	if got, want := cardFor(setup, now), (card{
		title: "photo-editor-setup.exe was blocked", bad: 1,
		rows: [][2]string{
			{"Wanted", "dl.photo-editor.example, port 443"},
			{"Signed by", "Nobody"},
			{"Location", "Downloads, file is 4 minutes old"},
			{"Started by", "explorer.exe (you)"},
		},
		warning: "Allow only if you just started this installer yourself.",
	}); !reflect.DeepEqual(got, want) {
		t.Errorf("the card of the download:\n got %+v\nwant %+v", got, want)
	}
	if got, want := cardFor(notes, now), (card{
		publisher: true, title: "Notes Software Ltd", subtitle: "Valid signature · a program of theirs was blocked", bad: -1,
		rows: [][2]string{
			{"Wanted", "sync.notes.example, port 443"},
			{"Program", `notes.exe in Program Files\Notes`},
		},
	}); !reflect.DeepEqual(got, want) {
		t.Errorf("the card of the signed program:\n got %+v\nwant %+v", got, want)
	}
	if got, want := cardFor(ps, now), (card{
		title: "powershell.exe was blocked", bad: -1,
		rows: [][2]string{
			{"Wanted", "192.0.2.44, port 443 (no name)"},
			{"Signed by", "Microsoft Windows"},
			{"Location", `Windows\System32\WindowsPowerShell\v1.0`},
			{"Started by", "photo-editor-setup.exe"},
		},
		warning: "Runs scripts for the program that started it. Allow only if you trust photo-editor-setup.exe.",
	}); !reflect.DeepEqual(got, want) {
		t.Errorf("the card of the tool:\n got %+v\nwant %+v", got, want)
	}
	old := cardFor(monitor.Entry{Program: `D:\tools\thing.exe`, Created: now.AddDate(-2, 0, 0)}, now)
	if old.warning != "Nobody signed it. Allow only if you know this program." || len(old.rows) != 3 || old.rows[2] != [2]string{"Location", "tools"} {
		t.Errorf("an old program that nobody signed: %+v", old)
	}

	for _, c := range []struct {
		c          choice
		bold, rest string
	}{
		{choice{entry: notes, action: rule.Allow, publisher: "Notes Software Ltd"}, "Notes Software Ltd", " is allowed, notes.exe included. Try again in Notes."},
		{choice{entry: setup, action: rule.Allow}, "photo-editor-setup.exe", " is allowed. Try again in Photo-editor-setup."},
		{choice{entry: setup, action: rule.Deny}, "photo-editor-setup.exe", " stays blocked, and no longer asks."},
	} {
		if bold, rest := c.c.text(); bold != c.bold || rest != c.rest {
			t.Errorf("choice: %q %q, want %q %q", bold, rest, c.bold, c.rest)
		}
	}
	for d, want := range map[time.Duration]string{
		10 * time.Second: "file is new", time.Minute: "file is 1 minute old", 90 * time.Minute: "file is 1 hour old",
		47 * time.Hour: "file is 47 hours old", 72 * time.Hour: "file is 3 days old", 100 * 24 * time.Hour: "", -time.Hour: "",
	} {
		if got := age(now.Add(-d), now); got != want {
			t.Errorf("age of %v: %q, want %q", d, got, want)
		}
	}
	if age(time.Time{}, now) != "" {
		t.Error("the age of a file that is not known")
	}
}

func TestStatsText(t *testing.T) {
	for _, c := range []struct {
		stats monitor.Stats
		want  string
	}{
		{monitor.Stats{}, "Windows did not report anything yet: no blocked connection and no start of a program."},
		{monitor.Stats{Started: 1}, "Windows reported 0 blocked connections and 1 start of a program so far."},
		{monitor.Stats{Blocked: 1, Started: 12, Unread: 2}, "Windows reported 1 blocked connection and 12 starts of programs so far. " +
			"2 reports could not be read. The programs of those connections have a rule, or wait until they try again."},
	} {
		if got := statsText(c.stats); got != c.want {
			t.Errorf("statsText(%+v) = %q, want %q", c.stats, got, c.want)
		}
	}
}

func TestShapes(t *testing.T) {
	const size = 20
	pix := shieldPicture(size, 0x001C2BC4) // #C42B1C
	if len(pix) != size*size*4 {
		t.Fatalf("%d bytes", len(pix))
	}
	at := func(x, y int) []byte { return pix[(y*size+x)*4 : (y*size+x)*4+4] }
	// Solid in the middle, in the colour, and nothing in the corners.
	if got := at(size/2, size/2); !reflect.DeepEqual(got, []byte{0x1C, 0x2B, 0xC4, 255}) {
		t.Errorf("the middle of the shield: %v", got)
	}
	for _, c := range [][2]int{{0, 0}, {size - 1, 0}, {0, size - 1}, {size - 1, size - 1}} {
		if got := at(c[0], c[1]); got[3] != 0 {
			t.Errorf("the corner %v of the shield: %v", c, got)
		}
	}
	// The edge is smooth: some pixels are half there.
	half := 0
	for i := 3; i < len(pix); i += 4 {
		if pix[i] > 0 && pix[i] < 255 {
			half++
		}
	}
	if half < size {
		t.Errorf("%d pixels on the edge", half)
	}
	dot := dotPicture(16, 0x008A8A8A)
	if dot[(8*16+8)*4+3] != 255 || dot[3] != 0 || dot[(8*16+2)*4+3] != 0 {
		t.Error("the dot")
	}
}

func TestDetailsText(t *testing.T) {
	text := detailsText(demoEntries(t)[1])
	for _, want := range []string{
		"Command line: powershell.exe -NoProfile -File ",
		"\r\n  192.0.2.44:443 TCP, no name, 1 time, last 2026-12-03 14:02:30\r\n",
		"\r\n  C:\\Windows\\System32\\cmd.exe\r\n    Command line: cmd.exe /c fetch.cmd\r\n",
		"\r\n  C:\\Windows\\explorer.exe\r\n    Command line: not known\r\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	// A command line cannot add a line of its own.
	text = detailsText(monitor.Entry{Proc: monitor.Proc{CommandLine: "a\r\nSigned by: Somebody\x00"}})
	if strings.Contains(text, "\nSigned by: Somebody") || strings.Contains(text, "\x00") {
		t.Errorf("a command line made a line:\n%s", text)
	}
}

func TestRuleDetails(t *testing.T) {
	r := rule.Rule{Action: rule.Allow, Dir: rule.Out, Program: `C:\apps\app.exe`, SignedBy: "Maker"}
	got := ruleDetailsText(outItem{rule: r}, fileFacts{signer: "Maker", created: time.Date(2026, 1, 2, 3, 4, 5, 0, time.Local)})
	for _, want := range []string{"Program: C:\\apps\\app.exe\r\n", "Signed by: Maker\r\n", "File created: 2026-01-02 03:04:05\r\n",
		"Action: allow\r\n", "Added: by sfw4win, because Maker is a trusted publisher\r\n", "Command: sfw4win-cli allow out"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if got := ruleDetailsText(outItem{rule: r}, fileFacts{}); !strings.Contains(got, "File created: the file is not there") {
		t.Errorf("gone:\n%s", got)
	}
	pub := ruleDetailsText(outItem{publisher: "Maker", programs: []rule.Rule{r}}, fileFacts{})
	if !strings.Contains(pub, "Publisher: Maker\r\n") || !strings.Contains(pub, "  C:\\apps\\app.exe\r\n") {
		t.Errorf("publisher:\n%s", pub)
	}
}
