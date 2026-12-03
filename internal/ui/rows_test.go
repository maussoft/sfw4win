package ui

import (
	"testing"
	"time"

	"github.com/mevdschee/sfw4win/internal/monitor"
	"github.com/mevdschee/sfw4win/internal/rule"
)

func TestBlockedRow(t *testing.T) {
	at := time.Date(2026, 12, 3, 10, 15, 30, 0, time.Local)
	e := monitor.Entry{
		Program: `C:\Windows\System32\curl.exe`, Publisher: "Microsoft Windows", Tool: true,
		Chain:  []string{`C:\Windows\System32\cmd.exe`, `C:\tools\setup.exe`},
		Remote: "203.0.113.20:443", Proto: "TCP", Count: 3, Last: at,
	}
	want := [6]string{"curl.exe", "Microsoft Windows (always asks)", "setup.exe > cmd.exe", "203.0.113.20:443 TCP", "3", "10:15:30"}
	if got := blockedRow(e); got != want {
		t.Errorf("row %q, want %q", got, want)
	}
	e = monitor.Entry{Program: `C:\Windows\System32\svchost.exe`, Publisher: "Microsoft Windows", Detail: "Windows Update", Count: 1}
	want = [6]string{"svchost.exe (Windows Update)", "Microsoft Windows", "", "", "1", ""}
	if got := blockedRow(e); got != want {
		t.Errorf("row %q, want %q", got, want)
	}
	e = monitor.Entry{Program: `C:\tools\app.exe`, Count: 1}
	want = [6]string{"app.exe", "(not signed)", "", "", "1", ""}
	if got := blockedRow(e); got != want {
		t.Errorf("row %q, want %q", got, want)
	}
}

func TestRuleRow(t *testing.T) {
	derived := rule.ForProgram(rule.Allow, `C:\Program Files\App\updater.exe`)
	derived.SignedBy = "Example Corp"
	off := rule.Rule{Proto: rule.TCP, LocalPort: "22", Disabled: true}
	tests := []struct {
		r    rule.Rule
		want [3]string
	}{
		{rule.ForProgram(rule.Allow, `C:\tools\app.exe`), [3]string{"app.exe", "Allow outgoing", `C:\tools\app.exe`}},
		{rule.ForProgram(rule.Deny, `C:\tools\setup.exe`), [3]string{"setup.exe", "Block outgoing", `C:\tools\setup.exe`}},
		{derived, [3]string{"updater.exe", "Allow outgoing", `C:\Program Files\App\updater.exe  (signed by Example Corp)`}},
		{rule.Rule{Proto: rule.TCP, LocalPort: "22"}, [3]string{"port 22/tcp", "Allow incoming", "from anywhere"}},
		{off, [3]string{"port 22/tcp", "Allow incoming (off)", "from anywhere"}},
		{rule.Rule{Action: rule.Deny, Proto: rule.TCP, LocalPort: "3389", RemoteAddr: "192.168.1.0/24"}, [3]string{"port 3389/tcp", "Block incoming", "from 192.168.1.0/24"}},
		{rule.Rule{RemoteAddr: "10.0.0.5"}, [3]string{"Anywhere", "Allow incoming", "from 10.0.0.5"}},
		{rule.Rule{Dir: rule.Out, Action: rule.Deny, Proto: rule.TCP, RemotePort: "25"}, [3]string{"to 25/tcp", "Block outgoing", "from anywhere"}},
		{rule.Rule{Dir: rule.Out, Proto: rule.TCP, RemotePort: "443", Program: `C:\tools\app.exe`}, [3]string{"to 443/tcp", "Allow outgoing", `from C:\tools\app.exe`}},
	}
	for _, tt := range tests {
		if got := ruleRow(tt.r); got != tt.want {
			t.Errorf("%s:\n got %q\nwant %q", tt.r, got, tt.want)
		}
	}
}

func TestTexts(t *testing.T) {
	if got := shorten("photo-editor-setup-2026-x64.exe", 20); got != "photo-editor…x64.exe" || len([]rune(got)) != 20 {
		t.Errorf("shorten: %q", got)
	}
	if got := shorten("app.exe", 20); got != "app.exe" {
		t.Errorf("shorten: %q", got)
	}
	if got := publisherLabel("Mozilla Corporation"); got != "Allow all from Mozilla Corporation" {
		t.Errorf("publisherLabel: %q", got)
	}
	if got := publisherLabel(""); got != "Allow all from its publisher" {
		t.Errorf("publisherLabel: %q", got)
	}
	if got := publisherRow("Mozilla Corporation"); got[0] != "Mozilla Corporation" || got[1] != "Trusted publisher" {
		t.Errorf("publisherRow: %q", got)
	}
	e := monitor.Entry{Program: `C:\x\curl.exe`, Publisher: "Example Corp", Chain: []string{`C:\x\cmd.exe`, `C:\x\setup.exe`}, Remote: "203.0.113.20:443"}
	if got := blockedTitle(e); got != "Blocked: curl.exe" {
		t.Errorf("title: %q", got)
	}
	if got := blockedText(e); got != "Signed by Example Corp. Started by setup.exe. It wanted to connect to 203.0.113.20:443. Click to allow or block it." {
		t.Errorf("text: %q", got)
	}
	if got := blockedText(monitor.Entry{Program: `C:\x\a.exe`}); got != "Not signed. Click to allow or block it." {
		t.Errorf("text: %q", got)
	}
	for waiting, want := range map[int]string{0: "sfw4win: outgoing connections need a rule", 1: "sfw4win: 1 blocked program waits for a rule", 4: "sfw4win: 4 blocked programs wait for a rule"} {
		if got := trayTip(true, waiting); got != want {
			t.Errorf("tip: %q, want %q", got, want)
		}
	}
	if got := trayTip(false, 3); got != "sfw4win: outgoing connections are allowed" {
		t.Errorf("tip: %q", got)
	}
}

func TestIncomingRule(t *testing.T) {
	for _, c := range []struct {
		action      rule.Action
		proto       rule.Proto
		ports, from string
		want        string // as the command line writes the rule
	}{
		{rule.Allow, rule.TCP, "22", "", "allow 22/tcp"},
		{rule.Allow, rule.AnyProto, " 53 ", "any", "allow 53"},
		{rule.Deny, rule.UDP, "6000:6007", "192.168.1.0/255.255.255.0", "deny in proto udp from 192.168.1.0/24 to any port 6000:6007"},
		{rule.Allow, rule.TCP, "80, 443", "10.0.0.5", "allow in proto tcp from 10.0.0.5 to any port 80,443"},
		{rule.Allow, rule.AnyProto, "", "192.168.1.0/24", "allow in from 192.168.1.0/24"},
	} {
		r, err := incomingRule(c.action, c.proto, c.ports, c.from)
		if err != nil {
			t.Errorf("incomingRule(%q, %q): %v", c.ports, c.from, err)
			continue
		}
		if r.Dir != rule.In || r.String() != c.want {
			t.Errorf("incomingRule(%q, %q) = %q, want %q", c.ports, c.from, r.String(), c.want)
		}
		if !canEdit(r) {
			t.Errorf("%q cannot be edited", r.String())
		}
		// What the form shows of a rule gives the same rule again.
		again, err := incomingRule(r.Action, r.Proto, r.LocalPort, r.RemoteAddr)
		if err != nil || !again.Equal(r) {
			t.Errorf("%q does not come back from the form: %q, %v", r.String(), again.String(), err)
		}
	}
	for _, bad := range [][2]string{{"", ""}, {"any", "anywhere"}, {"0", ""}, {"70000", ""}, {"ssh", ""}, {"22", "nowhere"}, {"443-80", ""}} {
		if r, err := incomingRule(rule.Allow, rule.TCP, bad[0], bad[1]); err == nil {
			t.Errorf("incomingRule(%q, %q) = %q, want an error", bad[0], bad[1], r.String())
		}
	}
}

func TestCanEdit(t *testing.T) {
	for _, r := range []rule.Rule{
		rule.ForProgram(rule.Allow, `C:\app\app.exe`),
		{Dir: rule.Out, Proto: rule.TCP, RemotePort: "443"},
		{Dir: rule.In, Proto: rule.TCP, LocalPort: "22", Program: `C:\app\app.exe`},
		{Dir: rule.In, Proto: rule.TCP, LocalPort: "22", LocalAddr: "192.168.1.2"},
	} {
		if canEdit(r) {
			t.Errorf("%q can be edited: the form cannot show it", r.String())
		}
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
			"2 reports could not be read. The programs of those connections have a rule, or were dismissed."},
	} {
		if got := statsText(c.stats); got != c.want {
			t.Errorf("statsText(%+v) = %q, want %q", c.stats, got, c.want)
		}
	}
}
