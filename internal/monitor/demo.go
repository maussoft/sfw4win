package monitor

import (
	"time"

	"github.com/maussoft/sfw4win/internal/rule"
)

// The demo is what "sfw4win --demo" shows: made-up rules, programs and
// blocked connections, for a screenshot and for trying the window where
// there is no firewall of Windows, such as in Wine. Nothing of it touches
// the computer.

// DemoPublishers are the trusted publishers of the demo, next to Windows
// itself.
var DemoPublishers = []string{"Mozilla Corporation"}

// DemoRules are the rules of the demo.
func DemoRules() []rule.Rule {
	signed := func(path, publisher string) rule.Rule {
		r := rule.ForProgram(rule.Allow, path)
		r.SignedBy = publisher
		return r
	}
	const lan = "192.168.1.0/24"
	return []rule.Rule{
		{Proto: rule.TCP, LocalPort: "22", Iface: "Tailscale"},
		{Proto: rule.TCP, LocalPort: "3389", RemoteAddr: lan, Iface: "Ethernet"},
		{Proto: rule.TCP, LocalPort: "445", RemoteAddr: lan},
		{Action: rule.Deny, LocalPort: "23"},
		signed(`C:\Program Files\Mozilla Firefox\firefox.exe`, "Mozilla Corporation"),
		signed(`C:\Program Files\Mozilla Firefox\updater.exe`, "Mozilla Corporation"),
		signed(`C:\Program Files\Mozilla Firefox\crashreporter.exe`, "Mozilla Corporation"),
		rule.ForProgram(rule.Allow, `C:\Program Files\Git\usr\bin\ssh.exe`),
		rule.ForProgram(rule.Deny, `C:\Program Files\Telemetry\reporter.exe`),
		signed(`C:\Windows\System32\svchost.exe`, "Microsoft Windows"),
		signed(`C:\Windows\System32\taskhostw.exe`, "Microsoft Windows"),
		// A fourth program of Windows gets its rule when the demo starts:
		// see DemoEvents.
		signed(`C:\Windows\System32\UsoClient.exe`, "Microsoft Windows"),
	}
}

// DemoEvents fills a table with made-up programs and returns the blocked
// connections of the demo, in the order they happen.
func DemoEvents(t *Table, now time.Time) []*Blocked {
	const (
		explorer = `C:\Windows\explorer.exe`
		setup    = `C:\Users\demo\Downloads\photo-editor-setup.exe`
		cmd      = `C:\Windows\System32\cmd.exe`
		ps       = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		code     = `C:\Program Files\Microsoft VS Code\Code.exe`
		node     = `C:\Program Files\nodejs\node.exe`
		notes    = `C:\Program Files\Notes\notes.exe`
		updater  = `C:\Program Files\Notes\updater.exe`
		update   = `C:\Windows\System32\wermgr.exe`
	)
	start := now.Add(-time.Minute)
	procs := []Proc{
		{PID: 900, ParentPID: 4, Path: explorer},
		{PID: 1000, ParentPID: 900, Path: setup},
		{PID: 1001, ParentPID: 1000, Path: cmd, CommandLine: `cmd.exe /c fetch.cmd`},
		{PID: 1002, ParentPID: 1001, Path: ps, CommandLine: `powershell.exe -NoProfile -File C:\Users\demo\AppData\Local\Temp\fetch.ps1`},
		{PID: 1100, ParentPID: 900, Path: code},
		{PID: 1101, ParentPID: 1100, Path: node},
		{PID: 1200, ParentPID: 900, Path: notes},
		{PID: 1201, ParentPID: 1200, Path: updater},
	}
	for i, p := range procs {
		p.Started = start.Add(time.Duration(i) * time.Second)
		t.Add(p)
	}
	at := func(seconds int) time.Time { return now.Add(time.Duration(seconds) * time.Second) }
	const (
		windows = "Microsoft Windows"
		notesBy = "Notes Software Ltd"
	)
	old := now.AddDate(-1, 0, 0) // installed long ago
	return []*Blocked{
		// A part of Windows: its publisher is trusted, so it gets a rule
		// and never shows in the list.
		{Time: at(-40), PID: 800, App: update, Outbound: true, RemoteAddr: "20.190.160.20", RemotePort: 443, Proto: 6, Signer: windows},
		// Signed and installed: the publisher is the question.
		{Time: at(-240), PID: 1200, App: notes, Outbound: true, RemoteAddr: "198.51.100.7", RemotePort: 443, Proto: 6, Signer: notesBy,
			RemoteName: "sync.notes.example", Created: old},
		// Just downloaded and not signed: the one to look at first.
		{Time: at(-5), PID: 1000, App: setup, Outbound: true, RemoteAddr: "198.51.100.90", RemotePort: 443, Proto: 6,
			RemoteName: "dl.photo-editor.example", Created: now.Add(-4 * time.Minute)},
		// A tool of Windows that the download started: its publisher is
		// trusted and it asks all the same.
		{Time: at(0), PID: 1002, App: ps, Outbound: true, RemoteAddr: "192.0.2.44", RemotePort: 443, Proto: 6, Signer: windows, Created: old},
	}
}
