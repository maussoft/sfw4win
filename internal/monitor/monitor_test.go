package monitor

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/maussoft/sfw4win/internal/firewall"
	"github.com/maussoft/sfw4win/internal/rule"
)

// The two events as Windows renders them, shortened to what is read.
const blockedXML = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>5157</EventID><Version>1</Version><Level>0</Level><Task>12810</Task><Opcode>0</Opcode><Keywords>0x8010000000000000</Keywords><TimeCreated SystemTime='2026-12-03T10:15:30.1234567Z'/><EventRecordID>304390</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='4712'/><Channel>Security</Channel><Computer>pc</Computer><Security/></System><EventData><Data Name='ProcessID'>4556</Data><Data Name='Application'>\device\harddiskvolume3\program files\app &amp; co\app.exe</Data><Data Name='Direction'>%%14593</Data><Data Name='SourceAddress'>192.168.1.20</Data><Data Name='SourcePort'>49278</Data><Data Name='DestAddress'>203.0.113.20</Data><Data Name='DestPort'>443</Data><Data Name='Protocol'>6</Data><Data Name='FilterRTID'>110398</Data><Data Name='LayerName'>%%14611</Data><Data Name='LayerRTID'>48</Data><Data Name='RemoteUserID'>S-1-0-0</Data><Data Name='RemoteMachineID'>S-1-0-0</Data></EventData></Event>`

const startedXML = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID><Version>2</Version><TimeCreated SystemTime='2026-12-03T10:15:29.5Z'/><Channel>Security</Channel></System><EventData><Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1001</Data><Data Name='SubjectUserName'>me</Data><Data Name='SubjectDomainName'>PC</Data><Data Name='NewProcessId'>0x11cc</Data><Data Name='NewProcessName'>C:\Program Files\App &amp; Co\app.exe</Data><Data Name='TokenElevationType'>%%1938</Data><Data Name='ProcessId'>0xe74</Data><Data Name='CommandLine'></Data><Data Name='TargetUserSid'>S-1-0-0</Data><Data Name='TargetUserName'>-</Data><Data Name='TargetDomainName'>-</Data><Data Name='ParentProcessName'>C:\Windows\System32\cmd.exe</Data></EventData></Event>`

func TestParseEvent(t *testing.T) {
	v, err := ParseEvent(blockedXML)
	if err != nil {
		t.Fatal(err)
	}
	want := &Blocked{
		Time: time.Date(2026, 12, 3, 10, 15, 30, 123456700, time.UTC), PID: 4556,
		App: `\device\harddiskvolume3\program files\app & co\app.exe`, Outbound: true,
		RemoteAddr: "203.0.113.20", RemotePort: 443, Proto: 6,
	}
	if !reflect.DeepEqual(v, want) {
		t.Errorf("blocked:\n got %+v\nwant %+v", v, want)
	}

	v, err = ParseEvent(startedXML)
	if err != nil {
		t.Fatal(err)
	}
	wantStart := &Started{
		Time: time.Date(2026, 12, 3, 10, 15, 29, 500000000, time.UTC), PID: 0x11cc, ParentPID: 0xe74,
		Path: `C:\Program Files\App & Co\app.exe`, ParentPath: `C:\Windows\System32\cmd.exe`, Account: `PC\me`,
	}
	if !reflect.DeepEqual(v, wantStart) {
		t.Errorf("started:\n got %+v\nwant %+v", v, wantStart)
	}

	// An incoming connection, and another event.
	in, _ := ParseEvent(`<Event><System><EventID>5157</EventID></System><EventData><Data Name='ProcessID'>4</Data><Data Name='Application'>System</Data><Data Name='Direction'>%%14592</Data></EventData></Event>`)
	if b, ok := in.(*Blocked); !ok || b.Outbound || b.App != "System" {
		t.Errorf("incoming: %+v", in)
	}
	if v, err := ParseEvent(`<Event><System><EventID>4624</EventID></System></Event>`); v != nil || err != nil {
		t.Errorf("another event: %v, %v", v, err)
	}
	for _, bad := range []string{"not xml", `<Event><System><EventID>5157</EventID></System></Event>`, `<Event><System><EventID>4688</EventID></System></Event>`} {
		if v, err := ParseEvent(bad); err == nil {
			t.Errorf("%q: no error, got %+v", bad, v)
		}
	}
}

func TestDrives(t *testing.T) {
	d := Drives{`\device\harddiskvolume3`: "C:", `\device\harddiskvolume30`: "E:", `\device\mup`: `\`}
	tests := map[string]string{
		`\device\harddiskvolume3\program files\app.exe`: `C:\program files\app.exe`,
		`\Device\HarddiskVolume30\x\app.exe`:            `E:\x\app.exe`,
		`\device\harddiskvolume4\x\app.exe`:             `\device\harddiskvolume4\x\app.exe`,
		`\device\mup\server\share\app.exe`:              `\\server\share\app.exe`,
		"System":                                        "System",
	}
	for in, want := range tests {
		if got := d.Path(in); got != want {
			t.Errorf("Path(%q) = %q, want %q", in, got, want)
		}
	}
}

var t0 = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

func sec(n int) time.Time { return t0.Add(time.Duration(n) * time.Second) }

func paths(chain []Proc) []string {
	var out []string
	for _, p := range chain {
		out = append(out, p.Path)
	}
	return out
}

func TestChain(t *testing.T) {
	tab := NewTable()
	tab.Add(Proc{PID: 100, ParentPID: 4, Path: `C:\Windows\explorer.exe`, Started: sec(0)})
	tab.Add(Proc{PID: 200, ParentPID: 100, Path: `C:\tools\setup.exe`, Started: sec(10)})
	tab.Start(Proc{PID: 300, ParentPID: 200, Path: `C:\Windows\System32\cmd.exe`, Started: sec(20)})
	tab.Start(Proc{PID: 400, ParentPID: 300, Path: `C:\Windows\System32\curl.exe`, Started: sec(30)})

	want := []string{`C:\Windows\System32\cmd.exe`, `C:\tools\setup.exe`}
	if got := paths(tab.Chain(400, sec(31))); !reflect.DeepEqual(got, want) {
		t.Errorf("chain %q, want %q", got, want)
	}
	// What Explorer started has no chain. Explorer is where it starts.
	if got := tab.Chain(200, sec(11)); len(got) != 0 {
		t.Errorf("chain of setup: %+v", got)
	}
	if _, root := tab.Origin(200, sec(11)); root != `C:\Windows\explorer.exe` {
		t.Errorf("the root of setup: %q", root)
	}
	if chain, root := tab.Origin(400, sec(31)); len(chain) != 2 || root != `C:\Windows\explorer.exe` {
		t.Errorf("the origin of curl: %+v, %q", chain, root)
	}
	if got := tab.Chain(999, sec(11)); got != nil {
		t.Errorf("chain of nothing: %+v", got)
	}

	// The number of cmd goes to another program, later. curl was started
	// by the old one.
	tab.Start(Proc{PID: 300, ParentPID: 100, Path: `C:\tools\other.exe`, Started: sec(40)})
	if got := paths(tab.Chain(400, sec(41))); !reflect.DeepEqual(got, want) {
		t.Errorf("chain after the number was used again: %q, want %q", got, want)
	}
	if p, ok := tab.Lookup(300, sec(41)); !ok || p.Path != `C:\tools\other.exe` {
		t.Errorf("Lookup(300) = %+v", p)
	}
	if p, ok := tab.Lookup(300, sec(25)); !ok || p.Path != `C:\Windows\System32\cmd.exe` {
		t.Errorf("Lookup(300) before = %+v", p)
	}

	// A program whose parent started after it: the parent's number was
	// used again, so the parent is not known.
	tab.Start(Proc{PID: 500, ParentPID: 600, Path: `C:\tools\child.exe`, Started: sec(50)})
	tab.Start(Proc{PID: 600, ParentPID: 100, Path: `C:\tools\late.exe`, Started: sec(60)})
	if got := tab.Chain(500, sec(61)); len(got) != 0 {
		t.Errorf("chain with a parent from later: %+v", got)
	}

	// The log names the parent, also when the table does not have it.
	tab.Start(Proc{PID: 700, ParentPID: 650, Path: `C:\tools\child.exe`, ParentPath: `C:\tools\launcher.exe`, Started: sec(70)})
	if got := paths(tab.Chain(700, sec(71))); !reflect.DeepEqual(got, []string{`C:\tools\launcher.exe`}) {
		t.Errorf("chain with a named parent: %q", got)
	}

	// A loop ends.
	tab.Add(Proc{PID: 800, ParentPID: 801, Path: `C:\a.exe`})
	tab.Add(Proc{PID: 801, ParentPID: 800, Path: `C:\b.exe`})
	if got := tab.Chain(800, time.Time{}); len(got) != 1 {
		t.Errorf("chain of a loop: %+v", got)
	}
}

func TestTableMerge(t *testing.T) {
	tab := NewTable()
	// The list of Windows gives a name, the log the full path.
	tab.Add(Proc{PID: 10, ParentPID: 4, Path: "app.exe"})
	tab.Add(Proc{PID: 10, Path: `C:\tools\app.exe`, Started: sec(5)})
	if p, _ := tab.Lookup(10, time.Time{}); p.Path != `C:\tools\app.exe` || p.ParentPID != 4 || !p.Started.Equal(sec(5)) {
		t.Errorf("merged: %+v", p)
	}
	if len(tab.procs[10]) != 1 {
		t.Errorf("%d programs with number 10", len(tab.procs[10]))
	}
	// The same program again from the log is a new one.
	tab.Start(Proc{PID: 10, Path: `C:\tools\app.exe`, Started: sec(100)})
	if len(tab.procs[10]) != 2 {
		t.Errorf("%d programs with number 10, want 2", len(tab.procs[10]))
	}
	// Seen again in the list of Windows just after the log told: the same.
	tab.Add(Proc{PID: 10, Path: `C:\tools\app.exe`, Started: sec(101)})
	if len(tab.procs[10]) != 2 {
		t.Errorf("%d programs with number 10, want 2", len(tab.procs[10]))
	}

	for i := 0; i < maxProcs+10; i++ {
		tab.Start(Proc{PID: 1000 + i, Path: "x.exe", Started: sec(200 + i)})
	}
	if tab.count > maxProcs || tab.count < maxProcs/4 {
		t.Errorf("%d programs after pruning", tab.count)
	}
	if _, ok := tab.Lookup(1000+maxProcs+9, time.Time{}); !ok {
		t.Error("the newest program was forgotten")
	}
}

func TestDecide(t *testing.T) {
	const app, ps = `C:\Program Files\App\app.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe`
	trusted := []string{"Microsoft Windows", "Example Corp"}
	tests := []struct {
		program, publisher string
		rules              []rule.Rule
		trusted            []string
		want               Verdict
	}{
		{app, "", nil, trusted, Undecided}, // not signed
		{app, "Example Corp", nil, trusted, Trusted},
		{app, "Example Corp", nil, nil, Undecided},
		{app, "example corp", nil, trusted, Undecided}, // capitals matter
		{app, "Other Corp", nil, trusted, Undecided},
		// A rule of its own goes first: a blocked program stays blocked.
		{app, "Example Corp", []rule.Rule{rule.ForProgram(rule.Deny, `c:\program files\app\APP.exe`)}, trusted, HasRule},
		{app, "", []rule.Rule{rule.ForProgram(rule.Allow, app)}, nil, HasRule},
		// A tool runs what others give it: its publisher does not allow it.
		{ps, "Microsoft Windows", nil, trusted, Undecided},
		{ps, "Microsoft Windows", []rule.Rule{rule.ForProgram(rule.Allow, ps)}, trusted, HasRule},
		// A rule for a port of the program, an incoming rule and a rule that is off decide nothing.
		{app, "", []rule.Rule{{Dir: rule.Out, Proto: rule.TCP, Program: app, RemotePort: "443"}, {Program: app},
			{Dir: rule.Out, Program: app, Disabled: true}}, nil, Undecided},
	}
	for i, tt := range tests {
		if got := Decide(tt.program, tt.publisher, tt.rules, tt.trusted); got != tt.want {
			t.Errorf("%d: Decide = %v, want %v", i, got, tt.want)
		}
	}
	for path, want := range map[string]bool{ps: true, `C:\Windows\System32\curl.exe`: true, `C:\Windows\System32\svchost.exe`: false, app: false, "System": false} {
		if IsTool(path) != want {
			t.Errorf("IsTool(%s) = %v", path, !want)
		}
	}
}

func TestPicked(t *testing.T) {
	// A signed program is allowed through its publisher.
	r, trust := Picked(`C:\Program Files\Mozilla Firefox\firefox.exe`, "Mozilla Corporation")
	if trust != "Mozilla Corporation" || r.SignedBy != trust || r.Action != rule.Allow || r.Dir != rule.Out || !r.ProgramOnly() {
		t.Errorf("signed: %q %+v", trust, r)
	}
	if Decide(r.Program, "Mozilla Corporation", nil, []string{trust}) != Trusted {
		t.Error("the publisher of a picked program does not allow it")
	}
	// A program without a signature, and a tool, gets a rule of its own.
	for _, c := range [][2]string{{`C:\tools\app.exe`, ""}, {`C:\Windows\System32\curl.exe`, "Microsoft Windows"}} {
		r, trust := Picked(c[0], c[1])
		if trust != "" || r.SignedBy != "" || !r.Equal(rule.ForProgram(rule.Allow, c[0])) {
			t.Errorf("%s: %q %+v", c[0], trust, r)
		}
	}
}

func TestTracker(t *testing.T) {
	const setup, cmd, curl, notes = `C:\tools\setup.exe`, `C:\Windows\System32\cmd.exe`, `C:\Windows\System32\curl.exe`, `C:\Program Files\Notes\notes.exe`
	tr := NewTracker()
	tr.Drives = Drives{`\device\harddiskvolume3`: "C:"}
	tr.Services = func(pid int) string { return "Windows Update" }
	tr.Procs.Add(Proc{PID: 100, ParentPID: 4, Path: `C:\Windows\explorer.exe`, Started: sec(0)})
	tr.Procs.Add(Proc{PID: 200, ParentPID: 100, Path: setup, Started: sec(10)})
	tr.Procs.Start(Proc{PID: 300, ParentPID: 200, Path: cmd, Started: sec(20)})
	tr.Procs.Start(Proc{PID: 400, ParentPID: 300, Path: curl, Started: sec(30)})
	tr.Procs.Start(Proc{PID: 500, ParentPID: 100, Path: notes, Started: sec(30)})

	clock := sec(31)
	tr.Now = func() time.Time { return clock }
	curlEv := &Blocked{Time: sec(31), PID: 400, App: `\device\harddiskvolume3\windows\system32\curl.exe`, Outbound: true, RemoteAddr: "203.0.113.20", RemotePort: 443, Proto: 6,
		RemoteName: "files.example", Created: sec(-3600)}
	out, e, _ := tr.Blocked(curlEv, nil, nil)
	if out != New || e.Program != curl || !reflect.DeepEqual(e.Chain, []string{cmd, setup}) || e.Origin() != setup ||
		e.Remote != "203.0.113.20:443" || e.Proto != "TCP" || e.Count != 1 {
		t.Fatalf("first: %v %+v", out, e)
	}
	if e.Root != `C:\Windows\explorer.exe` || e.RemoteName != "files.example" || e.RemoteAddr != "203.0.113.20" || e.RemotePort != 443 || !e.Created.Equal(sec(-3600)) {
		t.Errorf("what is known about the first: %+v", e)
	}
	again := *curlEv
	again.Time, again.RemoteAddr, again.RemoteName = sec(32), "2001:db8::1", ""
	if out, e, _ := tr.Blocked(&again, nil, nil); out != Seen || e.Count != 2 || e.Remote != "[2001:db8::1]:443" || !e.Last.Equal(sec(32)) || !e.First.Equal(sec(31)) ||
		e.RemoteName != "" || e.RemoteAddr != "2001:db8::1" {
		t.Fatalf("second: %v %+v", out, e)
	}

	// Incoming is not for the list.
	in := *curlEv
	in.Outbound = false
	if out, _, _ := tr.Blocked(&in, nil, nil); out != Ignored {
		t.Errorf("incoming: %v", out)
	}

	// A program that is not in the table: no chain, the path of the log.
	if out, e, _ := tr.Blocked(&Blocked{Time: sec(33), PID: 999, App: `\device\harddiskvolume3\x\unknown.exe`, Outbound: true}, nil, nil); out != New || e.Program != `C:\x\unknown.exe` || e.Chain != nil || e.Remote != "" {
		t.Errorf("unknown: %v %+v", out, e)
	}
	// The number is of another program by now: no chain either.
	if out, e, _ := tr.Blocked(&Blocked{Time: sec(33), PID: 400, App: `\device\harddiskvolume3\x\reused.exe`, Outbound: true}, nil, nil); out != New || e.Chain != nil {
		t.Errorf("reused: %v %+v", out, e)
	}
	// A host of services tells which, and another host is another entry.
	asked := 0
	tr.Services = func(pid int) string { asked++; return map[int]string{700: "Windows Update", 701: "Time"}[pid] }
	svchost := &Blocked{Time: sec(34), PID: 700, App: `\device\harddiskvolume3\windows\system32\svchost.exe`, Outbound: true}
	if out, e, _ := tr.Blocked(svchost, nil, nil); out != New || e.Detail != "Windows Update" {
		t.Errorf("svchost: %v %+v", out, e)
	}
	if out, e, _ := tr.Blocked(svchost, nil, nil); out != Seen || e.Count != 2 || asked != 1 {
		t.Errorf("svchost again: %v %+v, asked %d times", out, e, asked)
	}
	other := *svchost
	other.PID = 701
	if out, e, _ := tr.Blocked(&other, nil, nil); out != New || e.Detail != "Time" {
		t.Errorf("another svchost: %v %+v", out, e)
	}
	notesEv := &Blocked{Time: sec(35), PID: 500, App: `\device\harddiskvolume3\program files\notes\notes.exe`, Outbound: true}
	tr.Blocked(notesEv, nil, nil)
	if n := tr.Len(); n != 6 {
		t.Fatalf("%d entries, want 6", n)
	}
	// Nothing here is signed. The tool is on top, and of the others the
	// last one that was blocked.
	if list := tr.Entries(); list[0].Program != curl || list[1].Program != notes {
		t.Errorf("order: first %s, then %s", list[0].Program, list[1].Program)
	}
	if got, ok := tr.Entry(strings.ToLower(notes + "|")); !ok || got.Program != notes {
		t.Errorf("Entry: %+v, %v", got, ok)
	}
	// Every blocked outgoing connection of today, and all for want of a
	// rule.
	if day := tr.Today(); day != (Day{Blocked: 8, NoRule: 8}) {
		t.Errorf("today: %+v", day)
	}

	// With a rule for the program nothing is listed.
	rules := []rule.Rule{rule.ForProgram(rule.Deny, notes)}
	if out, _, _ := tr.Blocked(notesEv, rules, nil); out != Ignored {
		t.Errorf("with a rule: %v", out)
	}
	// A program that a trusted publisher signed gives the rule to add.
	const unknown = `C:\x\unknown.exe`
	trusted := []string{"Example Corp"}
	signedEv := &Blocked{Time: sec(36), PID: 999, App: `\device\harddiskvolume3\x\unknown.exe`, Outbound: true, Signer: "Example Corp"}
	out, e, r := tr.Blocked(signedEv, rules, trusted)
	if out != Allow || e.Program != unknown || !r.Equal(Derived(unknown, "Example Corp")) || r.SignedBy != "Example Corp" || r.Action != rule.Allow {
		t.Errorf("signed: %v %+v %+v", out, e, r)
	}
	// Not when the publisher is not trusted, and never for a tool.
	if out, e, _ := tr.Blocked(signedEv, rules, []string{"Other Corp"}); out != Seen || e.Publisher != "Example Corp" || !e.CanTrust() {
		t.Errorf("signed by another: %v %+v", out, e)
	}
	tool := *curlEv
	tool.Signer = "Example Corp"
	if out, e, _ := tr.Blocked(&tool, rules, trusted); out != Seen || !e.Tool || e.CanTrust() {
		t.Errorf("a tool: %v %+v", out, e)
	}

	// Apply takes what is decided off the list, and gives the rules for
	// the programs of a publisher that is now trusted.
	add := tr.Apply(rules, trusted)
	if len(add) != 1 || !add[0].Equal(Derived(unknown, "Example Corp")) {
		t.Errorf("Apply gives %+v", add)
	}
	if n := tr.Len(); n != 4 {
		t.Errorf("%d entries after Apply, want 4", n)
	}

	// With a rule the connection counts as blocked by a rule.
	if day := tr.Today(); day != (Day{Blocked: 12, NoRule: 11}) {
		t.Errorf("today, later: %+v", day)
	}

	// Later takes a program off the list until it tries again. What it
	// had under way does not count as that.
	list := tr.Entries()
	for _, e := range list {
		tr.Later(e)
	}
	reused := &Blocked{Time: sec(40), PID: 998, App: `\device\harddiskvolume3\x\reused.exe`, Outbound: true}
	if out, _, _ := tr.Blocked(reused, nil, nil); out != Ignored || tr.Len() != 0 {
		t.Errorf("right after Later: %v, %d entries", out, tr.Len())
	}
	clock = clock.Add(LaterQuiet)
	if out, e, _ := tr.Blocked(reused, nil, nil); out != New || tr.Len() != 1 || e.Count != 1 {
		t.Errorf("trying again after Later: %v, %d entries", out, tr.Len())
	}
	// Taking a decision back puts the program on the list again.
	tr.Later(list[0])
	tr.Restore(list[0])
	if _, ok := tr.Entry(list[0].Key()); !ok || tr.Len() != 2 {
		t.Errorf("after Restore: %d entries", tr.Len())
	}
	// Another day starts counting anew.
	clock = clock.Add(48 * time.Hour)
	if day := tr.Today(); day != (Day{}) {
		t.Errorf("another day: %+v", day)
	}
	tr.Clear()

	// The list has an end.
	for i := 0; i < maxEntries+20; i++ {
		tr.Blocked(&Blocked{Time: sec(100 + i), PID: 5000 + i, App: `C:\many\` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".exe", Outbound: true}, nil, nil)
	}
	if n := tr.Len(); n != maxEntries {
		t.Errorf("%d entries, want %d", n, maxEntries)
	}
	tr.Clear()
	if tr.Len() != 0 {
		t.Error("Clear")
	}
}

func TestDemo(t *testing.T) {
	tr := NewTracker()
	events := DemoEvents(tr.Procs, sec(1000))
	rules := DemoRules()
	trusted := append([]string{firewall.WindowsPublisher}, DemoPublishers...)
	news, allowed := 0, 0
	for _, ev := range events {
		switch out, _, r := tr.Blocked(ev, rules, trusted); out {
		case New:
			news++
		case Allow:
			allowed++
			rules = append(rules, r)
		}
	}
	if news != 3 || allowed != 1 || tr.Len() != 3 {
		t.Errorf("%d new, %d allowed, %d entries", news, allowed, tr.Len())
	}
	// The ones to check first are on top: the download that nobody
	// signed, then the tool that it started. The signed program follows.
	tr.Now = func() time.Time { return sec(1000) }
	list := tr.Entries()
	var names []string
	for _, e := range list {
		names = append(names, rule.Base(e.Program))
	}
	if want := []string{"photo-editor-setup.exe", "powershell.exe", "notes.exe"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("order %q, want %q", names, want)
	}
	setup, ps, notes := list[0], list[1], list[2]
	if setup.Publisher != "" || !setup.NewToday(sec(1000)) || Place(setup.Program) != Downloads || rule.Base(setup.Root) != "explorer.exe" ||
		setup.RemoteName != "dl.photo-editor.example" || setup.Risk(sec(1000)) != 7 {
		t.Errorf("the download: %+v", setup)
	}
	if !ps.Tool || ps.Publisher != firewall.WindowsPublisher || len(ps.Chain) != 2 || rule.Base(ps.Origin()) != "photo-editor-setup.exe" ||
		ps.RemoteName != "" || !ps.CheckFirst(sec(1000)) {
		t.Errorf("the tool: %+v", ps)
	}
	if notes.CheckFirst(sec(1000)) || notes.NewToday(sec(1000)) || Place(notes.Program) != NoPlace || !notes.CanTrust() {
		t.Errorf("a signed program: %+v", notes)
	}
	rules = DemoRules()
	// The rules of the demo are rules that can be added.
	m := firewall.NewManager(firewall.NewFake(), &firewall.MemStore{})
	for _, r := range rules {
		if res, err := m.Add(r); err != nil || res != firewall.Added {
			t.Errorf("%s: %v, %v", r, res, err)
		}
	}
}

type fakeAuditor struct {
	flags map[string]uint32
	err   error
}

func (a *fakeAuditor) Get(sub string) (uint32, error) { return a.flags[sub], a.err }

func (a *fakeAuditor) Set(sub string, flags uint32) error {
	if a.err != nil {
		return a.err
	}
	a.flags[sub] = flags
	return nil
}

func TestAudit(t *testing.T) {
	// Successes of the connections were on already, the rest off.
	a := &fakeAuditor{flags: map[string]uint32{SubConnection: AuditSuccess}}
	store := &firewall.MemStore{}
	if err := EnableAudit(a, store); err != nil {
		t.Fatal(err)
	}
	if a.flags[SubConnection] != AuditSuccess|AuditFailure || a.flags[SubProcess] != AuditSuccess || a.flags[SubCommandLine] != AuditSuccess {
		t.Errorf("after enable: %+v", a.flags)
	}
	saved := map[string]uint32{SubConnection: AuditSuccess, SubProcess: 0, SubCommandLine: 0}
	if !reflect.DeepEqual(store.State.Audit, saved) {
		t.Errorf("saved %+v, want %+v", store.State.Audit, saved)
	}
	// A second time, after a crash for example, keeps what was saved.
	if err := EnableAudit(a, store); err != nil || !reflect.DeepEqual(store.State.Audit, saved) {
		t.Errorf("second enable: %v, %+v", err, store.State.Audit)
	}
	if err := RestoreAudit(a, store); err != nil {
		t.Fatal(err)
	}
	if a.flags[SubConnection] != AuditSuccess || a.flags[SubProcess] != 0 || a.flags[SubCommandLine] != 0 || store.State.Audit != nil {
		t.Errorf("after restore: %+v, saved %+v", a.flags, store.State.Audit)
	}
	if err := RestoreAudit(a, store); err != nil {
		t.Errorf("restore with nothing saved: %v", err)
	}

	// What was on before stays on, and nothing is saved for it.
	a = &fakeAuditor{flags: map[string]uint32{SubConnection: AuditFailure, SubProcess: AuditSuccess | AuditFailure, SubCommandLine: AuditSuccess}}
	store = &firewall.MemStore{}
	if err := EnableAudit(a, store); err != nil || store.State.Audit != nil {
		t.Errorf("all on already: %v, %+v", err, store.State.Audit)
	}
	if err := RestoreAudit(a, store); err != nil || a.flags[SubConnection] != AuditFailure || a.flags[SubProcess] != AuditSuccess|AuditFailure {
		t.Errorf("restore: %v, %+v", err, a.flags)
	}

	// The settings of the firewall in the state are left alone.
	a = &fakeAuditor{flags: map[string]uint32{}}
	store = &firewall.MemStore{State: firewall.State{Saved: &firewall.Settings{}}}
	EnableAudit(a, store)
	RestoreAudit(a, store)
	if store.State.Saved == nil || store.State.Audit != nil {
		t.Errorf("state: %+v", store.State)
	}

	denied := errors.New("denied")
	if err := EnableAudit(&fakeAuditor{flags: map[string]uint32{}, err: denied}, &firewall.MemStore{}); err != denied {
		t.Errorf("error: %v", err)
	}
}

// The table forgets the oldest programs when it is full. The ones that
// still run have to stay: they started the others.
func TestTableFull(t *testing.T) {
	base := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	code := Proc{PID: 100, ParentPID: 50, Path: `C:\Apps\Code.exe`, Started: base}
	node := Proc{PID: 200, ParentPID: 100, Path: `C:\Apps\node.exe`, Started: base.Add(time.Second)}
	chain := func(live func() []Proc) string {
		tb := NewTable()
		tb.Live = live
		tb.Start(code)
		tb.Start(node)
		for i := 0; i < maxProcs+10; i++ {
			tb.Start(Proc{PID: 10000 + i*4, ParentPID: 50, Path: `C:\x\tool.exe`, Started: base.Add(time.Hour + time.Duration(i)*time.Second)})
		}
		at := base.Add(4 * time.Hour)
		tb.Start(Proc{PID: 300, ParentPID: 200, Path: `C:\Git\git.exe`, ParentPath: node.Path, Started: at})
		var names []string
		for _, p := range tb.Chain(300, at) {
			names = append(names, rule.Base(p.Path))
		}
		return strings.Join(names, " < ")
	}
	if got := chain(func() []Proc { return []Proc{code, node} }); got != "node.exe < Code.exe" {
		t.Errorf("with the programs that run: %q", got)
	}
	// Without them the log still names the one that started it.
	if got := chain(nil); got != "node.exe" {
		t.Errorf("without the programs that run: %q", got)
	}
}

// TestDetails checks what is kept about a program for its details.
func TestDetails(t *testing.T) {
	const (
		rundll  = `C:\Windows\System32\rundll32.exe`
		svchost = `C:\Windows\System32\svchost.exe`
	)
	tr := NewTracker()
	tr.Services = func(pid int) string { return map[int]string{100: "Task Scheduler"}[pid] }
	tr.Procs.Add(Proc{PID: 50, ParentPID: 4, Path: `C:\Windows\System32\services.exe`, Started: sec(0)})
	tr.Procs.Add(Proc{PID: 100, ParentPID: 50, Path: svchost, Started: sec(1), CommandLine: "svchost.exe -k netsvcs"})
	tr.Procs.Start(Proc{PID: 200, ParentPID: 100, Path: rundll, Started: sec(10), CommandLine: "rundll32.exe some.dll,Run", Account: "SYSTEM"})
	var e Entry
	for i, addr := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.1"} {
		_, e, _ = tr.Blocked(&Blocked{Time: sec(11 + i), PID: 200, App: rundll, Outbound: true, RemoteAddr: addr, RemotePort: 443, Proto: 6}, nil, nil)
	}
	if e.Proc.CommandLine != "rundll32.exe some.dll,Run" || e.Proc.Account != "SYSTEM" {
		t.Errorf("process %+v", e.Proc)
	}
	if len(e.Parents) != 2 || e.Parents[0].Path != svchost || e.Parents[0].Services != "Task Scheduler" || e.Parents[0].CommandLine == "" {
		t.Errorf("parents %+v", e.Parents)
	}
	if len(e.Chain) != 0 || e.Root != svchost {
		t.Errorf("chain %q, root %q", e.Chain, e.Root)
	}
	want := []Remote{
		{Addr: "192.0.2.1", Port: 443, Proto: "TCP", Count: 2, Last: sec(13)},
		{Addr: "192.0.2.2", Port: 443, Proto: "TCP", Count: 1, Last: sec(12)},
	}
	if !reflect.DeepEqual(e.Remotes, want) {
		t.Errorf("remotes %+v", e.Remotes)
	}
}
