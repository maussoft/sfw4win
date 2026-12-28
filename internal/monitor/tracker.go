package monitor

import (
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/maussoft/sfw4win/internal/rule"
)

// Entry is a program whose outgoing connections were blocked and that has
// no rule yet: a line of the list of blocked connections.
type Entry struct {
	Program   string   // the full path
	Publisher string   // who signed it; empty without a valid signature
	Tool      bool     // it runs what others give it, see IsTool
	Chain     []string // the programs that led to it: the one that started it first
	Root      string   // the program of Windows that the chain starts from, such as Explorer
	Detail    string   // the services that run in it, when it is a host of services
	Remote    string   // the other end of the last blocked connection: "1.2.3.4:443"
	Proto     string   // "TCP"
	Count     int      // blocked connections
	First     time.Time
	Last      time.Time

	// The other end once more, in its parts, and the name that the
	// program looked up for it when that is known.
	RemoteAddr string
	RemotePort int
	RemoteName string
	// Created is when the file of the program was made; zero when that
	// is not known.
	Created time.Time

	// For the details: the process that was blocked last, every program
	// that led to it (also the ones of Windows, the nearest first) and
	// where the program wanted to connect to, the last one first.
	Proc    Proc
	Parents []Proc
	Remotes []Remote
}

// Remote is an address that a program wanted to connect to.
type Remote struct {
	Addr  string
	Port  int
	Proto string
	Name  string // see Blocked.RemoteName
	Count int
	Last  time.Time
}

// maxRemotes is how many addresses of a program are remembered.
const maxRemotes = 50

// addRemote puts an address in front of the others, and counts it when it
// was there already. The list that was given is not changed.
func addRemote(list []Remote, r Remote) []Remote {
	out := []Remote{r}
	for _, have := range list {
		if have.Addr == r.Addr && have.Port == r.Port && have.Proto == r.Proto {
			out[0].Count += have.Count
			if r.Name == "" {
				out[0].Name = have.Name
			}
		} else if len(out) < maxRemotes {
			out = append(out, have)
		}
	}
	return out
}

// Origin is the program at the start of the chain: what the user, or
// Windows, started. It is empty when nothing is known to have led to the
// program.
func (e Entry) Origin() string {
	if len(e.Chain) == 0 {
		return ""
	}
	return e.Chain[len(e.Chain)-1]
}

// Key tells the entries apart: a program is one entry, whatever started
// it, and a host of other services is another.
func (e Entry) Key() string { return strings.ToLower(e.Program + "|" + e.Detail) }

// CanTrust reports whether trusting the publisher of the program would
// allow it.
func (e Entry) CanTrust() bool { return e.Publisher != "" && !e.Tool }

// NewToday reports whether the file of the program was made in the last
// day: a download of five to twelve is still new at five past.
func (e Entry) NewToday(now time.Time) bool {
	return !e.Created.IsZero() && now.Sub(e.Created) < 24*time.Hour
}

// Risk tells how much there is to check about the program before it is
// allowed: the most when nobody signed it, and more when it runs what
// others give it, when it is where downloads and temporary files are, and
// when its file is from today. Zero is a signed program that is installed.
func (e Entry) Risk(now time.Time) int {
	risk := 0
	if e.Publisher == "" {
		risk += 4
	}
	if e.Tool {
		risk += 2
	}
	if Place(e.Program) != NoPlace {
		risk += 2
	}
	if e.NewToday(now) {
		risk++
	}
	return risk
}

// CheckFirst reports whether the program is one to look at before the
// others.
func (e Entry) CheckFirst(now time.Time) bool { return e.Risk(now) > 0 }

// Where a program is, when that says something about it.
const (
	NoPlace   = ""
	Downloads = "Downloads"
	Desktop   = "Desktop"
	Temp      = "Temp"
)

// Place tells whether a program is in a folder where programs are not
// installed: the downloads, the desktop or a folder for temporary files.
func Place(path string) string {
	lower := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	switch {
	case strings.Contains(lower, `\downloads\`):
		return Downloads
	case strings.Contains(lower, `\temp\`), strings.Contains(lower, `\tmp\`):
		return Temp
	case strings.Contains(lower, `\desktop\`):
		return Desktop
	}
	return NoPlace
}

// Stats counts what was read from the log of Windows since the monitor
// started. It tells whether the log reaches sfw4win at all.
type Stats struct {
	Blocked int // blocked outgoing connections
	Started int // starts of programs
	Unread  int // events that could not be read
}

// Verdict is what the rules say about a blocked program.
type Verdict int

const (
	Undecided Verdict = iota // no rule: it is for the user to decide
	HasRule                  // the program has a rule of its own
	Trusted                  // a trusted publisher signed it: it gets a rule
)

// Decide tells what the rules and the trusted publishers say about the
// outgoing connections of a program. A rule of the program itself comes
// first: a program that the user blocked stays blocked, whoever signed
// it. And a tool is never allowed for its signature.
func Decide(program, publisher string, rules []rule.Rule, trusted []string) Verdict {
	for _, r := range rules {
		if r.Dir == rule.Out && !r.Disabled && r.ProgramOnly() && strings.EqualFold(r.Program, program) {
			return HasRule
		}
	}
	if publisher == "" || IsTool(program) {
		return Undecided
	}
	for _, name := range trusted {
		if name == publisher {
			return Trusted
		}
	}
	return Undecided
}

// ToolKind is what a tool does for whoever starts it.
type ToolKind int

const (
	NoTool  ToolKind = iota
	Scripts          // it runs scripts and commands: a shell, a host of scripts, an interpreter
	Loader           // it runs the code of others: libraries, installers, builds
	Fetcher          // it connects for others: downloads, uploads, remote sessions
)

// tools are the programs that connect for whoever starts them: shells,
// hosts of scripts, downloaders, loaders of the code of others and
// interpreters. The signature of such a program tells who made it, not
// what it is made to do now, so a trusted publisher does not allow it.
var tools = map[string]ToolKind{
	"cmd.exe": Scripts, "powershell.exe": Scripts, "powershell_ise.exe": Scripts, "pwsh.exe": Scripts,
	"wscript.exe": Scripts, "cscript.exe": Scripts, "mshta.exe": Scripts, "wmic.exe": Scripts, "hh.exe": Loader,
	"rundll32.exe": Loader, "regsvr32.exe": Loader, "dllhost.exe": Loader, "msiexec.exe": Loader,
	"installutil.exe": Loader, "regasm.exe": Loader, "regsvcs.exe": Loader, "msbuild.exe": Loader, "dotnet.exe": Loader,
	"certutil.exe": Fetcher, "bitsadmin.exe": Fetcher, "curl.exe": Fetcher, "wget.exe": Fetcher,
	"ftp.exe": Fetcher, "tftp.exe": Fetcher, "ssh.exe": Fetcher, "scp.exe": Fetcher, "sftp.exe": Fetcher, "telnet.exe": Fetcher,
	"wsl.exe": Scripts, "bash.exe": Scripts, "sh.exe": Scripts,
	"python.exe": Scripts, "pythonw.exe": Scripts, "python3.exe": Scripts, "node.exe": Scripts, "java.exe": Scripts, "javaw.exe": Scripts,
	"ruby.exe": Scripts, "perl.exe": Scripts, "php.exe": Scripts,
}

// Tool tells what kind of tool a program is, or NoTool.
func Tool(path string) ToolKind { return tools[strings.ToLower(rule.Base(path))] }

// IsTool reports whether a program runs what others give it, so that its
// publisher says little about its connections.
func IsTool(path string) bool { return Tool(path) != NoTool }

// Derived is the rule for a program that a trusted publisher signed.
func Derived(program, publisher string) rule.Rule {
	r := rule.ForProgram(rule.Allow, program)
	r.SignedBy = publisher
	return r
}

// Picked is the rule for a program that the user picked to allow, and the
// publisher that becomes trusted with it. A program with a valid signature
// is allowed through its publisher: the next program of that publisher
// then needs no question. A program without one, and a tool, gets a rule
// of its own and no publisher is trusted.
func Picked(program, publisher string) (r rule.Rule, trust string) {
	if publisher == "" || IsTool(program) {
		return rule.ForProgram(rule.Allow, program), ""
	}
	return Derived(program, publisher), publisher
}

// Outcome is what a blocked connection led to.
type Outcome int

const (
	Ignored Outcome = iota // nothing to show: incoming, decided, or put off for a moment
	Seen                   // one more of an entry of the list
	New                    // a new entry of the list
	Allow                  // a rule has to be added: see Decide
)

// maxEntries is how long the list of blocked programs gets.
const maxEntries = 200

// LaterQuiet is how long "Later" keeps a program quiet. After that the
// program counts as trying again. A program seldom tries once: without
// this, what it had under way would bring it back at once.
const LaterQuiet = 30 * time.Second

// Day counts the blocked outgoing connections of a day, as far as
// sfw4win saw them.
type Day struct {
	Blocked int // all of them
	NoRule  int // of those, the ones of a program that had no rule
}

// Tracker keeps the list of blocked programs. It is used from one thread.
type Tracker struct {
	Procs  *Table
	Drives Drives
	// Services names the services that run in a program, or is nil.
	Services func(pid int) string
	// Now tells the time, for the tests. Nil is the clock.
	Now func() time.Time

	entries map[string]*Entry
	quiet   map[string]time.Time // put off with Later, until when
	details map[int]string       // the services of a program, by its PID
	day     string               // the day that is counted
	count   Day
}

// NewTracker returns a tracker with an empty list.
func NewTracker() *Tracker {
	return &Tracker{Procs: NewTable(), Drives: Drives{}, entries: map[string]*Entry{}, quiet: map[string]time.Time{}, details: map[int]string{}}
}

func (t *Tracker) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// today returns the counters of today, and starts anew when the day is
// another one.
func (t *Tracker) today() *Day {
	if day := t.now().Local().Format("2006-01-02"); day != t.day {
		t.day, t.count = day, Day{}
	}
	return &t.count
}

// Today tells how many outgoing connections were blocked today.
func (t *Tracker) Today() Day { return *t.today() }

// Blocked takes a blocked connection. With the outcome Allow the returned
// rule has to be added, and the entry tells for which program; with Seen
// and New the entry is the line of the list.
func (t *Tracker) Blocked(ev *Blocked, rules []rule.Rule, trusted []string) (Outcome, Entry, rule.Rule) {
	if !ev.Outbound || ev.App == "" {
		return Ignored, Entry{}, rule.Rule{}
	}
	path := t.Drives.Path(ev.App)
	var chain []string
	root := ""
	self := Proc{PID: ev.PID}
	var parents []Proc
	if p, ok := t.Procs.Lookup(ev.PID, ev.Time); ok && sameProgram(p.Path, path) {
		if strings.EqualFold(p.Path, path) {
			path = p.Path // with the capitals of the disk
		}
		self = p
		parents = t.Procs.Parents(ev.PID, ev.Time)
		var procs []Proc
		procs, root = origin(parents)
		for _, c := range procs {
			chain = append(chain, c.Path)
		}
	}
	e := Entry{Program: path, Publisher: ev.Signer, Tool: IsTool(path), Chain: chain, Root: root,
		Proto: ProtoName(ev.Proto), Count: 1, First: ev.Time, Last: ev.Time,
		RemoteAddr: ev.RemoteAddr, RemotePort: ev.RemotePort, RemoteName: ev.RemoteName, Created: ev.Created,
		Proc: self, Parents: parents}
	if ev.RemoteAddr != "" {
		e.Remotes = []Remote{{Addr: ev.RemoteAddr, Port: ev.RemotePort, Proto: e.Proto, Name: ev.RemoteName, Count: 1, Last: ev.Time}}
		e.Remote = ev.RemoteAddr
		if ev.RemotePort > 0 {
			e.Remote = net.JoinHostPort(ev.RemoteAddr, strconv.Itoa(ev.RemotePort))
		}
	}
	day := t.today()
	day.Blocked++
	switch Decide(path, ev.Signer, rules, trusted) {
	case HasRule:
		return Ignored, e, rule.Rule{}
	case Trusted:
		day.NoRule++
		return Allow, e, Derived(path, ev.Signer)
	}
	day.NoRule++
	// Windows has many of svchost.exe, each with services of its own.
	e.Detail = t.services(path, ev.PID)
	e.Proc.Services = e.Detail
	for i := range e.Parents {
		e.Parents[i].Services = t.services(e.Parents[i].Path, e.Parents[i].PID)
	}
	key := e.Key()
	if until, ok := t.quiet[key]; ok {
		if t.now().Before(until) {
			return Ignored, e, rule.Rule{}
		}
		delete(t.quiet, key) // it tries again
	}
	if have := t.entries[key]; have != nil {
		have.Count++
		have.Last, have.Remote, have.Proto = e.Last, e.Remote, e.Proto
		have.RemoteAddr, have.RemotePort, have.RemoteName = e.RemoteAddr, e.RemotePort, e.RemoteName
		have.Proc, have.Parents = e.Proc, e.Parents
		for _, r := range e.Remotes {
			have.Remotes = addRemote(have.Remotes, r)
		}
		have.Publisher = e.Publisher // the file can be another one by now
		if !e.Created.IsZero() {
			have.Created = e.Created
		}
		if len(e.Chain) > 0 || e.Root != "" {
			have.Chain, have.Root = e.Chain, e.Root
		}
		return Seen, *have, rule.Rule{}
	}
	if len(t.entries) >= maxEntries {
		t.dropOldest()
	}
	t.entries[key] = &e
	return New, e, rule.Rule{}
}

// services names the services in a program, when it is svchost.exe.
func (t *Tracker) services(path string, pid int) string {
	if t.Services == nil || !strings.EqualFold(rule.Base(path), "svchost.exe") {
		return ""
	}
	names, known := t.details[pid]
	if !known {
		if len(t.details) >= 1024 {
			clear(t.details)
		}
		names = t.Services(pid)
		t.details[pid] = names
	}
	return names
}

func (t *Tracker) dropOldest() {
	oldest := ""
	for key, e := range t.entries {
		if oldest == "" || e.Last.Before(t.entries[oldest].Last) {
			oldest = key
		}
	}
	delete(t.entries, oldest)
}

// Entries returns the list: the programs to check first on top, and of
// the ones with as much to check the last blocked one first.
func (t *Tracker) Entries() []Entry {
	now := t.now()
	out := make([]Entry, 0, len(t.entries))
	for _, e := range t.entries {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i].Risk(now), out[j].Risk(now); a != b {
			return a > b
		}
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].Key() < out[j].Key()
	})
	return out
}

// Len is the length of the list.
func (t *Tracker) Len() int { return len(t.entries) }

// Entry finds an entry of the list by its key.
func (t *Tracker) Entry(key string) (Entry, bool) {
	if e := t.entries[key]; e != nil {
		return *e, true
	}
	return Entry{}, false
}

// Later takes an entry off the list without a rule: the user does not
// want to decide now. The program stays blocked, and it is back on the
// list when it tries again.
func (t *Tracker) Later(e Entry) {
	delete(t.entries, e.Key())
	if len(t.quiet) >= 1024 {
		clear(t.quiet)
	}
	t.quiet[e.Key()] = t.now().Add(LaterQuiet)
}

// Restore puts an entry back on the list, for the user who takes a
// decision back.
func (t *Tracker) Restore(e Entry) {
	delete(t.quiet, e.Key())
	if t.entries[e.Key()] == nil {
		if len(t.entries) >= maxEntries {
			t.dropOldest()
		}
		t.entries[e.Key()] = &e
	}
}

// Apply takes the entries off the list that the rules and the trusted
// publishers now decide. It returns the rules that have to be added for
// them: a program on the list whose publisher is now trusted would
// otherwise stay blocked until it tries again and fails once more.
func (t *Tracker) Apply(rules []rule.Rule, trusted []string) []rule.Rule {
	var add []rule.Rule
	for key, e := range t.entries {
		switch Decide(e.Program, e.Publisher, rules, trusted) {
		case Undecided:
			continue
		case Trusted:
			add = append(add, Derived(e.Program, e.Publisher))
		}
		delete(t.entries, key)
	}
	sort.Slice(add, func(i, j int) bool { return add[i].Program < add[j].Program })
	return add
}

// Clear empties the list.
func (t *Tracker) Clear() {
	t.entries = map[string]*Entry{}
	clear(t.details)
}
