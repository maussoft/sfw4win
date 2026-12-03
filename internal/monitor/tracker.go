package monitor

import (
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mevdschee/sfw4win/internal/rule"
)

// Entry is a program whose outgoing connections were blocked and that has
// no rule yet: a line of the list of blocked connections.
type Entry struct {
	Program   string   // the full path
	Publisher string   // who signed it; empty without a valid signature
	Tool      bool     // it runs what others give it, see IsTool
	Chain     []string // the programs that led to it: the one that started it first
	Detail    string   // the services that run in it, when it is a host of services
	Remote    string   // the other end of the last blocked connection: "1.2.3.4:443"
	Proto     string   // "TCP"
	Count     int      // blocked connections
	First     time.Time
	Last      time.Time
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

// tools are the programs that connect for whoever starts them: shells,
// hosts of scripts, downloaders, loaders of the code of others and
// interpreters. The signature of such a program tells who made it, not
// what it is made to do now, so a trusted publisher does not allow it.
var tools = map[string]bool{
	"cmd.exe": true, "powershell.exe": true, "powershell_ise.exe": true, "pwsh.exe": true,
	"wscript.exe": true, "cscript.exe": true, "mshta.exe": true, "wmic.exe": true, "hh.exe": true,
	"rundll32.exe": true, "regsvr32.exe": true, "dllhost.exe": true, "msiexec.exe": true,
	"installutil.exe": true, "regasm.exe": true, "regsvcs.exe": true, "msbuild.exe": true, "dotnet.exe": true,
	"certutil.exe": true, "bitsadmin.exe": true, "curl.exe": true, "wget.exe": true,
	"ftp.exe": true, "tftp.exe": true, "ssh.exe": true, "scp.exe": true, "sftp.exe": true, "telnet.exe": true,
	"wsl.exe": true, "bash.exe": true, "sh.exe": true,
	"python.exe": true, "pythonw.exe": true, "python3.exe": true, "node.exe": true, "java.exe": true, "javaw.exe": true,
	"ruby.exe": true, "perl.exe": true, "php.exe": true,
}

// IsTool reports whether a program runs what others give it, so that its
// publisher says little about its connections.
func IsTool(path string) bool { return tools[strings.ToLower(rule.Base(path))] }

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
	Ignored Outcome = iota // nothing to show: incoming, decided, or dismissed
	Seen                   // one more of an entry of the list
	New                    // a new entry of the list
	Allow                  // a rule has to be added: see Decide
)

// maxEntries is how long the list of blocked programs gets.
const maxEntries = 200

// Tracker keeps the list of blocked programs. It is used from one thread.
type Tracker struct {
	Procs  *Table
	Drives Drives
	// Services names the services that run in a program, or is nil.
	Services func(pid int) string

	entries map[string]*Entry
	muted   map[string]bool
	details map[int]string // the services of a program, by its PID
}

// NewTracker returns a tracker with an empty list.
func NewTracker() *Tracker {
	return &Tracker{Procs: NewTable(), Drives: Drives{}, entries: map[string]*Entry{}, muted: map[string]bool{}, details: map[int]string{}}
}

// Blocked takes a blocked connection. With the outcome Allow the returned
// rule has to be added, and the entry tells for which program; with Seen
// and New the entry is the line of the list.
func (t *Tracker) Blocked(ev *Blocked, rules []rule.Rule, trusted []string) (Outcome, Entry, rule.Rule) {
	if !ev.Outbound || ev.App == "" {
		return Ignored, Entry{}, rule.Rule{}
	}
	path := t.Drives.Path(ev.App)
	var chain []string
	if p, ok := t.Procs.Lookup(ev.PID, ev.Time); ok && sameProgram(p.Path, path) {
		if strings.EqualFold(p.Path, path) {
			path = p.Path // with the capitals of the disk
		}
		for _, c := range t.Procs.Chain(ev.PID, ev.Time) {
			chain = append(chain, c.Path)
		}
	}
	e := Entry{Program: path, Publisher: ev.Signer, Tool: IsTool(path), Chain: chain,
		Proto: ProtoName(ev.Proto), Count: 1, First: ev.Time, Last: ev.Time}
	if ev.RemoteAddr != "" {
		e.Remote = ev.RemoteAddr
		if ev.RemotePort > 0 {
			e.Remote = net.JoinHostPort(ev.RemoteAddr, strconv.Itoa(ev.RemotePort))
		}
	}
	switch Decide(path, ev.Signer, rules, trusted) {
	case HasRule:
		return Ignored, e, rule.Rule{}
	case Trusted:
		return Allow, e, Derived(path, ev.Signer)
	}
	// Windows has many of svchost.exe, each with services of its own.
	if t.Services != nil && strings.EqualFold(rule.Base(path), "svchost.exe") {
		detail, known := t.details[ev.PID]
		if !known {
			if len(t.details) >= 1024 {
				clear(t.details)
			}
			detail = t.Services(ev.PID)
			t.details[ev.PID] = detail
		}
		e.Detail = detail
	}
	key := e.Key()
	if t.muted[key] {
		return Ignored, e, rule.Rule{}
	}
	if have := t.entries[key]; have != nil {
		have.Count++
		have.Last, have.Remote, have.Proto = e.Last, e.Remote, e.Proto
		have.Publisher = e.Publisher // the file can be another one by now
		if len(e.Chain) > 0 {
			have.Chain = e.Chain
		}
		return Seen, *have, rule.Rule{}
	}
	if len(t.entries) >= maxEntries {
		t.dropOldest()
	}
	t.entries[key] = &e
	return New, e, rule.Rule{}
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

// Entries returns the list, the last blocked program first.
func (t *Tracker) Entries() []Entry {
	out := make([]Entry, 0, len(t.entries))
	for _, e := range t.entries {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].Key() < out[j].Key()
	})
	return out
}

// Len is the length of the list.
func (t *Tracker) Len() int { return len(t.entries) }

// Dismiss takes an entry off the list, and keeps it off until sfw4win
// starts again: the user does not want to decide now.
func (t *Tracker) Dismiss(e Entry) {
	delete(t.entries, e.Key())
	t.muted[e.Key()] = true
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
