package monitor

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/maussoft/sfw4win/internal/rule"
)

// Proc is a program that runs, or ran.
type Proc struct {
	PID       int
	ParentPID int
	Path      string
	// ParentPath is the program that started it, when the log told.
	ParentPath string
	Started    time.Time // zero when not known
	// What there is to tell about it, each empty when not known.
	CommandLine string
	Account     string
	Services    string // the services that run in it; only the tracker fills it
}

// Table remembers which program started which. Windows gives the number
// of a program that ended to a new one, so a number alone does not say
// which program it was: the time tells them apart.
type Table struct {
	// Live lists the programs that run now, or is nil. The table asks
	// for them after it forgot the oldest half: the oldest are also the
	// programs that run all day and that started the others.
	Live func() []Proc

	mu    sync.Mutex
	procs map[int][]Proc // by PID, the oldest first
	count int
}

// maxProcs is how many programs the table remembers before it forgets the
// oldest half.
const maxProcs = 8192

// slack is how far the clocks of two sources can be apart: the start of a
// program as Windows keeps it and as the log has it.
const slack = 2 * time.Second

// NewTable returns an empty table.
func NewTable() *Table { return &Table{procs: map[int][]Proc{}} }

// Add puts a program that runs in the table, from a list of the programs
// of Windows. A program that is in the table already only gets what was
// missing.
func (t *Table) Add(p Proc) { t.add(p, false) }

// Start puts a program in the table that the log says was started. That
// is a new program, also when the table has one with its number.
func (t *Table) Start(p Proc) { t.add(p, true) }

func (t *Table) add(p Proc, isNew bool) {
	if p.PID <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.insert(p, isNew)
	if t.count > maxProcs {
		t.prune()
		if t.Live != nil {
			for _, live := range t.Live() {
				if live.PID > 0 {
					t.insert(live, false)
				}
			}
		}
	}
}

// insert does the work of add. The caller holds the lock.
func (t *Table) insert(p Proc, isNew bool) {
	list := t.procs[p.PID]
	for i := len(list) - 1; i >= 0; i-- {
		e := &list[i]
		near := !e.Started.IsZero() && !p.Started.IsZero() && absDuration(e.Started.Sub(p.Started)) <= slack
		// Without a time on one side it is the last program with the
		// number, unless the log says that this one is new.
		guess := !isNew && i == len(list)-1 && (e.Started.IsZero() || p.Started.IsZero())
		if (near || guess) && sameProgram(e.Path, p.Path) {
			if len(p.Path) > len(e.Path) { // a full path instead of a name
				e.Path = p.Path
			}
			if e.ParentPID == 0 {
				e.ParentPID = p.ParentPID
			}
			if e.ParentPath == "" {
				e.ParentPath = p.ParentPath
			}
			if e.CommandLine == "" {
				e.CommandLine = p.CommandLine
			}
			if e.Account == "" {
				e.Account = p.Account
			}
			if e.Started.IsZero() {
				e.Started = p.Started
			}
			return
		}
	}
	list = append(list, p)
	sort.SliceStable(list, func(i, j int) bool { return list[i].Started.Before(list[j].Started) })
	t.procs[p.PID] = list
	t.count++
}

// sameProgram reports whether two paths can be the same program. One of
// them can be empty or only a file name.
func sameProgram(a, b string) bool {
	return a == "" || b == "" || strings.EqualFold(a, b) || strings.EqualFold(rule.Base(a), rule.Base(b))
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// prune forgets the oldest half. The caller holds the lock.
func (t *Table) prune() {
	var times []time.Time
	for _, list := range t.procs {
		for _, p := range list {
			times = append(times, p.Started)
		}
	}
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	cut := times[len(times)/2]
	t.count = 0
	for pid, list := range t.procs {
		keep := list[:0]
		for _, p := range list {
			if !p.Started.Before(cut) {
				keep = append(keep, p)
			}
		}
		if len(keep) == 0 {
			delete(t.procs, pid)
			continue
		}
		t.procs[pid] = keep
		t.count += len(keep)
	}
}

// Lookup finds the program that had a number at a time: the last one that
// started before it. A zero time finds the last one.
func (t *Table) Lookup(pid int, at time.Time) (Proc, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lookup(pid, at)
}

func (t *Table) lookup(pid int, at time.Time) (Proc, bool) {
	list := t.procs[pid]
	for i := len(list) - 1; i >= 0; i-- {
		if at.IsZero() || !list[i].Started.After(at.Add(slack)) {
			return list[i], true
		}
	}
	return Proc{}, false
}

// Chain returns the programs that led to a program: the one that started
// it first, then the one that started that, and so on. It ends before a
// program of Windows that starts everything, such as Explorer: what the
// user started is the last of the chain.
func (t *Table) Chain(pid int, at time.Time) []Proc {
	chain, _ := t.Origin(pid, at)
	return chain
}

// Origin returns the chain of a program, and the program of Windows that
// the chain ends before: Explorer for what the user started. It is empty
// when that is not known.
func (t *Table) Origin(pid int, at time.Time) (chain []Proc, root string) {
	return origin(t.Parents(pid, at))
}

func origin(parents []Proc) (chain []Proc, root string) {
	for _, p := range parents {
		if IsRoot(p.Path) {
			return chain, p.Path
		}
		chain = append(chain, p)
	}
	return chain, ""
}

// Parents returns every program that led to a program, as far as known:
// the chain, and the programs of Windows that it starts from.
func (t *Table) Parents(pid int, at time.Time) []Proc {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.lookup(pid, at)
	if !ok {
		return nil
	}
	var parents []Proc
	seen := map[int]bool{pid: true}
	for len(parents) < 16 {
		if p.ParentPID <= 4 || seen[p.ParentPID] { // 0 is nothing and 4 is Windows itself
			break
		}
		when := p.Started
		if when.IsZero() {
			when = at
		}
		parent, ok := t.lookup(p.ParentPID, when)
		if p.ParentPath != "" && (!ok || !sameProgram(parent.Path, p.ParentPath)) {
			// The log named it; what started that one is not known.
			parent, ok = Proc{PID: p.ParentPID, Path: p.ParentPath}, true
		}
		if !ok || parent.Path == "" {
			break
		}
		seen[parent.PID] = true
		parents = append(parents, parent)
		p = parent
	}
	return parents
}

// roots are the programs of Windows that start the programs of the user
// and the services. A rule for everything that one of them starts would
// be a rule for everything.
var roots = map[string]bool{
	"system": true, "registry": true, "smss.exe": true, "csrss.exe": true, "wininit.exe": true,
	"winlogon.exe": true, "services.exe": true, "lsass.exe": true, "svchost.exe": true,
	"userinit.exe": true, "explorer.exe": true, "sihost.exe": true, "taskhostw.exe": true,
	"taskeng.exe": true, "runtimebroker.exe": true, "dllhost.exe": true, "wmiprvse.exe": true,
	"startmenuexperiencehost.exe": true, "shellexperiencehost.exe": true, "searchhost.exe": true,
	"searchapp.exe": true, "ctfmon.exe": true, "dwm.exe": true, "fontdrvhost.exe": true,
	"applicationframehost.exe": true, "consent.exe": true,
}

// IsRoot reports whether a program is one of Windows that starts the
// programs of the user.
func IsRoot(path string) bool { return roots[strings.ToLower(rule.Base(path))] }
