// Package firewall is the firewall of Windows as sfw4win uses it. sfw4win
// filters nothing itself: its rules are rules of the Windows Defender
// Firewall, which keep working when sfw4win is not running. Every rule it
// adds is in the group "sfw4win", and it only ever reads, changes and
// removes the rules of that group.
//
// Firewall is the part of Windows that is needed, and Manager is what the
// command line and the window do with it. Manager has no Windows in it and
// is tested with a firewall in memory.
package firewall

import (
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/maussoft/sfw4win/internal/rule"
)

// Group is the group of every rule of sfw4win in the firewall of Windows.
const Group = "sfw4win"

// WindowsPublisher is the name that the parts of Windows itself are signed
// with. It is trusted from the moment that outgoing connections need a
// rule: without, its services and its updates all end up in the list of
// blocked programs.
const WindowsPublisher = "Microsoft Windows"

// ErrAccessDenied is what a change fails with when the program does not
// run as an administrator.
var ErrAccessDenied = errors.New("access denied")

// IsAccessDenied reports whether an error means that the program does not
// run as an administrator, which changing the firewall needs.
func IsAccessDenied(err error) bool {
	return errors.Is(err, ErrAccessDenied) || isDenied(err)
}

// Profile is what the firewall does on one kind of network.
type Profile struct {
	Enabled bool        `json:"enabled"`
	In      rule.Action `json:"in"`  // an incoming connection without a rule
	Out     rule.Action `json:"out"` // an outgoing connection without a rule
}

// Settings are the settings of the firewall for the three kinds of
// network: domain, private and public. sfw4win changes all three together.
type Settings struct {
	Profiles [3]Profile `json:"profiles"`
}

// ProfileNames name the profiles of Settings.
var ProfileNames = [3]string{"domain", "private", "public"}

// Enabled reports whether the firewall is on for every kind of network.
func (s Settings) Enabled() bool {
	for _, p := range s.Profiles {
		if !p.Enabled {
			return false
		}
	}
	return true
}

// Default returns what happens to a connection without a rule. When the
// kinds of network differ it is the weakest of them: allow.
func (s Settings) Default(dir rule.Dir) rule.Action {
	for _, p := range s.Profiles {
		a := p.In
		if dir == rule.Out {
			a = p.Out
		}
		if a == rule.Allow {
			return rule.Allow
		}
	}
	return rule.Deny
}

// Mixed reports whether the kinds of network have different settings, so
// that Enabled and Default do not tell everything.
func (s Settings) Mixed() bool {
	return s.Profiles[0] != s.Profiles[1] || s.Profiles[1] != s.Profiles[2]
}

// Firewall is the firewall of Windows. The rules are the rules of the
// group of sfw4win, as Windows has them: a rule with a port is for TCP or
// for UDP.
type Firewall interface {
	Settings() (Settings, error)
	SetSettings(Settings) error
	Rules() ([]rule.Rule, error)
	Add(rule.Rule) error
	// Remove removes one rule that is equal to the given one.
	Remove(rule.Rule) error
	// Clear removes every rule of the group, also one that Rules cannot
	// read.
	Clear() error
	// Others lists the rules of Windows that are not of sfw4win and that
	// let incoming connections in on the network of this moment.
	Others() ([]Foreign, error)
}

// Foreign is a rule of Windows itself, or of another program, that lets
// incoming connections in. sfw4win never changes such a rule. It reads
// them to tell the truth about a program that listens: no rule of sfw4win
// for it does not mean that nobody can reach it.
type Foreign struct {
	Name    string     // as Windows shows it
	Program string     // the full path, "System", or empty for every program
	Service string     // the service that it is for, or empty
	Proto   rule.Proto // AnyProto for every protocol
	Ports   string     // the ports of this computer as Windows has them; empty for all
	// Package is the security identifier of the app package, such as one
	// from the Microsoft Store, that the rule is for, or empty.
	Package string
	// Owner is the security identifier of the user whose apps the rule is
	// for, or empty. Without a package it is for every app of that user.
	Owner string
}

// Admits reports whether the rule lets connections in to a program that
// listens on a port.
func (f Foreign) Admits(program string, proto rule.Proto, port int) bool {
	if f.Proto != rule.AnyProto && f.Proto != proto {
		return false
	}
	if f.Program != "" && !strings.EqualFold(f.Program, program) {
		return false
	}
	if f.Package != "" || f.Owner != "" {
		// A rule for an app package, or for the apps of a user, names no
		// program: it is for the apps that Windows runs in a container
		// of their own, such as those from the Microsoft Store, and not
		// for other programs. Which program runs in such a container is
		// not known here.
		return false
	}
	ports := strings.TrimSpace(f.Ports)
	if ports == "" || ports == "*" {
		// A rule for a service names the program that hosts it, which
		// hosts others too: without a port it says too little.
		return f.Service == ""
	}
	return HasPort(ports, port)
}

// HasPort reports whether a list of ports as Windows writes it, such as
// "80,443,6000-6007", has a port. A name in the list, such as "RPC", has
// none: which ports it stands for is not known here.
func HasPort(list string, port int) bool {
	for _, part := range strings.Split(list, ",") {
		lo, hi, isRange := strings.Cut(strings.TrimSpace(part), "-")
		a, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil {
			continue
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil {
				continue
			}
		}
		if port >= a && port <= b {
			return true
		}
	}
	return false
}

// State is what sfw4win remembers about the computer, to be able to undo
// what it changed.
type State struct {
	// Saved are the settings of the firewall from before sfw4win changed
	// one of them.
	Saved *Settings `json:"saved,omitempty"`
	// Audit is what Windows wrote to its security log before sfw4win
	// asked for the blocked connections, by subcategory.
	Audit map[string]uint32 `json:"audit,omitempty"`
	// Publishers are the trusted publishers: a blocked program that one
	// of them signed gets an allow rule without a question.
	Publishers []string `json:"publishers,omitempty"`
	// Seeded tells that Windows itself was put among them once, so that
	// it does not come back after the user took it out.
	Seeded bool `json:"seeded,omitempty"`
}

// Empty reports whether there is nothing to remember.
func (st State) Empty() bool {
	return st.Saved == nil && len(st.Audit) == 0 && len(st.Publishers) == 0 && !st.Seeded
}

// Store keeps the state. On Windows it is in the registry of the
// computer, which only an administrator can write.
type Store interface {
	Load() (State, error)
	Save(State) error
}

// Result tells what Add did.
type Result int

const (
	Exists  Result = iota // the rule was there already
	Added                 // the rule is new
	Updated               // the rule took the place of another
)

// Manager is what sfw4win does with the firewall.
type Manager struct {
	fw    Firewall
	store Store
}

// NewManager returns the manager of a firewall.
func NewManager(fw Firewall, store Store) *Manager { return &Manager{fw: fw, store: store} }

// Store returns the store of the state.
func (m *Manager) Store() Store { return m.store }

// Settings returns the settings of the firewall.
func (m *Manager) Settings() (Settings, error) { return m.fw.Settings() }

// change changes the settings, after saving what they were the first time.
func (m *Manager) change(fn func(*Profile)) error {
	s, err := m.fw.Settings()
	if err != nil {
		return err
	}
	st, err := m.store.Load()
	if err != nil {
		return err
	}
	if st.Saved == nil {
		saved := s
		st.Saved = &saved
		if err := m.store.Save(st); err != nil {
			return err
		}
	}
	for i := range s.Profiles {
		fn(&s.Profiles[i])
	}
	return m.fw.SetSettings(s)
}

// SetEnabled switches the firewall on or off, for every kind of network.
func (m *Manager) SetEnabled(on bool) error {
	return m.change(func(p *Profile) { p.Enabled = on })
}

// SetDefault sets what happens to a connection without a rule. The first
// time that outgoing connections are blocked, Windows itself becomes a
// trusted publisher.
func (m *Manager) SetDefault(dir rule.Dir, a rule.Action) error {
	err := m.change(func(p *Profile) {
		if dir == rule.Out {
			p.Out = a
		} else {
			p.In = a
		}
	})
	if err != nil || dir != rule.Out || a != rule.Deny {
		return err
	}
	st, err := m.store.Load()
	if err != nil || st.Seeded {
		return err
	}
	st.Seeded = true
	if !hasPublisher(st.Publishers, WindowsPublisher) {
		st.Publishers = append(st.Publishers, WindowsPublisher)
	}
	return m.store.Save(st)
}

func hasPublisher(list []string, name string) bool {
	for _, p := range list {
		if p == name {
			return true
		}
	}
	return false
}

// TrustsWindows reports whether Windows itself is a trusted publisher, or
// becomes one when outgoing connections are blocked for the first time.
func (m *Manager) TrustsWindows() bool {
	st, err := m.store.Load()
	return err == nil && (!st.Seeded || hasPublisher(st.Publishers, WindowsPublisher))
}

// Publishers returns the trusted publishers, sorted.
func (m *Manager) Publishers() ([]string, error) {
	st, err := m.store.Load()
	if err != nil {
		return nil, err
	}
	out := append([]string(nil), st.Publishers...)
	sort.Strings(out)
	return out, nil
}

// Trust makes a publisher trusted: a blocked program that it signed gets
// an allow rule without a question. The name is the name of the signer as
// Windows shows it, and capitals matter. It reports whether the publisher
// is new.
func (m *Manager) Trust(name string) (bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return false, errors.New("the name of the publisher is missing")
	}
	st, err := m.store.Load()
	if err != nil || hasPublisher(st.Publishers, name) {
		return false, err
	}
	st.Publishers = append(st.Publishers, name)
	return true, m.store.Save(st)
}

// Untrust takes a publisher out, and removes the rules that were added
// for the programs that it signed. It reports whether the publisher was
// trusted.
func (m *Manager) Untrust(name string) (bool, error) {
	name = strings.TrimSpace(name)
	st, err := m.store.Load()
	if err != nil {
		return false, err
	}
	found := false
	keep := st.Publishers[:0:0]
	for _, p := range st.Publishers {
		if p == name {
			found = true
			continue
		}
		keep = append(keep, p)
	}
	if found {
		st.Publishers = keep
		if name == WindowsPublisher {
			st.Seeded = true // it does not come back by itself
		}
		if err := m.store.Save(st); err != nil {
			return true, err
		}
	}
	natives, err := m.fw.Rules()
	if err != nil {
		return found, err
	}
	for _, e := range natives {
		if e.SignedBy == name && name != "" {
			if err := m.fw.Remove(e); err != nil {
				return found, err
			}
		}
	}
	return found, nil
}

// Rules returns the rules of sfw4win: incoming first, then sorted by what
// they are about. A rule for TCP and one for UDP that are the same
// otherwise are one rule here.
func (m *Manager) Rules() ([]rule.Rule, error) {
	natives, err := m.fw.Rules()
	if err != nil {
		return nil, err
	}
	return rule.Merge(natives), nil
}

// Others returns the rules of Windows that are not of sfw4win and that let
// incoming connections in. Reading them takes a moment.
func (m *Manager) Others() ([]Foreign, error) { return m.fw.Others() }

// Add adds a rule. A rule that is there already is not added again, and a
// rule about the same connections that does something else is replaced:
// Windows lets a deny rule win from an allow rule, so the two together
// would be a deny rule.
func (m *Manager) Add(r rule.Rule) (Result, error) {
	natives, err := m.fw.Rules()
	if err != nil {
		return Exists, err
	}
	res := Exists
	for _, n := range rule.Expand(r) {
		have := false
		for _, e := range natives {
			if !e.SameTarget(n) {
				continue
			}
			if e.Equal(n) && !e.Disabled && !have {
				have = true
				continue
			}
			if err := m.fw.Remove(e); err != nil {
				return res, err
			}
			res = Updated
		}
		if have {
			continue
		}
		if err := m.fw.Add(n); err != nil {
			return res, err
		}
		if res == Exists {
			res = Added
		}
	}
	return res, nil
}

// Delete removes a rule. It reports whether the rule was there.
func (m *Manager) Delete(r rule.Rule) (bool, error) {
	natives, err := m.fw.Rules()
	if err != nil {
		return false, err
	}
	found := false
	for _, n := range rule.Expand(r) {
		for _, e := range natives {
			if e.Equal(n) {
				if err := m.fw.Remove(e); err != nil {
					return found, err
				}
				found = true
			}
		}
	}
	return found, nil
}

// Reset removes every rule of sfw4win, forgets the trusted publishers and
// gives the firewall the settings it had before sfw4win changed them.
func (m *Manager) Reset() error {
	if err := m.fw.Clear(); err != nil {
		return err
	}
	st, err := m.store.Load()
	if err != nil {
		return err
	}
	if st.Saved == nil && len(st.Publishers) == 0 && !st.Seeded {
		return nil
	}
	if st.Saved != nil {
		if err := m.fw.SetSettings(*st.Saved); err != nil {
			return err
		}
	}
	st.Saved, st.Publishers, st.Seeded = nil, nil, false
	return m.store.Save(st)
}

// Name is the name of a rule in the firewall of Windows.
func Name(r rule.Rule) string { return Group + ": " + r.String() }

// The note in the description of a rule in Windows tells what Windows has
// no field for.
const (
	noteSignedBy = "signed by ["
	noteEnd      = "]."
)

// Note is the description of a rule in the firewall of Windows.
func Note(r rule.Rule) string {
	if r.SignedBy != "" {
		return "Added by sfw4win for a program " + noteSignedBy + r.SignedBy + noteEnd
	}
	return "Added by sfw4win."
}

// ReadNote reads the description of a rule back into the rule.
func ReadNote(description string, r *rule.Rule) {
	r.SignedBy = ""
	if _, rest, ok := strings.Cut(description, noteSignedBy); ok {
		if i := strings.LastIndex(rest, noteEnd); i > 0 {
			r.SignedBy = rest[:i]
		}
	}
}
