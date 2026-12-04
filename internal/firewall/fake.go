package firewall

import (
	"fmt"

	"github.com/mevdschee/sfw4win/internal/rule"
)

// Fake is a firewall in memory, for the tests and for the demo. It starts
// as Windows does: on, with incoming connections blocked and outgoing ones
// allowed.
type Fake struct {
	settings Settings
	rules    []rule.Rule
	// Err, when set, is what every change fails with.
	Err error
	// Foreign are the rules of Windows that are not of sfw4win.
	Foreign []Foreign
}

// NewFake returns a firewall in memory with the settings of a new Windows.
func NewFake() *Fake {
	f := &Fake{}
	for i := range f.settings.Profiles {
		f.settings.Profiles[i] = Profile{Enabled: true, In: rule.Deny, Out: rule.Allow}
	}
	return f
}

func (f *Fake) Settings() (Settings, error) { return f.settings, nil }

func (f *Fake) SetSettings(s Settings) error {
	if f.Err != nil {
		return f.Err
	}
	f.settings = s
	return nil
}

func (f *Fake) Rules() ([]rule.Rule, error) {
	return append([]rule.Rule(nil), f.rules...), nil
}

func (f *Fake) Add(r rule.Rule) error {
	if f.Err != nil {
		return f.Err
	}
	if r.Proto == rule.AnyProto && (r.LocalPort != "" || r.RemotePort != "") {
		return fmt.Errorf("a rule with a port needs a protocol: %s", r)
	}
	f.rules = append(f.rules, r)
	return nil
}

func (f *Fake) Remove(r rule.Rule) error {
	if f.Err != nil {
		return f.Err
	}
	for i, e := range f.rules {
		if e.Equal(r) {
			f.rules = append(f.rules[:i:i], f.rules[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("no such rule: %s", r)
}

func (f *Fake) Clear() error {
	if f.Err != nil {
		return f.Err
	}
	f.rules = nil
	return nil
}

func (f *Fake) Others() ([]Foreign, error) {
	return append([]Foreign(nil), f.Foreign...), nil
}

// Disable switches a rule off, as somebody can do in Windows.
func (f *Fake) Disable(r rule.Rule) {
	for i, e := range f.rules {
		if e.Equal(r) {
			f.rules[i].Disabled = true
		}
	}
}

// MemStore keeps the state in memory.
type MemStore struct {
	State State
	Err   error
}

func (s *MemStore) Load() (State, error) {
	st := s.State
	if st.Saved != nil {
		saved := *st.Saved
		st.Saved = &saved
	}
	if st.Audit != nil {
		audit := make(map[string]uint32, len(st.Audit))
		for k, v := range st.Audit {
			audit[k] = v
		}
		st.Audit = audit
	}
	st.Publishers = append([]string(nil), st.Publishers...)
	return st, nil
}

func (s *MemStore) Save(st State) error {
	if s.Err != nil {
		return s.Err
	}
	s.State = st
	return nil
}
