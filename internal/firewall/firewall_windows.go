//go:build windows

package firewall

import (
	"errors"
	"fmt"
	"strings"

	"github.com/maussoft/sfw4win/internal/rule"
	"golang.org/x/sys/windows/registry"
)

// The numbers of the firewall of Windows (netfw.h).
const (
	fwProfileAll = 0x7fffffff

	fwActionBlock = 0
	fwActionAllow = 1

	fwDirIn  = 1
	fwDirOut = 2

	fwProtoTCP = 6
	fwProtoUDP = 17
	fwProtoAny = 256
)

// fwProfiles are the kinds of network, in the order of Settings.
var fwProfiles = [3]int{1, 2, 4} // domain, private, public

// windowsFirewall is the Windows Defender Firewall, through the objects
// that Windows has for scripts. Every call makes them anew, so that it
// sees what another program changed in the meantime.
type windowsFirewall struct{}

// Open returns the firewall of Windows. COM must have been started on the
// thread that uses it, and it must stay on that thread.
func Open() Firewall { return windowsFirewall{} }

func openPolicy() (*dispatch, error) {
	p, err := createObject("HNetCfg.FwPolicy2")
	if err != nil {
		return nil, fmt.Errorf("cannot reach the firewall of Windows: %w", err)
	}
	return p, nil
}

func toAction(n int) rule.Action {
	if n == fwActionBlock {
		return rule.Deny
	}
	return rule.Allow
}

func fromAction(a rule.Action) int {
	if a == rule.Deny {
		return fwActionBlock
	}
	return fwActionAllow
}

func readSettings(p *dispatch) (Settings, error) {
	var s Settings
	for i, profile := range fwProfiles {
		on, err := p.getBool("FirewallEnabled", profile)
		if err != nil {
			return s, err
		}
		in, err := p.getInt("DefaultInboundAction", profile)
		if err != nil {
			return s, err
		}
		out, err := p.getInt("DefaultOutboundAction", profile)
		if err != nil {
			return s, err
		}
		s.Profiles[i] = Profile{Enabled: on, In: toAction(in), Out: toAction(out)}
	}
	return s, nil
}

func (windowsFirewall) Settings() (Settings, error) {
	p, err := openPolicy()
	if err != nil {
		return Settings{}, err
	}
	defer p.release()
	return readSettings(p)
}

// SetSettings writes the settings that differ from what Windows has.
func (windowsFirewall) SetSettings(s Settings) error {
	p, err := openPolicy()
	if err != nil {
		return err
	}
	defer p.release()
	now, err := readSettings(p)
	if err != nil {
		return err
	}
	for i, profile := range fwProfiles {
		want, have := s.Profiles[i], now.Profiles[i]
		if want.In != have.In {
			if err := p.put("DefaultInboundAction", profile, fromAction(want.In)); err != nil {
				return err
			}
		}
		if want.Out != have.Out {
			if err := p.put("DefaultOutboundAction", profile, fromAction(want.Out)); err != nil {
				return err
			}
		}
		if want.Enabled != have.Enabled {
			if err := p.put("FirewallEnabled", profile, want.Enabled); err != nil {
				return err
			}
		}
	}
	return nil
}

// withRules calls fn with the list of rules of Windows.
func withRules(fn func(rules *dispatch) error) error {
	p, err := openPolicy()
	if err != nil {
		return err
	}
	defer p.release()
	rules, err := p.getObject("Rules")
	if err != nil {
		return err
	}
	defer rules.release()
	return fn(rules)
}

// native is a rule of the group, as Windows has it.
type native struct {
	name string
	rule rule.Rule
	ok   bool // the rule could be read: sfw4win can have made it
}

// natives lists the rules of the group of sfw4win.
func natives(rules *dispatch) ([]native, error) {
	var out []native
	err := rules.each(func(item any) error {
		// The item is released by each, also when it came as an unknown.
		var obj *dispatch
		switch o := item.(type) {
		case *dispatch:
			obj = o
		case unknown:
			p, err := queryInterface(uintptr(o), &iidDispatch)
			if err != nil {
				return nil
			}
			obj = &dispatch{p}
			defer obj.release()
		default:
			return nil
		}
		group, err := obj.getString("Grouping")
		if err != nil || !strings.EqualFold(group, Group) {
			return nil // most rules are not ours
		}
		n := native{}
		if n.name, err = obj.getString("Name"); err != nil {
			return err
		}
		n.rule, n.ok = readRule(obj)
		out = append(out, n)
		return nil
	})
	return out, err
}

// readRule reads a rule of Windows. It reports false for a rule that
// sfw4win does not make, such as one for ICMP.
func readRule(obj *dispatch) (rule.Rule, bool) {
	var r rule.Rule
	dir, err := obj.getInt("Direction")
	if err != nil {
		return r, false
	}
	switch dir {
	case fwDirIn:
		r.Dir = rule.In
	case fwDirOut:
		r.Dir = rule.Out
	default:
		return r, false
	}
	action, err := obj.getInt("Action")
	if err != nil {
		return r, false
	}
	r.Action = toAction(action)
	proto, err := obj.getInt("Protocol")
	if err != nil {
		return r, false
	}
	switch proto {
	case fwProtoTCP:
		r.Proto = rule.TCP
	case fwProtoUDP:
		r.Proto = rule.UDP
	case fwProtoAny:
	default:
		return r, false
	}
	// A text that Windows does not have for this rule reads as empty.
	text := func(name string) string {
		s, _ := obj.getString(name)
		return strings.TrimSpace(s)
	}
	r.Program = text("ApplicationName")
	ok := true
	ports := func(name string) string {
		raw := text(name)
		p, err := rule.NormPorts(raw)
		if err != nil { // a name such as "RPC", which sfw4win does not write
			ok = false
			return raw
		}
		return p
	}
	addrs := func(name string) string {
		raw := text(name)
		a, err := rule.NormAddr(raw)
		if err != nil {
			ok = false
			return raw
		}
		return a
	}
	if r.Proto != rule.AnyProto {
		r.LocalPort, r.RemotePort = ports("LocalPorts"), ports("RemotePorts")
	}
	r.LocalAddr, r.RemoteAddr = addrs("LocalAddresses"), addrs("RemoteAddresses")
	if service := text("ServiceName"); service != "" {
		ok = false // a rule for a service, which sfw4win does not make
	}
	// The interfaces by their names. A Windows that cannot tell them
	// has a rule for all of them.
	switch names, _ := obj.getStrings("Interfaces"); len(names) {
	case 0:
	case 1:
		r.Iface = strings.TrimSpace(names[0])
	default:
		ok = false // sfw4win makes a rule for one interface, or for all
	}
	if kinds := text("InterfaceTypes"); kinds != "" && !strings.EqualFold(kinds, "All") {
		ok = false // a rule for a kind of interface, such as wireless
	}
	if on, err := obj.getBool("Enabled"); err == nil {
		r.Disabled = !on
	}
	ReadNote(text("Description"), &r)
	return r, ok
}

func (windowsFirewall) Rules() ([]rule.Rule, error) {
	var out []rule.Rule
	err := withRules(func(rules *dispatch) error {
		list, err := natives(rules)
		for _, n := range list {
			if n.ok {
				out = append(out, n.rule)
			}
		}
		return err
	})
	return out, err
}

// Others lists the rules of Windows that are not of sfw4win, that are
// switched on and that allow incoming connections on the kind of network
// that the computer is on now.
func (windowsFirewall) Others() ([]Foreign, error) {
	p, err := openPolicy()
	if err != nil {
		return nil, err
	}
	defer p.release()
	current, err := p.getInt("CurrentProfileTypes")
	if err != nil {
		current = fwProfileAll
	}
	rules, err := p.getObject("Rules")
	if err != nil {
		return nil, err
	}
	defer rules.release()
	var out []Foreign
	err = rules.each(func(item any) error {
		var obj *dispatch
		switch o := item.(type) {
		case *dispatch:
			obj = o
		case unknown:
			q, err := queryInterface(uintptr(o), &iidDispatch)
			if err != nil {
				return nil
			}
			obj = &dispatch{q}
			defer obj.release()
		default:
			return nil
		}
		// What most rules fail on comes first: reading is slow.
		if on, err := obj.getBool("Enabled"); err != nil || !on {
			return nil
		}
		if dir, err := obj.getInt("Direction"); err != nil || dir != fwDirIn {
			return nil
		}
		if action, err := obj.getInt("Action"); err != nil || action != fwActionAllow {
			return nil
		}
		if profiles, err := obj.getInt("Profiles"); err == nil && profiles&current == 0 {
			return nil
		}
		if group, _ := obj.getString("Grouping"); strings.EqualFold(group, Group) {
			return nil
		}
		f := Foreign{}
		switch proto, _ := obj.getInt("Protocol"); proto {
		case fwProtoTCP:
			f.Proto = rule.TCP
		case fwProtoUDP:
			f.Proto = rule.UDP
		case fwProtoAny:
		default:
			return nil // ICMP and the like: nothing listens on a port for it
		}
		text := func(name string) string {
			s, _ := obj.getString(name)
			return strings.TrimSpace(s)
		}
		f.Name, f.Service = text("Name"), text("ServiceName")
		f.Package, f.Owner = text("LocalAppPackageId"), text("LocalUserOwner")
		if f.Program = text("ApplicationName"); strings.Contains(f.Program, "%") {
			// Windows writes its own as %SystemRoot%\system32\svchost.exe.
			if expanded, err := registry.ExpandString(f.Program); err == nil {
				f.Program = expanded
			}
		}
		if f.Proto != rule.AnyProto {
			f.Ports = text("LocalPorts")
		}
		out = append(out, f)
		return nil
	})
	return out, err
}

func (windowsFirewall) Add(r rule.Rule) error {
	if r.Proto == rule.AnyProto && (r.LocalPort != "" || r.RemotePort != "") {
		return fmt.Errorf("a rule with a port needs a protocol: %s", r)
	}
	obj, err := createObject("HNetCfg.FWRule")
	if err != nil {
		return fmt.Errorf("cannot make a rule for the firewall of Windows: %w", err)
	}
	defer obj.release()
	dir := fwDirIn
	if r.Dir == rule.Out {
		dir = fwDirOut
	}
	// The order matters: Windows only takes a port after the protocol.
	type prop struct {
		name  string
		value any
	}
	props := []prop{
		{"Name", Name(r)},
		{"Description", Note(r)},
		{"Grouping", Group},
		{"Direction", dir},
		{"Action", fromAction(r.Action)},
		{"Profiles", fwProfileAll},
	}
	if r.Program != "" {
		props = append(props, prop{"ApplicationName", r.Program})
	}
	switch r.Proto {
	case rule.TCP:
		props = append(props, prop{"Protocol", fwProtoTCP})
	case rule.UDP:
		props = append(props, prop{"Protocol", fwProtoUDP})
	}
	for _, p := range []prop{
		{"LocalPorts", r.LocalPort}, {"RemotePorts", r.RemotePort},
		{"LocalAddresses", r.LocalAddr}, {"RemoteAddresses", r.RemoteAddr},
	} {
		if p.value != "" {
			props = append(props, p)
		}
	}
	if r.Iface != "" {
		props = append(props, prop{"Interfaces", []string{r.Iface}})
	}
	props = append(props, prop{"Enabled", true})
	for _, p := range props {
		if err := obj.put(p.name, p.value); err != nil {
			return err
		}
	}
	return withRules(func(rules *dispatch) error {
		_, err := rules.call("Add", obj)
		return err
	})
}

func (windowsFirewall) Remove(r rule.Rule) error {
	return withRules(func(rules *dispatch) error {
		list, err := natives(rules)
		if err != nil {
			return err
		}
		for _, n := range list {
			if n.ok && n.rule.Equal(r) {
				// Windows removes by name. The names that sfw4win gives
				// are the rule itself, so no other rule has this one.
				_, err := rules.call("Remove", n.name)
				return err
			}
		}
		return fmt.Errorf("no such rule: %s", r)
	})
}

func (windowsFirewall) Clear() error {
	return withRules(func(rules *dispatch) error {
		// Removing by name can take another rule of the same name first,
		// so look again until the group is empty.
		for range 8 {
			list, err := natives(rules)
			if err != nil {
				return err
			}
			if len(list) == 0 {
				return nil
			}
			for _, n := range list {
				if _, err := rules.call("Remove", n.name); err != nil {
					return err
				}
			}
		}
		return errors.New("the rules of sfw4win could not all be removed")
	})
}
