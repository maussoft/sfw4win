// Package listen tells which programs wait for incoming connections on
// this computer, and who can reach them according to the rules.
package listen

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/mevdschee/sfw4win/internal/firewall"
	"github.com/mevdschee/sfw4win/internal/netif"
	"github.com/mevdschee/sfw4win/internal/rule"
)

// Socket is one address that a program listens on.
type Socket struct {
	PID     int
	Program string     // the full path when Windows tells it, or else a name
	Proto   rule.Proto // TCP or UDP
	Port    int
	Addr    netip.Addr // 0.0.0.0 and :: are every interface
}

// Listener is a program that listens on a port: its sockets for that
// port together.
type Listener struct {
	PID     int
	Program string
	Proto   rule.Proto
	Port    int
	Addrs   []netip.Addr // sorted, IPv4 first
}

// Group makes one listener of the sockets of a program for a port,
// sorted by the name of the program and the port.
func Group(sockets []Socket) []Listener {
	type key struct {
		pid   int
		proto rule.Proto
		port  int
	}
	index := map[key]int{}
	var out []Listener
	for _, s := range sockets {
		k := key{s.PID, s.Proto, s.Port}
		i, ok := index[k]
		if !ok {
			i = len(out)
			index[k] = i
			out = append(out, Listener{PID: s.PID, Program: s.Program, Proto: s.Proto, Port: s.Port})
		}
		addr := s.Addr.WithZone("")
		have := false
		for _, a := range out[i].Addrs {
			have = have || a == addr
		}
		if !have {
			out[i].Addrs = append(out[i].Addrs, addr)
		}
	}
	for i := range out {
		addrs := out[i].Addrs
		sort.Slice(addrs, func(a, b int) bool {
			if addrs[a].Is4() != addrs[b].Is4() {
				return addrs[a].Is4()
			}
			return addrs[a].Less(addrs[b])
		})
	}
	sort.SliceStable(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if n, m := strings.ToLower(rule.Base(x.Program)), strings.ToLower(rule.Base(y.Program)); n != m {
			return n < m
		}
		if x.Port != y.Port {
			return x.Port < y.Port
		}
		if x.Proto != y.Proto {
			return x.Proto < y.Proto
		}
		return x.PID < y.PID
	})
	return out
}

// Everywhere reports whether the program listens on every interface.
func (l Listener) Everywhere() bool {
	for _, a := range l.Addrs {
		if a.IsUnspecified() {
			return true
		}
	}
	return false
}

// Local reports whether only this computer itself can reach the program:
// it listens on the address that every computer has for itself.
func (l Listener) Local() bool {
	for _, a := range l.Addrs {
		if !a.IsLoopback() {
			return false
		}
	}
	return len(l.Addrs) > 0
}

// Key tells the listeners apart.
func (l Listener) Key() string {
	parts := []string{strings.ToLower(l.Program), l.Proto.String(), itoa(l.Port), itoa(l.PID)}
	for _, a := range l.Addrs {
		parts = append(parts, a.String())
	}
	return strings.Join(parts, "|")
}

func itoa(n int) string { return strconv.Itoa(n) }

// Who is the answer to "who can reach this program".
type Who int

const (
	Nobody  Who = iota // no rule lets anybody in
	Itself             // it listens for this computer only: no rule is needed
	Blocked            // a rule of sfw4win blocks everybody
	ByRule             // rules of sfw4win let somebody in
	Foreign            // a rule of Windows that is not of sfw4win lets somebody in
	Anybody            // the firewall does not block incoming connections
)

// Reach tells who can reach a listener.
type Reach struct {
	Who Who
	// Rules are the rules of sfw4win that say so, by their place in the
	// list that was given: the ones that allow, or the one that blocks.
	Rules []int
	// Foreign is the name of a rule of Windows that lets connections in
	// as well, or is empty.
	Foreign string
	// Off tells, with Anybody, that the firewall is switched off.
	Off bool
}

// Reachable tells who can reach a listener, from the rules of sfw4win,
// the other rules of Windows and what the firewall does without a rule.
// It is what the rules say and no promise: a router in between, or the
// program itself, can refuse a connection as well.
func Reachable(l Listener, rules []rule.Rule, others []firewall.Foreign, ifaces []netif.Interface, s firewall.Settings) Reach {
	if l.Local() {
		return Reach{Who: Itself}
	}
	anyOn := false
	for _, p := range s.Profiles {
		anyOn = anyOn || p.Enabled
	}
	if !anyOn {
		return Reach{Who: Anybody, Off: true}
	}
	var allow []int
	for i, r := range rules {
		if !matches(r, l, ifaces) {
			continue
		}
		if r.Action == rule.Deny {
			if r.RemoteAddr == "" && r.RemotePort == "" && r.Iface == "" {
				// In Windows a rule that blocks wins from one that allows.
				return Reach{Who: Blocked, Rules: []int{i}}
			}
			continue
		}
		allow = append(allow, i)
	}
	if s.Default(rule.In) == rule.Allow {
		return Reach{Who: Anybody}
	}
	out := Reach{Rules: allow}
	for _, f := range others {
		if f.Admits(l.Program, l.Proto, l.Port) {
			out.Foreign = f.Name
			if out.Foreign == "" {
				out.Foreign = "(no name)"
			}
			break
		}
	}
	switch {
	case len(allow) > 0:
		out.Who = ByRule
	case out.Foreign != "":
		out.Who = Foreign
	}
	return out
}

// matches reports whether an incoming rule is about a listener.
func matches(r rule.Rule, l Listener, ifaces []netif.Interface) bool {
	if r.Dir != rule.In || r.Disabled {
		return false
	}
	if r.Proto != rule.AnyProto && r.Proto != l.Proto {
		return false
	}
	if r.LocalPort != "" && !firewall.HasPort(r.LocalPort, l.Port) {
		return false
	}
	if r.Program != "" && !strings.EqualFold(r.Program, l.Program) {
		return false
	}
	if l.Everywhere() {
		return true
	}
	// It listens on some addresses only: the rule has to be about one.
	if r.LocalAddr != "" {
		found := false
		for _, a := range l.Addrs {
			found = found || HasAddr(r.LocalAddr, a)
		}
		if !found {
			return false
		}
	}
	if r.Iface != "" {
		i, ok := netif.Named(ifaces, r.Iface)
		if !ok {
			return false
		}
		found := false
		for _, a := range l.Addrs {
			found = found || i.Has(a)
		}
		return found
	}
	return true
}

// HasAddr reports whether a list of addresses as a rule has it, such as
// "192.168.1.0/24,10.0.0.1-10.0.0.9", has an address. A keyword of
// Windows in the list, such as LocalSubnet, has none: which addresses it
// stands for is not known here.
func HasAddr(list string, addr netip.Addr) bool {
	addr = addr.WithZone("")
	for _, part := range strings.Split(list, ",") {
		part = strings.TrimSpace(part)
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, err1 := netip.ParseAddr(lo)
			b, err2 := netip.ParseAddr(hi)
			if err1 == nil && err2 == nil && !addr.Less(a) && !b.Less(addr) {
				return true
			}
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			if p.Contains(addr) {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(part); err == nil && a == addr {
			return true
		}
	}
	return false
}

// Demo are the listeners of "sfw4win --demo".
func Demo() []Socket {
	a := netip.MustParseAddr
	return []Socket{
		{PID: 2100, Program: `C:\Windows\System32\OpenSSH\sshd.exe`, Proto: rule.TCP, Port: 22, Addr: a("0.0.0.0")},
		{PID: 2100, Program: `C:\Windows\System32\OpenSSH\sshd.exe`, Proto: rule.TCP, Port: 22, Addr: a("::")},
		{PID: 1101, Program: `C:\Program Files\nodejs\node.exe`, Proto: rule.TCP, Port: 3000, Addr: a("127.0.0.1")},
		{PID: 3300, Program: `C:\Users\demo\AppData\Roaming\Spotify\Spotify.exe`, Proto: rule.UDP, Port: 57621, Addr: a("0.0.0.0")},
	}
}
