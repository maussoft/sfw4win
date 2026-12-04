// Package rule is the rule of sfw4win: what the command line reads and
// prints in the style of ufw, and what the firewall of Windows stores. It
// has no Windows in it, so it is tested on any platform.
package rule

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// Action is what a rule does with a connection.
type Action int

const (
	Allow Action = iota
	Deny
)

func (a Action) String() string {
	if a == Deny {
		return "deny"
	}
	return "allow"
}

// Dir is the direction of a connection, seen from this computer.
type Dir int

const (
	In Dir = iota
	Out
)

func (d Dir) String() string {
	if d == Out {
		return "out"
	}
	return "in"
}

// Proto is the protocol of a rule.
type Proto int

const (
	AnyProto Proto = iota
	TCP
	UDP
)

func (p Proto) String() string {
	switch p {
	case TCP:
		return "tcp"
	case UDP:
		return "udp"
	}
	return ""
}

// Rule is one rule of sfw4win. The empty string means "any" for a program,
// a port and an address. Ports and addresses are kept as Windows writes
// them: "80,443,6000-6007" and "192.168.1.0/24,10.0.0.1".
type Rule struct {
	Action Action
	Dir    Dir
	Proto  Proto

	// Program is the full path of the program at this end of the
	// connection, or "System" for Windows itself.
	Program string

	LocalPort  string
	RemotePort string
	LocalAddr  string
	RemoteAddr string

	// Iface is the network interface that the connection has to go
	// through, by the name that Windows gives it: "Ethernet" or "Wi-Fi".
	Iface string

	// SignedBy is the publisher that signed the program, when sfw4win
	// added the rule by itself because that publisher is trusted.
	SignedBy string

	// Disabled tells that somebody switched the rule off in Windows.
	Disabled bool
}

// SameTarget reports whether two rules are about the same connections.
// They can still differ in what they do with them.
func (r Rule) SameTarget(o Rule) bool {
	return r.Dir == o.Dir && r.Proto == o.Proto &&
		strings.EqualFold(r.Program, o.Program) &&
		r.LocalPort == o.LocalPort && r.RemotePort == o.RemotePort &&
		strings.EqualFold(r.LocalAddr, o.LocalAddr) && strings.EqualFold(r.RemoteAddr, o.RemoteAddr) &&
		strings.EqualFold(r.Iface, o.Iface)
}

// Equal reports whether two rules are the same rule. Disabled is not part
// of that.
func (r Rule) Equal(o Rule) bool {
	return r.SameTarget(o) && r.Action == o.Action && r.SignedBy == o.SignedBy
}

// ProgramOnly reports whether the rule is about every connection of a
// program in one direction: the kind of rule that the window makes.
func (r Rule) ProgramOnly() bool {
	return r.Program != "" && r.Proto == AnyProto && r.LocalPort == "" && r.RemotePort == "" &&
		r.LocalAddr == "" && r.RemoteAddr == "" && r.Iface == ""
}

// ForProgram returns the rule for every outgoing connection of a program.
func ForProgram(a Action, path string) Rule {
	return Rule{Action: a, Dir: Out, Program: path}
}

// Parse reads the words after "allow" or "deny" the way ufw does:
//
//	[in|out] [on INTERFACE] PORT[/PROTO]
//	[in|out] [on INTERFACE] PROGRAM
//	[in|out] [on INTERFACE] [proto PROTO] [from ADDR [port PORT]] [to ADDR [port PORT]] [app PROGRAM]
//
// A program can also stand where the address of this computer goes: after
// "from" in an outgoing rule and after "to" in an incoming one. With an
// interface nothing else is needed: "allow in on Tailscale" is a rule for
// everything that comes in there.
func Parse(action Action, words []string) (Rule, error) {
	r := Rule{Action: action}
	if len(words) > 0 {
		switch strings.ToLower(words[0]) {
		case "in":
			words = words[1:]
		case "out":
			r.Dir = Out
			words = words[1:]
		}
	}
	if len(words) > 0 && strings.EqualFold(words[0], "on") {
		if len(words) < 2 {
			return r, errors.New(`"on" needs the name of a network interface`)
		}
		var err error
		if r.Iface, err = NormIface(words[1]); err != nil {
			return r, err
		}
		words = words[2:]
		if len(words) == 0 && r.Iface != "" {
			return r, nil
		}
	}
	if len(words) == 0 {
		return r, errors.New("the rule is missing: give a port, a program or an address")
	}
	var err error
	switch strings.ToLower(words[0]) {
	case "proto", "from", "to", "app", "port":
		err = r.parseFull(words)
	default:
		err = r.parseSimple(words)
	}
	if err != nil {
		return r, err
	}
	return r, nil
}

// parseSimple reads a port, a service or a program.
func (r *Rule) parseSimple(words []string) error {
	word, rest := words[0], words[1:]
	if IsProgram(word) {
		r.Program = word
		if len(rest) > 0 {
			return fmt.Errorf("unexpected %q", rest[0])
		}
		return nil
	}
	if len(rest) > 0 {
		return fmt.Errorf("unexpected %q", rest[0])
	}
	port, proto, err := parsePortProto(word)
	if err != nil {
		return err
	}
	r.Proto = proto
	r.setPort(false, port)
	return nil
}

// setPort sets the port of the side that "from" (or else "to") names. The
// port of the simple form is the one that is connected to.
func (r *Rule) setPort(from bool, port string) {
	if from == (r.Dir == Out) { // this computer
		r.LocalPort = port
	} else {
		r.RemotePort = port
	}
}

func (r *Rule) setAddr(from bool, addr string) {
	if from == (r.Dir == Out) {
		r.LocalAddr = addr
	} else {
		r.RemoteAddr = addr
	}
}

// parseFull reads the long form with from and to.
func (r *Rule) parseFull(words []string) error {
	seen := map[string]bool{}
	next := func(what string) (string, error) {
		if len(words) < 2 {
			return "", fmt.Errorf("%q needs a value", what)
		}
		v := words[1]
		words = words[2:]
		return v, nil
	}
	program := func(path string) { r.Program = path }
	side := "" // the last of from and to, for "port"
	for len(words) > 0 {
		key := strings.ToLower(words[0])
		if key != "port" {
			if seen[key] {
				return fmt.Errorf("%q is given twice", key)
			}
			seen[key] = true
		}
		switch key {
		case "proto":
			v, err := next(key)
			if err != nil {
				return err
			}
			if r.Proto, err = parseProto(v); err != nil {
				return err
			}
		case "from", "to":
			v, err := next(key)
			if err != nil {
				return err
			}
			side = key
			from := key == "from"
			if IsProgram(v) {
				if from != (r.Dir == Out) {
					return fmt.Errorf("a program can only be at this end of the connection: use %q", map[bool]string{true: "from", false: "to"}[r.Dir == Out])
				}
				if r.Program != "" {
					return errors.New("the program is given twice")
				}
				program(v)
				break
			}
			addr, err := NormAddr(v)
			if err != nil {
				return err
			}
			r.setAddr(from, addr)
		case "port":
			v, err := next(key)
			if err != nil {
				return err
			}
			if side == "" {
				return errors.New(`"port" comes after "from" or "to"`)
			}
			if seen[side+" port"] {
				return fmt.Errorf("the port of %q is given twice", side)
			}
			seen[side+" port"] = true
			port, err := NormPorts(v)
			if err != nil {
				return err
			}
			r.setPort(side == "from", port)
		case "app":
			v, err := next(key)
			if err != nil {
				return err
			}
			if r.Program != "" {
				return errors.New("the program is given twice")
			}
			program(v)
		default:
			return fmt.Errorf("unexpected %q", words[0])
		}
	}
	return nil
}

// IsProgram reports whether a word of a rule names a program and not a
// port or an address.
func IsProgram(word string) bool {
	lower := strings.ToLower(word)
	return strings.HasSuffix(lower, ".exe") || strings.Contains(word, `\`) || lower == "system"
}

// services are the names that can be used for a port, as ufw takes them
// from /etc/services.
var services = map[string]struct {
	port  string
	proto Proto
}{
	"ftp": {"21", TCP}, "ssh": {"22", TCP}, "telnet": {"23", TCP}, "smtp": {"25", TCP},
	"dns": {"53", AnyProto}, "domain": {"53", AnyProto}, "http": {"80", TCP}, "pop3": {"110", TCP},
	"ntp": {"123", UDP}, "imap": {"143", TCP}, "https": {"443", TCP}, "smb": {"445", TCP},
	"submission": {"587", TCP}, "imaps": {"993", TCP}, "pop3s": {"995", TCP},
	"mysql": {"3306", TCP}, "rdp": {"3389", TCP}, "postgresql": {"5432", TCP},
	"vnc": {"5900", TCP}, "winrm": {"5985", TCP},
}

// parsePortProto reads "22", "22/tcp", "80,443/tcp", "6000:6007/udp" or the
// name of a service.
func parsePortProto(word string) (string, Proto, error) {
	port, protoName, hasProto := strings.Cut(word, "/")
	proto := AnyProto
	if hasProto {
		var err error
		if proto, err = parseProto(protoName); err != nil {
			return "", 0, err
		}
		if proto == AnyProto {
			return "", 0, fmt.Errorf("bad protocol in %q", word)
		}
	}
	if s, ok := services[strings.ToLower(port)]; ok {
		if hasProto && s.proto != AnyProto && s.proto != proto {
			return "", 0, fmt.Errorf("%s is not a service of %s", port, proto)
		}
		if !hasProto {
			proto = s.proto
		}
		return s.port, proto, nil
	}
	ports, err := NormPorts(port)
	return ports, proto, err
}

func parseProto(s string) (Proto, error) {
	switch strings.ToLower(s) {
	case "tcp":
		return TCP, nil
	case "udp":
		return UDP, nil
	case "any":
		return AnyProto, nil
	}
	return 0, fmt.Errorf("bad protocol %q: use tcp, udp or any", s)
}

// String writes the rule as it can be typed after "sfw4win-cli".
func (r Rule) String() string {
	words := []string{r.Action.String()}
	localPort, remotePort := ufwPorts(r.LocalPort), ufwPorts(r.RemotePort)
	// The port that is connected to, alone: the simple form.
	toPort, fromPort := localPort, remotePort
	if r.Dir == Out {
		toPort, fromPort = remotePort, localPort
	}
	if r.Program == "" && r.LocalAddr == "" && r.RemoteAddr == "" && fromPort == "" && toPort != "" && r.Iface == "" {
		if r.Dir == Out {
			words = append(words, "out")
		}
		if r.Proto != AnyProto {
			toPort += "/" + r.Proto.String()
		}
		return strings.Join(append(words, toPort), " ")
	}
	words = append(words, r.Dir.String())
	if r.Iface != "" {
		words = append(words, "on", quote(r.Iface))
		if r.Program == "" && r.Proto == AnyProto && r.LocalAddr == "" && r.RemoteAddr == "" && fromPort == "" && toPort == "" {
			return strings.Join(words, " ") // everything on that interface
		}
	}
	if r.Proto != AnyProto {
		words = append(words, "proto", r.Proto.String())
	}
	local := r.LocalAddr
	if r.Program != "" {
		local = quote(r.Program)
	}
	from, to := r.RemoteAddr, local
	if r.Dir == Out {
		from, to = local, r.RemoteAddr
	}
	end := func(key, addr, port string, always bool) {
		if addr == "" && port == "" && !always {
			return
		}
		if addr == "" {
			addr = "any"
		}
		words = append(words, key, addr)
		if port != "" {
			words = append(words, "port", port)
		}
	}
	// A program takes the place of the address at this end; an address
	// there as well goes after "app".
	app := ""
	if r.Program != "" && r.LocalAddr != "" {
		app = local
		if r.Dir == Out {
			from = r.LocalAddr
		} else {
			to = r.LocalAddr
		}
	}
	end("from", from, fromPort, false)
	end("to", to, toPort, from == "" && fromPort == "" && app == "")
	if app != "" {
		words = append(words, "app", app)
	}
	return strings.Join(words, " ")
}

func quote(s string) string {
	if strings.ContainsAny(s, " \t") {
		return `"` + s + `"`
	}
	return s
}

// ufwPorts writes a range with a colon, as ufw does.
func ufwPorts(s string) string { return strings.ReplaceAll(s, "-", ":") }

// Columns are the three columns of "status": where the connection goes
// to, what happens to it and where it comes from. The interface of the
// rule is not in them.
func (r Rule) Columns() (to, action, from string) {
	proto := ""
	if r.Proto != AnyProto {
		proto = "/" + r.Proto.String()
	}
	hasPort := r.LocalPort != "" || r.RemotePort != ""
	end := func(addr, port string) string {
		var parts []string
		if addr != "" {
			parts = append(parts, addr)
		}
		if port != "" {
			parts = append(parts, ufwPorts(port)+proto)
		}
		if len(parts) == 0 {
			return "Anywhere"
		}
		return strings.Join(parts, " ")
	}
	localAddr := r.LocalAddr
	if r.Program != "" {
		localAddr = strings.TrimSpace(r.Program + " " + localAddr)
		if r.SignedBy != "" {
			localAddr += " (signed by " + r.SignedBy + ")"
		}
	}
	local, remote := end(localAddr, r.LocalPort), end(r.RemoteAddr, r.RemotePort)
	to, from = local, remote
	if r.Dir == Out {
		to, from = remote, local
	}
	if !hasPort && proto != "" {
		to += proto
	}
	action = strings.ToUpper(r.Action.String() + " " + r.Dir.String())
	if r.Disabled {
		action += " (off)"
	}
	return to, action, from
}

// winSlash makes a Windows path one that filepath understands on any
// platform.
func winSlash(path string) string { return strings.ReplaceAll(path, `\`, "/") }

// Base is the file name of a program of Windows.
func Base(path string) string {
	if path == "" {
		return ""
	}
	return filepath.Base(winSlash(path))
}

// Expand returns the rules that Windows needs for a rule: a port without
// a protocol takes a rule for TCP and one for UDP there.
func Expand(r Rule) []Rule {
	if r.Proto == AnyProto && (r.LocalPort != "" || r.RemotePort != "") {
		tcp, udp := r, r
		tcp.Proto, udp.Proto = TCP, UDP
		return []Rule{tcp, udp}
	}
	return []Rule{r}
}

// Merge is the opposite of Expand for a list of rules: a rule for TCP and
// one for UDP that are the same otherwise become one. The result is
// sorted: incoming rules first, then by what they are about.
func Merge(rules []Rule) []Rule {
	var out []Rule
	used := make([]bool, len(rules))
	for i, r := range rules {
		if used[i] {
			continue
		}
		if r.Proto != AnyProto && (r.LocalPort != "" || r.RemotePort != "") {
			twin := r
			twin.Proto = TCP + UDP - r.Proto
			for j := i + 1; j < len(rules); j++ {
				if !used[j] && rules[j].Equal(twin) && rules[j].Disabled == r.Disabled {
					used[j] = true
					r.Proto = AnyProto
					break
				}
			}
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Dir != b.Dir {
			return a.Dir < b.Dir
		}
		return strings.ToLower(a.sortKey()) < strings.ToLower(b.sortKey())
	})
	return out
}

func (r Rule) sortKey() string {
	return strings.Join([]string{Base(r.Program), r.Program, fmt.Sprintf("%8s", r.LocalPort), fmt.Sprintf("%8s", r.RemotePort),
		r.Proto.String(), r.LocalAddr, r.RemoteAddr, r.Iface, r.Action.String()}, "\x00")
}
