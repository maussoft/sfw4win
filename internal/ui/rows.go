// Package ui is what the user sees of sfw4win: a window with a tab for
// outgoing connections (the programs that wait for a choice, and the
// rules) and a tab for incoming ones (the interfaces, the rules and the
// programs that listen), an icon in the notification area and a pop-up
// above the clock when a program is blocked.
package ui

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/maussoft/sfw4win/internal/cli"
	"github.com/maussoft/sfw4win/internal/firewall"
	"github.com/maussoft/sfw4win/internal/listen"
	"github.com/maussoft/sfw4win/internal/monitor"
	"github.com/maussoft/sfw4win/internal/netif"
	"github.com/maussoft/sfw4win/internal/rule"
)

// This file has the texts of the window. It has no Windows in it, so that
// its tests run everywhere.

// dotSep goes between the parts of a line.
const dotSep = " · "

// indent goes before a line of a list that is under a heading.
const indent = "     "

// shorten cuts a name in the middle when it is longer than n characters.
func shorten(s string, n int) string {
	if utf8.RuneCountInString(s) <= n || n < 5 {
		return s
	}
	r := []rune(s)
	head := (n - 1) * 2 / 3
	tail := n - 1 - head
	return string(r[:head]) + "…" + string(r[len(r)-tail:])
}

// capital writes the first letter as a capital: an error starts in lower
// case, a line of the window does not.
func capital(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

func lowerFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToLower(r)) + s[n:]
}

func count(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + more
}

// --- the programs that wait ---

// toolText tells what a tool does for whoever starts it.
func toolText(path string) string {
	switch monitor.Tool(path) {
	case monitor.Scripts:
		return "Runs scripts"
	case monitor.Loader:
		return "Runs the code of others"
	case monitor.Fetcher:
		return "Connects for others"
	}
	return ""
}

// placeText tells where a program is, when that is not where programs
// are installed.
func placeText(path string) string {
	switch monitor.Place(path) {
	case monitor.Downloads:
		return "in Downloads"
	case monitor.Desktop:
		return "on the Desktop"
	case monitor.Temp:
		return "in a temporary folder"
	}
	return ""
}

// why tells why a blocked program waits for a choice, and what there is
// to know about it: who signed it, where it is, how new it is and what
// started it.
func why(e monitor.Entry, now time.Time) string {
	var parts []string
	tool := toolText(e.Program)
	switch {
	case e.Publisher == "":
		parts = append(parts, "Not signed")
		if tool != "" {
			parts = append(parts, lowerFirst(tool))
		}
	case tool != "":
		// Its publisher says who made it, not what it is made to do now.
		parts = append(parts, tool)
	default:
		parts = append(parts, "Signed by "+e.Publisher)
	}
	if place := placeText(e.Program); place != "" {
		parts = append(parts, place)
	}
	if e.NewToday(now) {
		parts = append(parts, "new today")
	}
	if by := e.Origin(); by != "" {
		parts = append(parts, "started by "+rule.Base(by))
	}
	return strings.Join(parts, dotSep)
}

// wanted tells where a blocked program wanted to connect to: the name
// that it looked up when that is known, and the port.
func wanted(e monitor.Entry) string {
	host := e.RemoteName
	if host == "" {
		host = e.RemoteAddr
	}
	if host == "" {
		return ""
	}
	text := host
	if e.RemotePort > 0 {
		text += " :" + strconv.Itoa(e.RemotePort)
	}
	if e.Proto != "" && e.Proto != "TCP" {
		text += " " + strings.ToLower(e.Proto)
	}
	if e.RemoteName == "" {
		text += " (no name)"
	}
	return text
}

// waitingRow is the line of a blocked program in the list: the program,
// why it is there, where it wanted to go and when.
func waitingRow(e monitor.Entry, now time.Time) [4]string {
	name := rule.Base(e.Program)
	if e.Detail != "" {
		name += " (" + e.Detail + ")"
	}
	last := ""
	if !e.Last.IsZero() {
		last = e.Last.Local().Format("15:04")
	}
	return [4]string{name, why(e, now), wanted(e), last}
}

// waitingText goes next to the heading of the list of programs that wait.
func waitingText(n int) string {
	switch n {
	case 0:
		return "no program waits"
	case 1:
		return "1 program"
	}
	return strconv.Itoa(n) + " programs, the ones to check first on top"
}

// allowNote tells what Allow does for a program that waits.
func allowNote(e monitor.Entry) string {
	switch {
	case e.Publisher == "":
		return "Not signed, so no publisher to trust"
	case e.Tool:
		return toolText(e.Program) + ", so Allow is for this program only"
	}
	return "Allow trusts " + shorten(e.Publisher, 40) + " and all its programs"
}

// statsText tells what was read from the log of Windows, under the text
// of an empty list: it shows whether the log reaches sfw4win.
func statsText(s monitor.Stats) string {
	if s.Blocked == 0 && s.Started == 0 && s.Unread == 0 {
		return "Windows did not report anything yet: no blocked connection and no start of a program."
	}
	text := "Windows reported " + count(s.Blocked, "blocked connection", "blocked connections") +
		" and " + count(s.Started, "start of a program", "starts of programs") + " so far."
	if s.Unread > 0 {
		text += " " + count(s.Unread, "report", "reports") + " could not be read."
	}
	if s.Blocked > 0 {
		text += " The programs of those connections have a rule, or wait until they try again."
	}
	return text
}

// --- the rules for outgoing connections ---

// outItem is a line of the list of rules for outgoing connections: a
// heading, a trusted publisher or a rule.
type outItem struct {
	heading   string      // names the lines under it
	publisher string      // a trusted publisher
	programs  []rule.Rule // the rules that were added for its programs
	rule      rule.Rule   // a rule that the user made
}

// outgoingItems makes the lines of the list. What allows the most is on
// top: the trusted publishers, each with the programs that got a rule
// through it. Then the rules that the user made.
func outgoingItems(rules []rule.Rule, trusted []string) []outItem {
	pubs := make([]outItem, len(trusted))
	for i, name := range trusted {
		pubs[i].publisher = name
	}
	var own []outItem
	for _, r := range rules {
		if r.Dir == rule.In {
			continue
		}
		at := -1
		if r.SignedBy != "" && r.Action == rule.Allow && !r.Disabled && r.ProgramOnly() {
			for i, name := range trusted {
				if strings.EqualFold(name, r.SignedBy) {
					at = i
				}
			}
		}
		if at >= 0 {
			pubs[at].programs = append(pubs[at].programs, r)
		} else {
			own = append(own, outItem{rule: r})
		}
	}
	var out []outItem
	if len(pubs) > 0 {
		out = append(out, outItem{heading: "Trusted publishers" + dotSep + strconv.Itoa(len(pubs))})
		out = append(out, pubs...)
	}
	if len(own) > 0 {
		out = append(out, outItem{heading: "Your rules" + dotSep + strconv.Itoa(len(own))})
		out = append(out, own...)
	}
	return out
}

// programsText names the programs that got a rule through a publisher.
func programsText(programs []rule.Rule) string {
	names := make([]string, len(programs))
	for i, r := range programs {
		names[i] = rule.Base(r.Program)
	}
	switch {
	case len(names) == 0:
		return "none of its programs connected yet"
	case len(names) <= 3:
		return strings.Join(names, ", ")
	}
	return strconv.Itoa(len(names)) + " programs, " + names[0] + " among them"
}

// row is the line as the list shows it: what it is about, what happens to
// its outgoing connections and the details.
func (it outItem) row() [3]string {
	switch {
	case it.heading != "":
		return [3]string{it.heading, "", ""}
	case it.publisher != "":
		return [3]string{indent + it.publisher, "Allowed", programsText(it.programs)}
	}
	r := it.rule
	action := "Allowed"
	if r.Action == rule.Deny {
		action = "Blocked"
	}
	if r.Disabled {
		action += " (off)"
	}
	if r.ProgramOnly() {
		detail := r.Program
		if r.SignedBy != "" {
			detail += "  (signed by " + r.SignedBy + ")"
		}
		return [3]string{indent + rule.Base(r.Program), action, detail}
	}
	to, _, from := r.Columns()
	detail := "from " + from
	if from == "Anywhere" {
		detail = "from anywhere"
	}
	return [3]string{indent + "to " + to, action, detail}
}

// key tells the lines apart.
func (it outItem) key() string {
	switch {
	case it.heading != "":
		return "heading|" + it.heading
	case it.publisher != "":
		return "publisher|" + it.publisher
	}
	return it.rule.String() + "|" + it.rule.SignedBy + "|" + strconv.FormatBool(it.rule.Disabled)
}

// --- incoming connections ---

// ifaceRow is the line of a network interface: its name, its address,
// what kind it is and whether it is connected.
func ifaceRow(i netif.Interface) [4]string {
	addr, state := i.Address(), "Connected"
	if addr == "" {
		addr = "none"
	}
	if !i.Up {
		state = "Not connected"
	}
	return [4]string{i.Name, addr, i.Kind, state}
}

// ownAddress is the address of an interface without the size of a network
// that has only that address in it.
func ownAddress(i netif.Interface) string {
	if len(i.Addrs) == 0 {
		return ""
	}
	p := i.Addrs[0]
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return p.String()
}

// ifaceChoice is the line of an interface in the list to choose from.
func ifaceChoice(i netif.Interface) string {
	addr := ownAddress(i)
	if !i.Up || addr == "" {
		addr = "not connected"
	}
	return i.Name + dotSep + addr
}

// fillIn is an address to fill in with one click.
type fillIn struct {
	label string
	value string // empty is anywhere
}

// fillIns are the addresses that the form offers for "From": anywhere,
// and the networks that this computer is in.
func fillIns(ifaces []netif.Interface) []fillIn {
	out := []fillIn{{label: "Anywhere"}}
	for _, i := range ifaces {
		network, ok := i.Network()
		if !ok || !i.Up || len(out) >= 4 {
			continue
		}
		name := strings.NewReplacer("<", "", ">", "").Replace(netif.Short(i.Name))
		out = append(out, fillIn{label: network.String() + " (" + name + ")", value: network.String()})
	}
	return out
}

// incomingRow is the line of an incoming rule: its number in
// "sfw4win-cli status numbered", the port, what happens, where the
// connections come from and the interface that they come in on.
func incomingRow(n int, r rule.Rule) [5]string {
	to, action, from := r.Columns()
	on := r.Iface
	if on == "" {
		on = "Any"
	}
	return [5]string{strconv.Itoa(n), to, action, from, on}
}

// listeningOn tells on which addresses of this computer a program
// listens.
func listeningOn(l listen.Listener, ifaces []netif.Interface) string {
	var all, own, rest []string
	for _, a := range l.Addrs {
		switch {
		case a.IsUnspecified():
			all = append(all, a.String())
		case a.IsLoopback():
			own = append(own, a.String())
		default:
			text := a.String()
			if i, ok := netif.Of(ifaces, a); ok {
				text = i.Name + " (" + text + ")"
			}
			rest = append(rest, text)
		}
	}
	switch {
	case len(all) > 0:
		return "All interfaces (" + strings.Join(all, ", ") + ")"
	case len(rest) == 0 && len(own) > 0:
		return "This computer only (" + strings.Join(own, ", ") + ")"
	case len(rest) > 2:
		return rest[0] + ", " + rest[1] + " and " + strconv.Itoa(len(rest)-2) + " more"
	}
	return strings.Join(rest, ", ")
}

// numbers writes "rule 1", "rules 1 and 3" or "rules 1, 3 and 4".
func numbers(list []int) string {
	text := make([]string, len(list))
	for i, n := range list {
		text[i] = strconv.Itoa(n + 1)
	}
	switch len(text) {
	case 0:
		return "no rule"
	case 1:
		return "rule " + text[0]
	}
	return "rules " + strings.Join(text[:len(text)-1], ", ") + " and " + text[len(text)-1]
}

// reachText tells who can reach a program that listens, and whether that
// is nobody else, which the list shows in a lighter colour. The rules are
// the ones that listen.Reachable looked at.
func reachText(reach listen.Reach, rules []rule.Rule) (text string, nobody bool) {
	switch reach.Who {
	case listen.Itself:
		return "Nothing else, no rule needed", true
	case listen.Nobody:
		return "Nobody, no rule", true
	case listen.Blocked:
		return "Nobody, by " + numbers(reach.Rules), true
	case listen.Anybody:
		if reach.Off {
			return "Anywhere, the firewall is off", false
		}
		return "Anywhere, incoming connections are allowed", false
	case listen.Foreign:
		return "By a rule of Windows: " + reach.Foreign, false
	}
	var from []string
	for _, i := range reach.Rules {
		if i < 0 || i >= len(rules) {
			continue
		}
		part := rules[i].RemoteAddr
		if part == "" {
			part = "Anywhere"
		}
		if rules[i].Iface != "" {
			part += " on " + rules[i].Iface
		}
		if len(from) == 2 {
			from = append(from, "more")
			break
		}
		from = append(from, part)
	}
	text = strings.Join(from, ", ") + ", by " + numbers(reach.Rules)
	if reach.Foreign != "" {
		text += ", and by a rule of Windows"
	}
	return text, false
}

// listenRow is the line of a program that listens: the program, the
// port, the addresses that it listens on and who can reach it.
func listenRow(l listen.Listener, ifaces []netif.Interface, reach string) [4]string {
	return [4]string{rule.Base(l.Program), strconv.Itoa(l.Port) + "/" + l.Proto.String(), listeningOn(l, ifaces), reach}
}

// incomingText tells what happens to an incoming connection without a
// rule.
func incomingText(a rule.Action) string {
	if a == rule.Allow {
		return "Connections are let in, unless a rule denies them."
	}
	return "Connections that no rule allows are dropped."
}

// --- the line at the bottom ---

// firewallText tells whether the firewall of Windows is on.
func firewallText(s firewall.Settings) string {
	on := 0
	for _, p := range s.Profiles {
		if p.Enabled {
			on++
		}
	}
	switch on {
	case 0:
		return "Windows Defender Firewall off"
	case len(s.Profiles):
		return "Windows Defender Firewall on"
	}
	return "Windows Defender Firewall on for some kinds of network"
}

// statusOutgoing is the line under the tab of outgoing connections: the
// firewall, and how many connections it blocked today. Watching tells
// that sfw4win reads what the firewall blocks.
func statusOutgoing(s firewall.Settings, day monitor.Day, watching bool) string {
	text := firewallText(s)
	switch {
	case !watching && s.Default(rule.Out) == rule.Allow:
		return text + dotSep + "outgoing connections are allowed, unless a rule blocks them"
	case !watching:
		return text
	case day.Blocked == 0:
		return text + dotSep + "no connections blocked today"
	}
	text += dotSep + count(day.Blocked, "connection", "connections") + " blocked today, "
	switch {
	case day.NoRule == 0:
		return text + "all by rules"
	case day.NoRule == day.Blocked:
		return text + "all of programs without a rule"
	}
	return text + strconv.Itoa(day.NoRule) + " of programs without a rule"
}

// statusIncoming is the line under the tab of incoming connections.
func statusIncoming(s firewall.Settings) string {
	text := firewallText(s) + dotSep + "same rules on every network"
	if s.Mixed() {
		text += dotSep + "the kinds of network differ without a rule: see \"" + cli.Name + " status verbose\""
	}
	return text + dotSep + "rules of sfw4win only; other rules of Windows are not shown"
}

// trayTip is the text of the icon in the notification area.
func trayTip(blockingOut bool, waiting int) string {
	switch {
	case !blockingOut:
		return "sfw4win: outgoing connections are allowed"
	case waiting == 0:
		return "sfw4win: outgoing connections need a rule"
	case waiting == 1:
		return "sfw4win: 1 blocked program waits for you"
	}
	return "sfw4win: " + strconv.Itoa(waiting) + " blocked programs wait for you"
}

// --- the form for an incoming rule ---

// preset is a service with the ports that it listens on.
type preset struct {
	name  string
	ports string
	proto rule.Proto
}

// presets are the services of the form, the ones that are opened most
// first.
var presets = []preset{
	{"SSH", "22", rule.TCP},
	{"Remote Desktop", "3389", rule.TCP},
	{"File sharing (SMB)", "445", rule.TCP},
	{"Web server (HTTP and HTTPS)", "80,443", rule.TCP},
	{"DNS server", "53", rule.AnyProto},
	{"FTP server", "21", rule.TCP},
	{"Mail server (SMTP)", "25,465,587", rule.TCP},
	{"VNC", "5900", rule.TCP},
	{"Printer sharing (IPP)", "631", rule.TCP},
	{"Syncthing", "22000", rule.AnyProto},
	{"WireGuard", "51820", rule.UDP},
	{"Minecraft server", "25565", rule.TCP},
}

// label is the line of a preset in the list to choose from.
func (p preset) label() string {
	ports := p.ports
	if p.proto != rule.AnyProto {
		ports += "/" + p.proto.String()
	}
	return p.name + dotSep + ports
}

// The tabs of the form.
const (
	formPreset = iota
	formSimple
	formAdvanced
)

// The protocols of the form, in the order of its list.
var formProtos = []rule.Proto{rule.TCP, rule.UDP, rule.AnyProto}

// ruleForm is what the form for an incoming rule has in its fields. A
// tab shows some of them, and only those count.
type ruleForm struct {
	tab    int
	deny   bool
	preset int        // formPreset: which service
	ports  string     // the ports of this computer
	proto  rule.Proto // formSimple and formAdvanced
	iface  string     // the interface; empty is any
	from   string     // where the connections come from; empty is anywhere

	// formAdvanced only.
	to       string // the address of this computer that is connected to
	fromPort string // the port that the connections come from
	program  string // the program that listens
}

// A field of the form, for the one that an error is about.
const (
	fieldNone = iota
	fieldPorts
	fieldFrom
	fieldTo
	fieldFromPort
	fieldProgram
)

// rule makes the incoming rule of what the form has. Empty ports are all
// ports, and an empty address is any address. With an error it tells
// which field is wrong.
func (f ruleForm) rule() (rule.Rule, int, error) {
	r := rule.Rule{Dir: rule.In, Proto: f.proto}
	if f.deny {
		r.Action = rule.Deny
	}
	var err error
	if r.Iface, err = rule.NormIface(f.iface); err != nil {
		return r, fieldNone, err
	}
	switch f.tab {
	case formPreset:
		p := presets[min(max(f.preset, 0), len(presets)-1)]
		r.LocalPort, r.Proto = p.ports, p.proto
	default:
		if r.LocalPort, err = rule.NormPorts(f.ports); err != nil {
			return r, fieldPorts, err
		}
	}
	if f.tab == formAdvanced {
		if r.LocalAddr, err = rule.NormAddr(f.to); err != nil {
			return r, fieldTo, err
		}
		if r.RemotePort, err = rule.NormPorts(f.fromPort); err != nil {
			return r, fieldFromPort, err
		}
		r.Program = strings.Trim(strings.TrimSpace(f.program), `"`)
		if r.Program != "" && !strings.EqualFold(r.Program, "System") && !strings.Contains(r.Program, `\`) {
			return r, fieldProgram, errors.New("give the full path of the program, such as C:\\Program Files\\App\\app.exe")
		}
	}
	if r.RemoteAddr, err = rule.NormAddr(f.from); err != nil {
		return r, fieldFrom, err
	}
	if r.LocalPort == "" && r.RemotePort == "" && r.LocalAddr == "" && r.RemoteAddr == "" && r.Program == "" && r.Iface == "" {
		// That would be a rule for every incoming connection.
		field := fieldPorts
		if f.tab == formPreset {
			field = fieldNone
		}
		return r, field, errors.New("give a port, an interface or the address that the connections come from")
	}
	return r, fieldNone, nil
}

// formFor fills the form with a rule, on the tab that can show it.
func formFor(r rule.Rule) ruleForm {
	f := ruleForm{tab: formSimple, deny: r.Action == rule.Deny, ports: r.LocalPort, proto: r.Proto, iface: r.Iface, from: r.RemoteAddr,
		to: r.LocalAddr, fromPort: r.RemotePort, program: r.Program}
	if r.Program != "" || r.LocalAddr != "" || r.RemotePort != "" {
		f.tab = formAdvanced
	}
	return f
}

// typed writes a rule as it is typed after "sfw4win-cli", with the protocol
// at the end as ufw has it.
func typed(r rule.Rule) string {
	text := r.String()
	if r.Proto == rule.AnyProto {
		return text
	}
	proto := " proto " + r.Proto.String()
	if i := strings.Index(text, proto+" "); i >= 0 && !strings.Contains(text[:i], `"`) {
		text = text[:i] + text[i+len(proto):] + proto
	}
	return text
}

// --- the pop-up ---

// card is the pop-up for a blocked program: what it shows.
type card struct {
	// With a publisher that can be trusted the pop-up is about the
	// publisher, and the title is its name in large letters.
	publisher bool
	title     string
	subtitle  string
	rows      [][2]string
	bad       int    // the row whose value warns, or -1
	warning   string // a line in a box, or empty
}

// age tells how old a file is, or is empty when that says nothing.
func age(created, now time.Time) string {
	if created.IsZero() || created.After(now) {
		return ""
	}
	switch d := now.Sub(created); {
	case d < time.Minute:
		return "file is new"
	case d < time.Hour:
		return "file is " + count(int(d/time.Minute), "minute", "minutes") + " old"
	case d < 48*time.Hour:
		return "file is " + count(int(d/time.Hour), "hour", "hours") + " old"
	case d < 31*24*time.Hour:
		return "file is " + count(int(d/(24*time.Hour)), "day", "days") + " old"
	}
	return ""
}

// folder is the folder of a program without its drive.
func folder(path string) string {
	i := strings.LastIndexAny(path, `\/`)
	if i < 0 {
		return ""
	}
	dir := path[:i]
	if len(dir) >= 2 && dir[1] == ':' {
		dir = strings.TrimLeft(dir[2:], `\/`)
	}
	return dir
}

// location tells where a program is: the kind of folder when that says
// something, or else the folder.
func location(path string) string {
	switch monitor.Place(path) {
	case monitor.Downloads:
		return "Downloads"
	case monitor.Desktop:
		return "Desktop"
	case monitor.Temp:
		return "A temporary folder"
	}
	return shorten(folder(path), 44)
}

// wantedLine is where a program wanted to connect to, as a pop-up says it.
func wantedLine(e monitor.Entry) string {
	host := e.RemoteName
	if host == "" {
		host = e.RemoteAddr
	}
	if host == "" {
		return "A connection out"
	}
	text := host
	if e.RemotePort > 0 {
		text += ", port " + strconv.Itoa(e.RemotePort)
	}
	if e.RemoteName == "" {
		text += " (no name)"
	}
	return text
}

// cardFor makes the pop-up for a blocked program.
func cardFor(e monitor.Entry, now time.Time) card {
	name := rule.Base(e.Program)
	if e.CanTrust() {
		program := name
		if dir := location(e.Program); dir != "" {
			program += " in " + dir
		}
		return card{publisher: true, title: e.Publisher, subtitle: "Valid signature" + dotSep + "a program of theirs was blocked", bad: -1,
			rows: [][2]string{{"Wanted", wantedLine(e)}, {"Program", program}}}
	}
	c := card{title: name + " was blocked", bad: -1, rows: [][2]string{{"Wanted", wantedLine(e)}}}
	if e.Publisher == "" {
		c.bad = len(c.rows)
		c.rows = append(c.rows, [2]string{"Signed by", "Nobody"})
	} else {
		c.rows = append(c.rows, [2]string{"Signed by", e.Publisher})
	}
	where := location(e.Program)
	if old := age(e.Created, now); old != "" && where != "" {
		where += ", " + old
	} else if old != "" {
		where = capital(old)
	}
	if where != "" {
		c.rows = append(c.rows, [2]string{"Location", where})
	}
	by := e.Origin()
	switch {
	case by != "":
		c.rows = append(c.rows, [2]string{"Started by", rule.Base(by)})
	case strings.EqualFold(rule.Base(e.Root), "explorer.exe"):
		c.rows = append(c.rows, [2]string{"Started by", "explorer.exe (you)"})
	case e.Root != "":
		c.rows = append(c.rows, [2]string{"Started by", rule.Base(e.Root)})
	}
	what := "program"
	if lower := strings.ToLower(name); strings.Contains(lower, "setup") || strings.Contains(lower, "install") {
		what = "installer"
	}
	switch {
	case e.Tool && by != "":
		c.warning = toolText(e.Program) + " for the program that started it. Allow only if you trust " + shorten(rule.Base(by), 40) + "."
	case e.Tool:
		c.warning = toolText(e.Program) + " for whatever starts it. Allow only if you know what it is doing now."
	case e.NewToday(now) || monitor.Place(e.Program) != monitor.NoPlace:
		c.warning = "Allow only if you just started this " + what + " yourself."
	default:
		c.warning = "Nobody signed it. Allow only if you know this " + what + "."
	}
	return c
}

// friendly is a name to call a program by: "Notes" for notes.exe.
func friendly(path string) string {
	name := rule.Base(path)
	if i := strings.LastIndex(name, "."); i > 0 {
		name = name[:i]
	}
	return capital(name)
}

// choice is what the user chose for a blocked program, for the pop-up
// that tells so and can take it back.
type choice struct {
	entry     monitor.Entry
	action    rule.Action
	publisher string // the publisher that the program is allowed through, or empty
	// wasTrusted tells that the publisher was trusted before: taking the
	// choice back leaves it so.
	wasTrusted bool
}

// text tells what was chosen: the name that it is about, which the pop-up
// shows in bold, and the rest of the line.
func (c choice) text() (bold, rest string) {
	name := rule.Base(c.entry.Program)
	switch {
	case c.publisher != "":
		return c.publisher, " is allowed, " + name + " included. Try again in " + friendly(c.entry.Program) + "."
	case c.action == rule.Allow:
		return name, " is allowed. Try again in " + friendly(c.entry.Program) + "."
	}
	return name, " stays blocked, and no longer asks."
}

// --- the details of a blocked program ---

// printable keeps a text on its line: the command line of a program is
// whatever its maker wants, also line breaks and invisible characters that
// make it look like another line of the details.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '\uFFFD'
	}, s)
}

// fileFacts is what the file of a program tells, for the details of a
// rule.
type fileFacts struct {
	signer  string    // who signed it, or empty
	created time.Time // when it was made; zero when the file is gone
}

// ruleDetailsText tells everything about a line of the outgoing rules: a
// rule, with what its file tells, or a trusted publisher with the
// programs that got a rule through it.
func ruleDetailsText(it outItem, file fileFacts) string {
	var b strings.Builder
	line := func(indent, name, value string) {
		if value != "" {
			b.WriteString(indent + name + ": " + printable(value) + "\r\n")
		}
	}
	if it.publisher != "" {
		line("", "Publisher", it.publisher)
		line("", "Trusted", "a blocked program with a valid signature of this publisher gets an allow rule without a question")
		b.WriteString("\r\nPrograms that got a rule through it:\r\n")
		for _, r := range it.programs {
			b.WriteString("  " + printable(r.Program) + "\r\n")
		}
		if len(it.programs) == 0 {
			b.WriteString("  none yet\r\n")
		}
		return b.String()
	}

	r := it.rule
	action := "allow"
	if r.Action == rule.Deny {
		action = "block"
	}
	if r.Disabled {
		action += ", but the rule is switched off in Windows"
	}
	line("", "Program", r.Program)
	if strings.Contains(r.Program, `\`) {
		signer, created := file.signer, ""
		if signer == "" {
			signer = "nobody"
		}
		if file.created.IsZero() {
			signer, created = "not known", "the file is not there"
		} else {
			created = file.created.Local().Format("2006-01-02 15:04:05")
		}
		line("", "Signed by", signer)
		line("", "File created", created)
	}
	line("", "Action", action)
	to, _, from := r.Columns()
	if r.Program == "" || !r.ProgramOnly() {
		line("", "To", to)
		line("", "From", from)
	}
	line("", "On interface", r.Iface)
	added := "by you"
	if r.SignedBy != "" {
		added = "by sfw4win, because " + r.SignedBy + " is a trusted publisher"
	}
	line("", "Added", added)
	line("", "Command", cli.Name+" "+r.String())
	line("", "In Windows", firewall.Name(r)+", in the group "+firewall.Group)
	return b.String()
}

// detailsText tells everything that is known about a blocked program.
func detailsText(e monitor.Entry) string {
	var b strings.Builder
	line := func(indent, name, value string) {
		if value != "" {
			b.WriteString(indent + name + ": " + printable(value) + "\r\n")
		}
	}
	at := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.Local().Format("2006-01-02 15:04:05")
	}
	process := func(indent string, p monitor.Proc) {
		command := p.CommandLine
		if command == "" {
			command = "not known"
		}
		line(indent, "Command line", command)
		line(indent, "Services", p.Services)
		line(indent, "Account", p.Account)
		line(indent, "Process", strconv.Itoa(p.PID))
		line(indent, "Started", at(p.Started))
	}

	line("", "Program", e.Program)
	signer := e.Publisher
	if signer == "" {
		signer = "nobody"
	}
	line("", "Signed by", signer)
	line("", "File created", at(e.Created))
	process("", e.Proc)
	line("", "Blocked", count(e.Count, "connection", "connections")+", first "+at(e.First)+", last "+at(e.Last))

	b.WriteString("\r\nWanted to connect to:\r\n")
	for _, r := range e.Remotes {
		text := r.Addr
		if r.Port > 0 {
			text = net.JoinHostPort(r.Addr, strconv.Itoa(r.Port))
		}
		if r.Proto != "" {
			text += " " + r.Proto
		}
		if r.Name != "" {
			text += ", " + r.Name
		} else {
			text += ", no name"
		}
		b.WriteString("  " + printable(text+", "+count(r.Count, "time", "times")+", last "+at(r.Last)) + "\r\n")
	}
	if len(e.Remotes) == 0 {
		b.WriteString("  not known\r\n")
	}

	b.WriteString("\r\nStarted by, the nearest first:\r\n")
	for _, p := range e.Parents {
		b.WriteString("  " + printable(p.Path) + "\r\n")
		process("    ", p)
	}
	if len(e.Parents) == 0 {
		b.WriteString("  not known\r\n")
	}
	return b.String()
}
