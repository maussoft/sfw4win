// Package ui is what the user sees of sfw4win: a window with the outgoing
// connections that the firewall of Windows blocked and the rules of
// sfw4win, an icon in the notification area and a notification when a
// program is blocked.
package ui

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mevdschee/sfw4win/internal/monitor"
	"github.com/mevdschee/sfw4win/internal/rule"
)

// This file has the texts of the window. It has no Windows in it, so that
// its tests run everywhere.

// startedBy tells through which programs a program was started: the one
// that the user started first.
func startedBy(chain []string) string {
	names := make([]string, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		names = append(names, rule.Base(chain[i]))
	}
	return strings.Join(names, " > ")
}

// signedBy tells who made a blocked program.
func signedBy(e monitor.Entry) string {
	switch {
	case e.Publisher == "":
		return "(not signed)"
	case e.Tool:
		// A trusted publisher does not allow it: it runs what others
		// give it.
		return e.Publisher + " (always asks)"
	}
	return e.Publisher
}

// blockedRow is the line of a blocked program in the list: the program,
// who made it, what started it, where it wanted to go, how often and
// when.
func blockedRow(e monitor.Entry) [6]string {
	name := rule.Base(e.Program)
	if e.Detail != "" {
		name += " (" + e.Detail + ")"
	}
	to := e.Remote
	if e.Proto != "" {
		to = strings.TrimSpace(to + " " + e.Proto)
	}
	last := ""
	if !e.Last.IsZero() {
		last = e.Last.Local().Format("15:04:05")
	}
	return [6]string{name, signedBy(e), startedBy(e.Chain), to, strconv.Itoa(e.Count), last}
}

// ruleRow is the line of a rule in the list: what it is about, what it
// does and the details.
func ruleRow(r rule.Rule) [3]string {
	action := "Allow"
	if r.Action == rule.Deny {
		action = "Block"
	}
	if r.Dir == rule.In {
		action += " incoming"
	} else {
		action += " outgoing"
	}
	if r.Disabled {
		action += " (off)"
	}
	if r.ProgramOnly() {
		detail := r.Program
		if r.SignedBy != "" {
			detail += "  (signed by " + r.SignedBy + ")"
		}
		return [3]string{rule.Base(r.Program), action, detail}
	}
	to, _, from := r.Columns()
	what, detail := to, "from "+from
	if r.Dir == rule.In {
		what = "port " + to
		if r.LocalPort == "" {
			what = to
		}
	} else {
		what = "to " + to
	}
	if from == "Anywhere" {
		detail = "from anywhere"
	}
	return [3]string{what, action, detail}
}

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

// incomingRule makes an incoming rule of what the user filled in: what to
// do, the protocol, the ports of this computer and where the connections
// come from. Empty ports are all ports, and an empty address is anywhere.
func incomingRule(action rule.Action, proto rule.Proto, ports, from string) (rule.Rule, error) {
	r := rule.Rule{Action: action, Dir: rule.In, Proto: proto}
	var err error
	if r.LocalPort, err = rule.NormPorts(ports); err != nil {
		return r, err
	}
	if r.RemoteAddr, err = rule.NormAddr(from); err != nil {
		return r, err
	}
	if r.LocalPort == "" && r.RemoteAddr == "" {
		// That would be a rule for every incoming connection.
		return r, errors.New("give a port, or the address that the connections come from")
	}
	return r, nil
}

// canEdit reports whether the window can change a rule: an incoming rule
// that is about ports of this computer and addresses of others, which is
// what "sfw4win allow 22/tcp" makes.
func canEdit(r rule.Rule) bool {
	return r.Dir == rule.In && r.Program == "" && r.LocalAddr == "" && r.RemotePort == ""
}

// statsText tells what was read from the log of Windows, under the text
// of an empty list: it shows whether the log reaches sfw4win.
func statsText(s monitor.Stats) string {
	count := func(n int, one, more string) string {
		if n == 1 {
			return "1 " + one
		}
		return strconv.Itoa(n) + " " + more
	}
	if s.Blocked == 0 && s.Started == 0 && s.Unread == 0 {
		return "Windows did not report anything yet: no blocked connection and no start of a program."
	}
	text := "Windows reported " + count(s.Blocked, "blocked connection", "blocked connections") +
		" and " + count(s.Started, "start of a program", "starts of programs") + " so far."
	if s.Unread > 0 {
		text += " " + count(s.Unread, "report", "reports") + " could not be read."
	}
	if s.Blocked > 0 {
		text += " The programs of those connections have a rule, or were dismissed."
	}
	return text
}

// publisherRow is the line of a trusted publisher in the list of rules.
func publisherRow(name string) [3]string {
	return [3]string{name, "Trusted publisher", "A blocked program that it signed gets an allow rule without a question"}
}

// publisherLabel is the text of the button that trusts the publisher of a
// blocked program.
func publisherLabel(name string) string {
	if name == "" {
		return "Allow all from its publisher"
	}
	return "Allow all from " + shorten(name, 36)
}

// blockedTitle and blockedText are the notification for a blocked program.
func blockedTitle(e monitor.Entry) string {
	return "Blocked: " + shorten(rule.Base(e.Program), 40)
}

func blockedText(e monitor.Entry) string {
	var b strings.Builder
	if e.Publisher != "" {
		b.WriteString("Signed by " + shorten(e.Publisher, 40) + ". ")
	} else {
		b.WriteString("Not signed. ")
	}
	if by := e.Origin(); by != "" {
		b.WriteString("Started by " + shorten(rule.Base(by), 40) + ". ")
	}
	if e.Remote != "" {
		b.WriteString("It wanted to connect to " + e.Remote + ". ")
	}
	b.WriteString("Click to allow or block it.")
	return b.String()
}

// trayTip is the text of the icon in the notification area.
func trayTip(blockingOut bool, waiting int) string {
	switch {
	case !blockingOut:
		return "sfw4win: outgoing connections are allowed"
	case waiting == 0:
		return "sfw4win: outgoing connections need a rule"
	case waiting == 1:
		return "sfw4win: 1 blocked program waits for a rule"
	}
	return "sfw4win: " + strconv.Itoa(waiting) + " blocked programs wait for a rule"
}
