// Package cli is the command line of sfw4win, which works like ufw:
//
//	sfw4win-cli status
//	sfw4win-cli allow 22/tcp
//	sfw4win-cli default deny incoming
//
// It has no Windows in it: the firewall comes in through Env, and the
// tests use one in memory.
package cli

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/mevdschee/sfw4win/internal/firewall"
	"github.com/mevdschee/sfw4win/internal/rule"
)

// Env is what a command works with.
type Env struct {
	Out, Err io.Writer
	In       io.Reader // for the answer to "Proceed with operation (y|n)?"
	Manager  *firewall.Manager
	Version  string

	// Resolve makes the path of a program complete: "app.exe" becomes
	// "C:\tools\app.exe". Nil leaves it as it was typed.
	Resolve func(program string) (string, error)
	// RestoreAudit undoes what the monitor changed in Windows. Nil for
	// nothing.
	RestoreAudit func() error
	// RemoveAutostart stops sfw4win from starting when the user signs in.
	// Nil for nothing.
	RemoveAutostart func() error
}

// Name is the name of the program of the command line, for the texts that
// tell what to type. The window is another program: sfw4win.
const Name = "sfw4win-cli"

// Usage is the help text.
const Usage = `Usage: ` + Name + ` [--force] COMMAND

The commands are for incoming connections, in the style of ufw. They change
the firewall of Windows, so run them from a terminal that was started as
administrator. The window is another program, sfw4win: it shows the
outgoing connections that were blocked, and these rules too.

Commands:
 status                          show the firewall and the rules of sfw4win
 status numbered                 show the rules as a numbered list
 status verbose                  show the defaults and the trusted publishers too
 allow ARGS                      add an allow rule
 deny ARGS                       add a deny rule
 delete RULE|NUM                 delete a rule
 default allow|deny [incoming|outgoing]
                                 set what happens without a rule
 trust [PUBLISHER]               trust a publisher, or list the trusted ones
 untrust PUBLISHER               no longer trust a publisher, and remove the
                                 rules that were added for its programs
 enable                          switch the firewall of Windows on
 disable                         switch the firewall of Windows off
 reset                           remove the rules of sfw4win and restore the
                                 settings of Windows that it changed
 uninstall                       reset, and no longer start with Windows
 version                         show the version
 help                            show this text

A rule (ARGS) is one of:
 [in|out] PORT[/tcp|/udp]        allow 22/tcp, allow 80,443/tcp, allow 6000:6007/udp
 [in|out] PROGRAM                deny out C:\tools\app.exe
 [in|out] [proto tcp|udp] [from ADDRESS [port PORT]] [to ADDRESS [port PORT]]
                                 allow from 192.168.1.0/24 to any port 3389 proto tcp

Incoming (in) is the default. A program can stand in the place of the
address of this computer: "deny out from app.exe".

After in or out, "on INTERFACE" makes the rule count for one network
interface only, by the name that Windows gives it:
 allow in on Ethernet 22/tcp
 allow in on "vEthernet (WSL)" from 172.20.0.0/20
 allow in on Tailscale           everything that comes in there

A publisher is the name of the signer of a program, as the properties of
its file show it: ` + Name + ` trust Mozilla Corporation. While the window of
sfw4win runs, a blocked program with a valid signature of a trusted
publisher gets an allow rule without a question.

--force answers yes to the questions of delete and reset.
`

const (
	needAdmin  = "You need to be an administrator for this. Run " + Name + " from a terminal that was started as administrator."
	proceedYes = "y"
)

// Run runs a command and returns the exit code.
func Run(env Env, args []string) int {
	c := &command{Env: env}
	var words []string
	for _, a := range args {
		switch a {
		case "--force", "-f":
			c.force = true
		default:
			words = append(words, a)
		}
	}
	if len(words) == 0 {
		return c.fail("no command given, see \"" + Name + " help\"")
	}
	cmd, rest := strings.ToLower(words[0]), words[1:]
	var err error
	switch cmd {
	case "help", "--help", "-h", "/?":
		fmt.Fprint(c.Out, Usage)
	case "version", "--version":
		fmt.Fprintln(c.Out, "sfw4win "+c.Version)
	case "status":
		err = c.status(rest)
	case "allow", "deny":
		err = c.add(cmd, rest)
	case "reject", "limit":
		err = fmt.Errorf("the firewall of Windows cannot %s, use deny", cmd)
	case "delete":
		err = c.delete(rest)
	case "default":
		err = c.setDefault(rest)
	case "trust":
		err = c.trust(rest)
	case "untrust":
		err = c.untrust(rest)
	case "enable", "disable":
		err = c.enable(cmd == "enable", rest)
	case "reset":
		err = c.reset(rest)
	case "uninstall":
		err = c.uninstall(rest)
	default:
		err = fmt.Errorf("unknown command %q, see \"%s help\"", words[0], Name)
	}
	if err != nil {
		if firewall.IsAccessDenied(err) {
			return c.fail(needAdmin)
		}
		return c.fail(err.Error())
	}
	return 0
}

type command struct {
	Env
	force bool
}

func (c *command) fail(text string) int {
	fmt.Fprintln(c.Err, "ERROR: "+text)
	return 1
}

func noMore(words []string) error {
	if len(words) > 0 {
		return fmt.Errorf("unexpected %q", words[0])
	}
	return nil
}

// proceed asks before something that cannot be taken back.
func (c *command) proceed(what string) bool {
	if c.force {
		return true
	}
	fmt.Fprint(c.Out, what+"\nProceed with operation (y|n)? ")
	answer := ""
	if c.In != nil {
		answer, _ = bufio.NewReader(c.In).ReadString('\n')
	}
	if strings.ToLower(strings.TrimSpace(answer)) != proceedYes {
		fmt.Fprintln(c.Out, "Aborted")
		return false
	}
	return true
}

// parse reads a rule and completes the path of its program.
func (c *command) parse(action string, words []string) (rule.Rule, error) {
	a := rule.Allow
	if action == "deny" {
		a = rule.Deny
	}
	r, err := rule.Parse(a, words)
	if err != nil {
		return r, err
	}
	if r.Program != "" && c.Resolve != nil {
		if r.Program, err = c.Resolve(r.Program); err != nil {
			return r, err
		}
	}
	return r, nil
}

func (c *command) add(action string, words []string) error {
	r, err := c.parse(action, words)
	if err != nil {
		return err
	}
	res, err := c.Manager.Add(r)
	if err != nil {
		return err
	}
	switch res {
	case firewall.Added:
		fmt.Fprintln(c.Out, "Rule added")
	case firewall.Updated:
		fmt.Fprintln(c.Out, "Rule updated")
	default:
		fmt.Fprintln(c.Out, "Skipping adding existing rule")
	}
	return nil
}

func (c *command) delete(words []string) error {
	if len(words) == 0 {
		return fmt.Errorf("delete what? Give a rule, or its number in \"%s status numbered\"", Name)
	}
	if n, err := strconv.Atoi(words[0]); err == nil {
		if err := noMore(words[1:]); err != nil {
			return err
		}
		rules, err := c.Manager.Rules()
		if err != nil {
			return err
		}
		if n < 1 || n > len(rules) {
			return fmt.Errorf("there is no rule %d", n)
		}
		r := rules[n-1]
		if !c.proceed("Deleting:\n " + r.String()) {
			return nil
		}
		if _, err := c.Manager.Delete(r); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "Rule deleted")
		return nil
	}
	action := strings.ToLower(words[0])
	if action != "allow" && action != "deny" {
		return fmt.Errorf("delete what? Give a rule, as in \"%s delete allow 22/tcp\", or its number", Name)
	}
	r, err := c.parse(action, words[1:])
	if err != nil {
		return err
	}
	// The rule as typed does not say for which publisher it was added:
	// remove what matches.
	rules, err := c.Manager.Rules()
	if err != nil {
		return err
	}
	found := false
	for _, e := range rules {
		if e.SameTarget(r) && e.Action == r.Action {
			ok, err := c.Manager.Delete(e)
			if err != nil {
				return err
			}
			found = found || ok
		}
	}
	if !found {
		fmt.Fprintln(c.Out, "Could not delete non-existent rule")
		return nil
	}
	fmt.Fprintln(c.Out, "Rule deleted")
	return nil
}

func (c *command) setDefault(words []string) error {
	if len(words) == 0 {
		return fmt.Errorf("default what? Use \"%s default allow|deny [incoming|outgoing]\"", Name)
	}
	var a rule.Action
	switch strings.ToLower(words[0]) {
	case "allow":
		a = rule.Allow
	case "deny":
		a = rule.Deny
	case "reject":
		return fmt.Errorf("the firewall of Windows cannot reject, use deny")
	default:
		return fmt.Errorf("bad default %q: use allow or deny", words[0])
	}
	dir, name := rule.In, "incoming"
	if len(words) > 1 {
		switch strings.ToLower(words[1]) {
		case "incoming", "in":
		case "outgoing", "out":
			dir, name = rule.Out, "outgoing"
		default:
			return fmt.Errorf("bad direction %q: use incoming or outgoing", words[1])
		}
		if err := noMore(words[2:]); err != nil {
			return err
		}
	}
	before, _ := c.Manager.Publishers()
	if err := c.Manager.SetDefault(dir, a); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "Default %s policy changed to '%s'\n(be sure to update your rules accordingly)\n", name, a)
	if after, _ := c.Manager.Publishers(); len(after) > len(before) {
		// The first time that outgoing connections need a rule.
		fmt.Fprintf(c.Out, "Publisher '%s' is trusted, so that Windows itself keeps working\n(see \"%s help\" for trust and untrust)\n", firewall.WindowsPublisher, Name)
	}
	return nil
}

// trust makes a publisher trusted, or lists the trusted publishers.
func (c *command) trust(words []string) error {
	if len(words) == 0 {
		names, err := c.Manager.Publishers()
		if err != nil {
			return err
		}
		if len(names) == 0 {
			fmt.Fprintln(c.Out, "No publisher is trusted")
		}
		for _, name := range names {
			fmt.Fprintln(c.Out, name)
		}
		return nil
	}
	// The words are one name, with or without quotes around it.
	added, err := c.Manager.Trust(strings.Join(words, " "))
	if err != nil {
		return err
	}
	if added {
		fmt.Fprintln(c.Out, "Publisher trusted")
	} else {
		fmt.Fprintln(c.Out, "Skipping trusting existing publisher")
	}
	return nil
}

func (c *command) untrust(words []string) error {
	if len(words) == 0 {
		return fmt.Errorf("untrust whom? Give the name of a publisher, see \"%s trust\"", Name)
	}
	found, err := c.Manager.Untrust(strings.Join(words, " "))
	if err != nil {
		return err
	}
	if found {
		fmt.Fprintln(c.Out, "Publisher no longer trusted")
	} else {
		fmt.Fprintln(c.Out, "Could not remove non-existent publisher")
	}
	return nil
}

func (c *command) enable(on bool, words []string) error {
	if err := noMore(words); err != nil {
		return err
	}
	if err := c.Manager.SetEnabled(on); err != nil {
		return err
	}
	if on {
		fmt.Fprintln(c.Out, "Firewall is active")
	} else {
		fmt.Fprintln(c.Out, "Firewall stopped")
	}
	return nil
}

func (c *command) reset(words []string) error {
	if err := noMore(words); err != nil {
		return err
	}
	if !c.proceed("Resetting removes all rules and trusted publishers of sfw4win and restores the settings of the firewall of Windows that it changed.") {
		return nil
	}
	if err := c.undo(); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "Firewall reset")
	return nil
}

// undo takes back everything that sfw4win changed in the firewall.
func (c *command) undo() error {
	if err := c.Manager.Reset(); err != nil {
		return err
	}
	if c.RestoreAudit != nil {
		return c.RestoreAudit()
	}
	return nil
}

// uninstall is what the installer runs before it removes the program. It
// does not ask.
func (c *command) uninstall(words []string) error {
	if err := noMore(words); err != nil {
		return err
	}
	if err := c.undo(); err != nil {
		return err
	}
	if c.RemoveAutostart != nil {
		if err := c.RemoveAutostart(); err != nil {
			return err
		}
	}
	fmt.Fprintln(c.Out, "Everything that sfw4win changed in Windows is restored")
	return nil
}

func (c *command) status(words []string) error {
	numbered, verbose := false, false
	if len(words) > 0 {
		switch strings.ToLower(words[0]) {
		case "numbered":
			numbered = true
		case "verbose":
			verbose = true
		default:
			return fmt.Errorf("unexpected %q: use \"status\", \"status numbered\" or \"status verbose\"", words[0])
		}
		if err := noMore(words[1:]); err != nil {
			return err
		}
	}
	s, err := c.Manager.Settings()
	if err != nil {
		return err
	}
	onOff := func(on bool) string {
		if on {
			return "on"
		}
		return "off"
	}
	anyOn := false
	for _, p := range s.Profiles {
		anyOn = anyOn || p.Enabled
	}
	switch {
	case s.Enabled():
		fmt.Fprintln(c.Out, "Status: active")
	case !anyOn:
		// As ufw: nothing more to tell about a firewall that is off.
		fmt.Fprintln(c.Out, "Status: inactive")
		return nil
	default:
		var parts []string
		for i, p := range s.Profiles {
			parts = append(parts, firewall.ProfileNames[i]+" "+onOff(p.Enabled))
		}
		fmt.Fprintln(c.Out, "Status: partly active ("+strings.Join(parts, ", ")+")")
	}
	if verbose {
		fmt.Fprintf(c.Out, "Default: %s (incoming), %s (outgoing)\n", s.Default(rule.In), s.Default(rule.Out))
		if s.Mixed() {
			for i, p := range s.Profiles {
				fmt.Fprintf(c.Out, "  on a %s network: %s, %s (incoming), %s (outgoing)\n", firewall.ProfileNames[i], onOff(p.Enabled), p.In, p.Out)
			}
		}
		if names, err := c.Manager.Publishers(); err == nil && len(names) > 0 {
			fmt.Fprintln(c.Out, "Trusted: "+strings.Join(names, ", "))
		}
	}
	rules, err := c.Manager.Rules()
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		return nil
	}
	// The columns of ufw, wider when a path needs it.
	rows := [][3]string{{"To", "Action", "From"}, {"--", "------", "----"}}
	for _, r := range rules {
		to, action, from := r.Columns()
		if r.Iface != "" {
			to += " on " + r.Iface // as ufw shows it
		}
		rows = append(rows, [3]string{to, action, from})
	}
	widths := [2]int{26, 11}
	for _, row := range rows {
		for i := range widths {
			widths[i] = max(widths[i], len([]rune(row[i]))+1)
		}
	}
	fmt.Fprintln(c.Out)
	for i, row := range rows {
		prefix := ""
		if numbered {
			prefix = "     "
			if i >= 2 {
				prefix = fmt.Sprintf("[%2d] ", i-1)
			}
		}
		fmt.Fprintf(c.Out, "%s%-*s %-*s %s\n", prefix, widths[0], row[0], widths[1], row[1], row[2])
	}
	fmt.Fprintln(c.Out)
	return nil
}
