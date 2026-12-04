package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/mevdschee/sfw4win/internal/firewall"
	"github.com/mevdschee/sfw4win/internal/rule"
)

type session struct {
	t     *testing.T
	fw    *firewall.Fake
	store *firewall.MemStore
	env   Env
	// What the hooks were called for.
	audits, autostarts int
}

func newSession(t *testing.T) *session {
	s := &session{t: t, fw: firewall.NewFake(), store: &firewall.MemStore{}}
	s.env = Env{
		Manager: firewall.NewManager(s.fw, s.store),
		Version: "1.2.3",
		Resolve: func(p string) (string, error) {
			if strings.EqualFold(p, "missing.exe") {
				return "", errors.New("cannot find missing.exe")
			}
			if !strings.Contains(p, `\`) && !strings.EqualFold(p, "System") {
				return `C:\tools\` + p, nil
			}
			return p, nil
		},
		RestoreAudit:    func() error { s.audits++; return nil },
		RemoveAutostart: func() error { s.autostarts++; return nil },
	}
	return s
}

// run runs a command line and returns what it printed and the exit code.
func (s *session) run(line string, answer ...string) (string, int) {
	s.t.Helper()
	var out bytes.Buffer
	env := s.env
	env.Out, env.Err = &out, &out
	env.In = strings.NewReader(strings.Join(answer, "\n"))
	code := Run(env, strings.Fields(line))
	return out.String(), code
}

func (s *session) ok(line, want string, answer ...string) {
	s.t.Helper()
	got, code := s.run(line, answer...)
	if code != 0 || got != want {
		s.t.Errorf("%s:\n got (%d) %q\nwant (0) %q", line, code, got, want)
	}
}

func (s *session) fails(line, part string) {
	s.t.Helper()
	got, code := s.run(line)
	if code != 1 || !strings.HasPrefix(got, "ERROR: ") || !strings.Contains(got, part) {
		s.t.Errorf("%s: got (%d) %q, want an error with %q", line, code, got, part)
	}
}

func TestRules(t *testing.T) {
	s := newSession(t)
	s.ok("status", "Status: active\n")
	s.ok("allow 22/tcp", "Rule added\n")
	s.ok("allow 22/tcp", "Skipping adding existing rule\n")
	s.ok("allow ssh", "Skipping adding existing rule\n")
	s.ok("allow 53", "Rule added\n")
	s.ok("allow from 192.168.1.0/24 to any port 3389 proto tcp", "Rule added\n")
	s.ok("deny out from app.exe", "Rule added\n")
	s.ok("allow out from setup.exe", "Rule added\n")
	s.fails("allow out from setup.exe tree", "unexpected")
	s.ok("deny 22/tcp", "Rule updated\n")

	s.ok("status", `Status: active

To                         Action      From
--                         ------      ----
22/tcp                     DENY IN     Anywhere
53                         ALLOW IN    Anywhere
3389/tcp                   ALLOW IN    192.168.1.0/24
Anywhere                   DENY OUT    C:\tools\app.exe
Anywhere                   ALLOW OUT   C:\tools\setup.exe

`)
	s.ok("status numbered", `Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     DENY IN     Anywhere
[ 2] 53                         ALLOW IN    Anywhere
[ 3] 3389/tcp                   ALLOW IN    192.168.1.0/24
[ 4] Anywhere                   DENY OUT    C:\tools\app.exe
[ 5] Anywhere                   ALLOW OUT   C:\tools\setup.exe

`)

	s.ok("delete 2", "Deleting:\n allow 53\nProceed with operation (y|n)? Aborted\n", "n")
	s.ok("delete 2", "Deleting:\n allow 53\nProceed with operation (y|n)? Rule deleted\n", "y")
	s.ok("--force delete 1", "Rule deleted\n")
	s.ok("delete allow 22/tcp", "Could not delete non-existent rule\n")
	s.ok("delete deny out from app.exe", "Rule deleted\n")
	s.ok("delete allow out from setup.exe", "Rule deleted\n")
	s.ok("status", `Status: active

To                         Action      From
--                         ------      ----
3389/tcp                   ALLOW IN    192.168.1.0/24

`)
	s.fails("delete 2", "no rule 2")
	s.fails("delete 0", "no rule 0")
	s.fails("delete", "delete what")
	s.fails("delete something", "delete what")
	s.fails("delete 1 2", "unexpected")
}

func TestInterfaces(t *testing.T) {
	s := newSession(t)
	s.ok("allow in on Ethernet 22/tcp", "Rule added\n")
	s.ok("allow in on Tailscale 22/tcp", "Rule added\n")
	s.ok("allow on Ethernet from 192.168.1.0/24 to any port 3389 proto tcp", "Rule added\n")
	s.ok("allow in on Tailscale", "Rule added\n")
	s.ok("allow in on Ethernet 22/tcp", "Skipping adding existing rule\n")
	s.ok("status numbered", `Status: active

     To                         Action      From
     --                         ------      ----
[ 1] Anywhere on Tailscale      ALLOW IN    Anywhere
[ 2] 22/tcp on Ethernet         ALLOW IN    Anywhere
[ 3] 22/tcp on Tailscale        ALLOW IN    Anywhere
[ 4] 3389/tcp on Ethernet       ALLOW IN    192.168.1.0/24

`)
	s.ok("delete allow in on Ethernet 22/tcp", "Rule deleted\n")
	s.ok("delete allow 22/tcp", "Could not delete non-existent rule\n")
	s.ok("--force delete 1", "Rule deleted\n")
	s.ok("status", `Status: active

To                         Action      From
--                         ------      ----
22/tcp on Tailscale        ALLOW IN    Anywhere
3389/tcp on Ethernet       ALLOW IN    192.168.1.0/24

`)
	s.fails("allow in on", "needs the name")
	s.fails("allow in on Ethernet,Wi-Fi 22", "bad interface")
}

func TestTrust(t *testing.T) {
	s := newSession(t)
	s.ok("trust", "No publisher is trusted\n")
	// The first time that outgoing connections need a rule.
	s.ok("default deny outgoing", "Default outgoing policy changed to 'deny'\n(be sure to update your rules accordingly)\n"+
		"Publisher 'Microsoft Windows' is trusted, so that Windows itself keeps working\n(see \"sfw4win-cli help\" for trust and untrust)\n")
	s.ok("default deny outgoing", "Default outgoing policy changed to 'deny'\n(be sure to update your rules accordingly)\n")
	s.ok("trust Mozilla Corporation", "Publisher trusted\n")
	s.ok("trust Mozilla Corporation", "Skipping trusting existing publisher\n")
	s.ok("trust", "Microsoft Windows\nMozilla Corporation\n")
	s.ok("status verbose", "Status: active\nDefault: deny (incoming), deny (outgoing)\nTrusted: Microsoft Windows, Mozilla Corporation\n")
	s.ok("status", "Status: active\n")
	s.ok("untrust Mozilla Corporation", "Publisher no longer trusted\n")
	s.ok("untrust Mozilla Corporation", "Could not remove non-existent publisher\n")
	s.ok("untrust Microsoft Windows", "Publisher no longer trusted\n")
	s.ok("default allow outgoing", "Default outgoing policy changed to 'allow'\n(be sure to update your rules accordingly)\n")
	// Taken out by hand, it does not come back by itself.
	s.ok("default deny outgoing", "Default outgoing policy changed to 'deny'\n(be sure to update your rules accordingly)\n")
	s.ok("trust", "No publisher is trusted\n")
	s.fails("untrust", "untrust whom")
	s.ok("trust Example Corp", "Publisher trusted\n")
	s.ok("--force reset", "Firewall reset\n")
	s.ok("trust", "No publisher is trusted\n")
}

func TestLongPaths(t *testing.T) {
	s := newSession(t)
	s.ok(`deny out from C:\ProgramFiles\Company\Product\bin\application.exe`, "Rule added\n")
	s.ok("allow 22/tcp", "Rule added\n")
	out, _ := s.run("status")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	// The columns stay in line under a long path.
	header, row := lines[2], lines[5]
	if strings.Index(header, "From") != strings.Index(row, `C:\ProgramFiles`) || !strings.Contains(row, "DENY OUT") {
		t.Errorf("columns are not in line:\n%s", out)
	}
}

func TestSettings(t *testing.T) {
	s := newSession(t)
	s.ok("status verbose", "Status: active\nDefault: deny (incoming), allow (outgoing)\n")
	s.ok("default deny outgoing", "Default outgoing policy changed to 'deny'\n(be sure to update your rules accordingly)\n"+
		"Publisher 'Microsoft Windows' is trusted, so that Windows itself keeps working\n(see \"sfw4win-cli help\" for trust and untrust)\n")
	s.ok("default allow", "Default incoming policy changed to 'allow'\n(be sure to update your rules accordingly)\n")
	s.ok("default deny in", "Default incoming policy changed to 'deny'\n(be sure to update your rules accordingly)\n")
	s.ok("status verbose", "Status: active\nDefault: deny (incoming), deny (outgoing)\nTrusted: Microsoft Windows\n")
	s.ok("disable", "Firewall stopped\n")
	s.ok("status", "Status: inactive\n")
	s.ok("enable", "Firewall is active\n")
	s.fails("default", "default what")
	s.fails("default reject", "cannot reject")
	s.fails("default maybe", "bad default")
	s.fails("default deny sideways", "bad direction")
	s.fails("enable now", "unexpected")

	// One kind of network differs.
	st, _ := s.fw.Settings()
	st.Profiles[2].Enabled = false
	st.Profiles[2].Out = rule.Allow
	s.fw.SetSettings(st)
	s.ok("status verbose", `Status: partly active (domain on, private on, public off)
Default: deny (incoming), allow (outgoing)
  on a domain network: on, deny (incoming), deny (outgoing)
  on a private network: on, deny (incoming), deny (outgoing)
  on a public network: off, deny (incoming), allow (outgoing)
Trusted: Microsoft Windows
`)
}

func TestReset(t *testing.T) {
	s := newSession(t)
	s.run("allow 22/tcp")
	s.run("default deny outgoing")
	out, code := s.run("reset", "n")
	if code != 0 || !strings.HasSuffix(out, "Aborted\n") || s.audits != 0 {
		t.Errorf("reset with no: (%d) %q", code, out)
	}
	out, code = s.run("reset", "Y")
	if code != 0 || !strings.HasSuffix(out, "Firewall reset\n") || s.audits != 1 {
		t.Errorf("reset with yes: (%d) %q", code, out)
	}
	s.ok("status verbose", "Status: active\nDefault: deny (incoming), allow (outgoing)\n")

	s.run("allow 22/tcp")
	s.ok("uninstall", "Everything that sfw4win changed in Windows is restored\n")
	if s.audits != 2 || s.autostarts != 1 {
		t.Errorf("uninstall: %d audits, %d autostarts", s.audits, s.autostarts)
	}
	s.ok("status", "Status: active\n")
}

func TestErrors(t *testing.T) {
	s := newSession(t)
	s.fails("", "no command")
	s.fails("frobnicate", "unknown command")
	s.fails("allow", "missing")
	s.fails("allow 22/icmp", "bad protocol")
	s.fails("allow out from missing.exe", "cannot find")
	s.fails("reject 22", "cannot reject")
	s.fails("limit ssh", "cannot limit")
	s.fails("status loudly", "unexpected")

	// Not an administrator.
	s.fw.Err = firewall.ErrAccessDenied
	s.fails("allow 22/tcp", "administrator")
	s.fails("default deny outgoing", "administrator")
	s.fails("--force reset", "administrator")
	s.ok("status", "Status: active\n")
}

func TestHelpAndVersion(t *testing.T) {
	s := newSession(t)
	s.ok("version", "sfw4win 1.2.3\n")
	for _, h := range []string{"help", "--help", "-h"} {
		if out, code := s.run(h); code != 0 || out != Usage {
			t.Errorf("%s: (%d) %q", h, code, out)
		}
	}
}
