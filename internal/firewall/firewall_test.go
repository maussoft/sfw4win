package firewall

import (
	"reflect"
	"testing"

	"github.com/maussoft/sfw4win/internal/rule"
)

func parse(t *testing.T, action rule.Action, words ...string) rule.Rule {
	t.Helper()
	r, err := rule.Parse(action, words)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func specs(t *testing.T, m *Manager) []string {
	t.Helper()
	rules, err := m.Rules()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rules {
		out = append(out, r.String())
	}
	return out
}

func add(t *testing.T, m *Manager, r rule.Rule, want Result) {
	t.Helper()
	got, err := m.Add(r)
	if err != nil || got != want {
		t.Fatalf("Add(%s) = %v, %v; want %v", r, got, err, want)
	}
}

func TestAddAndDelete(t *testing.T) {
	fw := NewFake()
	m := NewManager(fw, &MemStore{})

	ssh := parse(t, rule.Allow, "22/tcp")
	add(t, m, ssh, Added)
	add(t, m, ssh, Exists)

	// A port without a protocol is two rules in Windows and one here.
	dns := parse(t, rule.Allow, "53")
	add(t, m, dns, Added)
	if n := len(fw.rules); n != 3 {
		t.Fatalf("%d rules in Windows, want 3", n)
	}
	add(t, m, dns, Exists)
	add(t, m, parse(t, rule.Allow, "53/udp"), Exists)
	if got, want := specs(t, m), []string{"allow 22/tcp", "allow 53"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("rules %q, want %q", got, want)
	}

	// The other half of a pair makes the pair.
	add(t, m, parse(t, rule.Allow, "123/udp"), Added)
	add(t, m, parse(t, rule.Allow, "123"), Added)
	if got, want := specs(t, m), []string{"allow 22/tcp", "allow 53", "allow 123"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("rules %q, want %q", got, want)
	}

	// Deny takes the place of allow, and the other way around.
	add(t, m, parse(t, rule.Deny, "22/tcp"), Updated)
	if got, want := specs(t, m), []string{"deny 22/tcp", "allow 53", "allow 123"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("rules %q, want %q", got, want)
	}

	if found, err := m.Delete(dns); err != nil || !found {
		t.Fatalf("Delete(dns) = %v, %v", found, err)
	}
	if found, err := m.Delete(dns); err != nil || found {
		t.Fatalf("second Delete(dns) = %v, %v", found, err)
	}
	if got, want := specs(t, m), []string{"deny 22/tcp", "allow 123"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("rules %q, want %q", got, want)
	}

	// A rule that was switched off in Windows is added again.
	fw.Disable(parse(t, rule.Deny, "22/tcp"))
	add(t, m, parse(t, rule.Deny, "22/tcp"), Updated)
	if rules, _ := m.Rules(); rules[0].Disabled {
		t.Error("the rule is still off")
	}
}

func TestPublishers(t *testing.T) {
	const (
		firefox = `C:\Program Files\Mozilla Firefox\firefox.exe`
		updater = `C:\Program Files\Mozilla Firefox\updater.exe`
		svchost = `C:\Windows\System32\svchost.exe`
		mozilla = "Mozilla Corporation"
	)
	signed := func(path, publisher string) rule.Rule {
		r := rule.ForProgram(rule.Allow, path)
		r.SignedBy = publisher
		return r
	}
	names := func(m *Manager) []string {
		t.Helper()
		list, err := m.Publishers()
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	fw, store := NewFake(), &MemStore{}
	m := NewManager(fw, store)
	if got := names(m); len(got) != 0 || !m.TrustsWindows() {
		t.Fatalf("at the start: %q, Windows to be trusted %v", got, m.TrustsWindows())
	}

	// The first time that outgoing connections need a rule, Windows
	// itself becomes a trusted publisher.
	m.SetDefault(rule.In, rule.Deny)
	m.SetDefault(rule.Out, rule.Allow)
	if got := names(m); len(got) != 0 {
		t.Fatalf("before blocking: %q", got)
	}
	if err := m.SetDefault(rule.Out, rule.Deny); err != nil {
		t.Fatal(err)
	}
	if got, want := names(m), []string{WindowsPublisher}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after blocking: %q, want %q", got, want)
	}

	if added, err := m.Trust(" " + mozilla + " "); err != nil || !added {
		t.Fatalf("Trust = %v, %v", added, err)
	}
	if added, err := m.Trust(mozilla); err != nil || added {
		t.Errorf("Trust again = %v, %v", added, err)
	}
	if _, err := m.Trust("  "); err == nil {
		t.Error("no error for a publisher without a name")
	}
	if got, want := names(m), []string{WindowsPublisher, mozilla}; !reflect.DeepEqual(got, want) {
		t.Fatalf("publishers %q, want %q", got, want)
	}

	// The rules that are added for the programs of a publisher go when
	// the publisher goes. The rules that the user made stay.
	add(t, m, rule.ForProgram(rule.Allow, firefox), Added)
	add(t, m, signed(updater, mozilla), Added)
	add(t, m, signed(updater, mozilla), Exists)
	add(t, m, signed(svchost, WindowsPublisher), Added)
	if found, err := m.Untrust(mozilla); err != nil || !found {
		t.Fatalf("Untrust = %v, %v", found, err)
	}
	want := []string{rule.ForProgram(rule.Allow, firefox).String(), rule.ForProgram(rule.Allow, svchost).String()}
	if got := specs(t, m); !reflect.DeepEqual(got, want) {
		t.Fatalf("rules %q, want %q", got, want)
	}
	if found, err := m.Untrust(mozilla); err != nil || found {
		t.Errorf("Untrust again = %v, %v", found, err)
	}

	// A rule of the user takes the place of an added one, and is no
	// longer of the publisher.
	add(t, m, rule.ForProgram(rule.Allow, svchost), Updated)
	if _, err := m.Untrust(WindowsPublisher); err != nil {
		t.Fatal(err)
	}
	if got := specs(t, m); len(got) != 2 {
		t.Errorf("rules %q: the rule of the user is gone", got)
	}
	// Windows does not come back by itself once it was taken out.
	m.SetDefault(rule.Out, rule.Allow)
	m.SetDefault(rule.Out, rule.Deny)
	if got := names(m); len(got) != 0 || m.TrustsWindows() {
		t.Errorf("after taking Windows out: %q, to be trusted %v", got, m.TrustsWindows())
	}

	// Reset forgets everything.
	m.Trust(mozilla)
	if err := m.Reset(); err != nil {
		t.Fatal(err)
	}
	if got := names(m); len(got) != 0 || !m.TrustsWindows() || !store.State.Empty() {
		t.Errorf("after Reset: %q, state %+v", got, store.State)
	}
}

func TestSettingsAndReset(t *testing.T) {
	fw := NewFake()
	store := &MemStore{}
	m := NewManager(fw, store)
	before, _ := m.Settings()
	if !before.Enabled() || before.Default(rule.In) != rule.Deny || before.Default(rule.Out) != rule.Allow || before.Mixed() {
		t.Fatalf("settings of the fake: %+v", before)
	}

	if err := m.SetDefault(rule.Out, rule.Deny); err != nil {
		t.Fatal(err)
	}
	if err := m.SetDefault(rule.In, rule.Allow); err != nil {
		t.Fatal(err)
	}
	if err := m.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	s, _ := m.Settings()
	if s.Enabled() || s.Default(rule.In) != rule.Allow || s.Default(rule.Out) != rule.Deny {
		t.Fatalf("settings after the changes: %+v", s)
	}
	// What is saved is from before the first change.
	if store.State.Saved == nil || *store.State.Saved != before {
		t.Fatalf("saved %+v, want %+v", store.State.Saved, before)
	}

	add(t, m, parse(t, rule.Allow, "22/tcp"), Added)
	store.State.Audit = map[string]uint32{"x": 1}
	if err := m.Reset(); err != nil {
		t.Fatal(err)
	}
	if s, _ := m.Settings(); s != before {
		t.Errorf("settings after the reset: %+v", s)
	}
	if rules, _ := m.Rules(); len(rules) != 0 {
		t.Errorf("rules after the reset: %+v", rules)
	}
	if store.State.Saved != nil || store.State.Audit["x"] != 1 {
		t.Errorf("state after the reset: %+v", store.State)
	}
	// A reset without changes is fine.
	if err := m.Reset(); err != nil {
		t.Error(err)
	}
}

func TestDefaultIsTheWeakest(t *testing.T) {
	var s Settings
	for i := range s.Profiles {
		s.Profiles[i] = Profile{Enabled: true, In: rule.Deny, Out: rule.Deny}
	}
	s.Profiles[2].Out = rule.Allow
	s.Profiles[0].Enabled = false
	if s.Enabled() || s.Default(rule.Out) != rule.Allow || s.Default(rule.In) != rule.Deny || !s.Mixed() {
		t.Errorf("%+v: Enabled %v, out %v, in %v, mixed %v", s, s.Enabled(), s.Default(rule.Out), s.Default(rule.In), s.Mixed())
	}
}

func TestErrors(t *testing.T) {
	fw := NewFake()
	m := NewManager(fw, &MemStore{})
	fw.Err = ErrAccessDenied
	if _, err := m.Add(parse(t, rule.Allow, "22/tcp")); err != ErrAccessDenied {
		t.Errorf("Add: %v", err)
	}
	if err := m.SetDefault(rule.Out, rule.Deny); err != ErrAccessDenied {
		t.Errorf("SetDefault: %v", err)
	}
	if err := m.Reset(); err != ErrAccessDenied {
		t.Errorf("Reset: %v", err)
	}
}

func TestNote(t *testing.T) {
	const setup = `C:\Program Files (x86)\Some [app]\setup.exe`
	tests := []rule.Rule{
		{Proto: rule.TCP, LocalPort: "22"},
		rule.ForProgram(rule.Allow, setup),
		{Dir: rule.Out, Program: setup, SignedBy: "Example Corp"},
		{Dir: rule.Out, Program: setup, SignedBy: "Odd [name]. Ltd."},
	}
	for _, want := range tests {
		got := want
		got.SignedBy = "left over"
		ReadNote(Note(want), &got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q reads back as %+v, want %+v", Note(want), got, want)
		}
	}
	if got, want := Name(rule.Rule{Proto: rule.TCP, LocalPort: "22"}), "sfw4win: allow 22/tcp"; got != want {
		t.Errorf("Name = %q, want %q", got, want)
	}
}

func TestInterfaceRules(t *testing.T) {
	m := NewManager(NewFake(), &MemStore{})
	lan := parse(t, rule.Allow, "in", "on", "Ethernet", "22/tcp")
	vpn := parse(t, rule.Allow, "in", "on", "Tailscale", "22/tcp")
	add(t, m, lan, Added)
	add(t, m, vpn, Added) // the same port on another interface is another rule
	add(t, m, lan, Exists)
	deny := lan
	deny.Action = rule.Deny
	add(t, m, deny, Updated)
	want := []string{"deny in on Ethernet proto tcp to any port 22", "allow in on Tailscale proto tcp to any port 22"}
	if got := specs(t, m); !reflect.DeepEqual(got, want) {
		t.Fatalf("rules %q, want %q", got, want)
	}
	if found, err := m.Delete(vpn); err != nil || !found {
		t.Errorf("Delete = %v, %v", found, err)
	}
	if got := specs(t, m); len(got) != 1 {
		t.Errorf("rules %q", got)
	}
}

func TestForeign(t *testing.T) {
	const svchost = `C:\Windows\System32\svchost.exe`
	tests := []struct {
		f       Foreign
		program string
		proto   rule.Proto
		port    int
		want    bool
	}{
		{Foreign{Program: `C:\apps\Spotify.exe`}, `c:\apps\spotify.exe`, rule.UDP, 57621, true},
		{Foreign{Program: `C:\apps\Spotify.exe`, Proto: rule.TCP}, `C:\apps\Spotify.exe`, rule.UDP, 57621, false},
		{Foreign{Program: `C:\apps\Spotify.exe`}, `C:\apps\other.exe`, rule.UDP, 57621, false},
		{Foreign{Proto: rule.TCP, Ports: "80,443"}, `C:\apps\web.exe`, rule.TCP, 443, true},
		{Foreign{Proto: rule.TCP, Ports: "80,443"}, `C:\apps\web.exe`, rule.TCP, 8080, false},
		{Foreign{Program: "System", Proto: rule.TCP, Ports: "445"}, "System", rule.TCP, 445, true},
		{Foreign{Program: svchost, Service: "termservice", Proto: rule.TCP, Ports: "3389"}, svchost, rule.TCP, 3389, true},
		// A rule for one service of a host of services, without a port.
		{Foreign{Program: svchost, Service: "dnscache", Proto: rule.UDP}, svchost, rule.UDP, 5353, false},
		// A rule for everything, and ports that have a name and no number.
		{Foreign{}, `C:\apps\web.exe`, rule.TCP, 80, true},
		{Foreign{Program: svchost, Proto: rule.TCP, Ports: "RPC"}, svchost, rule.TCP, 49670, false},
		// A rule for an app package, or for the apps of a user, such as
		// the one of the Microsoft Store, names neither a program nor a port.
		{Foreign{Package: "S-1-15-2-1-2-3-4-5-6-7"}, `C:\apps\web.exe`, rule.TCP, 80, false},
		{Foreign{Owner: "S-1-5-21-1-2-3-1001"}, `C:\apps\web.exe`, rule.TCP, 80, false},
	}
	for _, tt := range tests {
		if got := tt.f.Admits(tt.program, tt.proto, tt.port); got != tt.want {
			t.Errorf("%+v admits %s %d/%s: %v, want %v", tt.f, tt.program, tt.port, tt.proto, got, tt.want)
		}
	}
	for list, want := range map[string]bool{"22": true, "80,22": true, "20-25": true, "6000-6007, 22": true, "": false, "*": false, "220": false, "23-30": false, "RPC": false} {
		if got := HasPort(list, 22); got != want {
			t.Errorf("HasPort(%q, 22) = %v, want %v", list, got, want)
		}
	}
	fw := NewFake()
	fw.Foreign = []Foreign{{Name: "Spotify Music"}}
	if got, err := NewManager(fw, &MemStore{}).Others(); err != nil || len(got) != 1 || got[0].Name != "Spotify Music" {
		t.Errorf("Others = %+v, %v", got, err)
	}
}
