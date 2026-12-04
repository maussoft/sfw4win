//go:build windows

package monitor

// This test runs on Windows and with Wine:
//
//	GOOS=windows go test -c -o monitor.test.exe ./internal/monitor
//	wine monitor.test.exe -test.run Windows
//
// Wine remembers no names, so there it only shows that asking does no
// harm.

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsNames(t *testing.T) {
	for addr, name := range cachedNames() {
		if addr == "" || name == "" {
			t.Errorf("an empty entry: %q is %q", addr, name)
		}
	}
	var n names
	if got := n.lookup("not an address"); got != "" {
		t.Errorf("a name for nothing: %q", got)
	}
	if got := n.lookup("192.0.2.1"); got != "" {
		t.Errorf("a name for an address that nobody has: %q", got)
	}
}

func TestWindowsCreated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.exe")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if at := created(path); time.Since(at) > time.Minute || time.Since(at) < -time.Minute {
		t.Errorf("a new file was made at %v", at)
	}
	if at := created(filepath.Join(t.TempDir(), "missing.exe")); !at.IsZero() {
		t.Errorf("a file that is not there was made at %v", at)
	}
}
