package sign

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLookup(t *testing.T) {
	file := filepath.Join(t.TempDir(), "app.exe")
	if err := os.WriteFile(file, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	calls, name := 0, "Example  Corp\r\n"
	verify := func(string) (string, error) { calls++; return name, nil }
	if got := lookup(file, verify); got != "Example Corp" {
		t.Errorf("publisher %q", got)
	}
	if got := lookup(file, verify); got != "Example Corp" || calls != 1 {
		t.Errorf("again: %q after %d checks, want 1", got, calls)
	}
	// Another file at the same place is checked again.
	name = "Other Corp"
	if err := os.WriteFile(file, []byte("three"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := lookup(file, verify); got != "Other Corp" || calls != 2 {
		t.Errorf("after a change: %q after %d checks, want 2", got, calls)
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(file, later, later); err != nil {
		t.Fatal(err)
	}
	if lookup(file, verify); calls != 3 {
		t.Errorf("after a new time: %d checks, want 3", calls)
	}
	// No signature, no file and no file at all.
	bad := filepath.Join(t.TempDir(), "bad.exe")
	os.WriteFile(bad, []byte("x"), 0o644)
	if got := lookup(bad, func(string) (string, error) { return "Liar", errors.New("bad digest") }); got != "" {
		t.Errorf("a bad signature gives %q", got)
	}
	// A name without a folder is not looked for, also when it is there.
	t.Chdir(filepath.Dir(file))
	for _, path := range []string{filepath.Join(t.TempDir(), "gone.exe"), "System", "app.exe", "", t.TempDir()} {
		if got := lookup(path, verify); got != "" {
			t.Errorf("%q gives %q", path, got)
		}
	}
	if got := clean(string(make([]rune, 500))); got != "" {
		t.Errorf("clean: %q", got)
	}
}
