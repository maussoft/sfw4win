package monitor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestCommandLine(t *testing.T) {
	for _, p := range Snapshot() {
		if p.PID != os.Getpid() {
			continue
		}
		if p.CommandLine == "" && windows.NewLazySystemDLL("ntdll.dll").NewProc("wine_get_version").Find() == nil {
			t.Skip("this Wine does not tell the command line of a program")
		}
		if !strings.Contains(p.CommandLine, filepath.Base(os.Args[0])) {
			t.Errorf("the command line of this program: %q", p.CommandLine)
		}
		if got := commandLineOf(p.PID, p.Started); got != p.CommandLine {
			t.Errorf("by its number: %q, want %q", got, p.CommandLine)
		}
		if got := commandLineOf(p.PID, p.Started.Add(-time.Hour)); got != "" {
			t.Errorf("of an older program with the number: %q", got)
		}
		return
	}
	t.Error("this program is not in the list")
}
