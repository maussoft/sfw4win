//go:build windows

package startup

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// schtasks runs the command of Windows that manages the tasks, without
// showing its console window.
func schtasks(args ...string) error {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	cmd := exec.Command(filepath.Join(dir, "schtasks.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if text := strings.TrimSpace(string(out)); text != "" {
			return fmt.Errorf("%s", text)
		}
		return err
	}
	return nil
}

// Enabled reports whether the task is there.
func Enabled() bool { return schtasks("/Query", "/TN", TaskName) == nil }

// Enable makes the task for a program. It needs an administrator.
func Enable(exe string) error {
	// In the temporary folder of Windows and not in the one of the user:
	// a file there cannot be changed by a program without the rights of
	// an administrator before schtasks reads it.
	root, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Join(root, "Temp"), "sfw4win-task-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	// schtasks reads UTF-16 with a byte order mark.
	units := utf16.Encode([]rune("\ufeff" + TaskXML(exe)))
	data := make([]byte, 0, 2*len(units))
	for _, u := range units {
		data = append(data, byte(u), byte(u>>8))
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return schtasks("/Create", "/TN", TaskName, "/XML", f.Name(), "/F")
}

// Disable removes the task. Without a task it does nothing.
func Disable() error {
	if !Enabled() {
		return nil
	}
	return schtasks("/Delete", "/TN", TaskName, "/F")
}
