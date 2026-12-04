package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// resolveProgram makes the path of a program in a rule complete. The
// firewall of Windows knows a program by its full path only, so "app.exe"
// is looked for where a terminal would find it: in this folder, in the
// folders of PATH and in the list of installed programs of Windows.
func resolveProgram(program string) (string, error) {
	if strings.EqualFold(program, "System") {
		return "System", nil // Windows itself
	}
	if expanded, err := registry.ExpandString(program); err == nil { // %ProgramFiles%\...
		program = expanded
	}
	if filepath.IsAbs(program) {
		// A program that is not there yet can have a rule.
		return filepath.Clean(program), nil
	}
	if strings.ContainsAny(program, `\/`) {
		return filepath.Abs(program)
	}
	if info, err := os.Stat(program); err == nil && !info.IsDir() {
		return filepath.Abs(program)
	}
	if found, err := exec.LookPath(program); err == nil {
		return filepath.Abs(found)
	}
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		k, err := registry.OpenKey(root, `Software\Microsoft\Windows\CurrentVersion\App Paths\`+program, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		path, _, err := k.GetStringValue("")
		k.Close()
		if path = strings.Trim(path, `" `); err == nil && path != "" {
			if expanded, err := registry.ExpandString(path); err == nil {
				path = expanded
			}
			return filepath.Clean(path), nil
		}
	}
	return "", fmt.Errorf("cannot find %s: give the full path of the program", program)
}
