// Command sfw4win is a simple firewall on top of the firewall of Windows:
// the window, with what was blocked and the rules. The commands in the
// style of ufw are another program, sfw4win-cli.
//
// The window needs the rights of an administrator, to change the firewall
// and to read which connections Windows blocked. Without them it starts
// itself again and Windows asks for them. A second sfw4win shows the
// window of the first.
//
// --autostart is how Windows starts it when the user signs in: only the
// icon in the notification area is shown. --demo shows made-up rules and
// blocked connections, for a screenshot, and touches nothing.
//
// It is built with -ldflags -H=windowsgui: a program with a window, which
// Windows gives no console.
package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/maussoft/sfw4win/internal/cli"
	"github.com/maussoft/sfw4win/internal/diag"
	"github.com/maussoft/sfw4win/internal/startup"
	"github.com/maussoft/sfw4win/internal/ui"
	"github.com/maussoft/sfw4win/internal/update"
	"github.com/rodrigocfd/windigo/co"
	wui "github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"golang.org/x/sys/windows"
)

const appName = "sfw4win"

// version is set at build time by release.sh (-ldflags -X main.version=...).
var version = "dev"

func main() {
	args := os.Args[1:]
	opts, ok := windowOptions(args)
	if !ok {
		// A command, as sfw4win took them before it had sfw4win-cli. A
		// program with a window cannot answer in the terminal.
		wui.MsgError(nil, appName, "This is the window of "+appName,
			"The commands are in "+cli.Name+":\n\n"+cli.Name+" "+strings.Join(args, " "))
		os.Exit(2)
	}
	diag.Exit(runWindow(opts, args))
}

// windowOptions reads the arguments of the window. Anything else is a
// command, which is for sfw4win-cli.
func windowOptions(args []string) (ui.Options, bool) {
	var opts ui.Options
	for _, arg := range args {
		switch strings.ToLower(arg) {
		case "gui":
		case startup.Flag, "-autostart", "/autostart":
			opts.Autostart = true
		case "--demo", "-demo", "/demo":
			opts.Demo = true
		default:
			return opts, false
		}
	}
	return opts, true
}

// runWindow shows the window.
func runWindow(opts ui.Options, args []string) int {
	if !opts.Demo {
		if ui.ShowRunning(!opts.Autostart) {
			return 0
		}
		if !windows.GetCurrentProcessToken().IsElevated() {
			if opts.Autostart {
				return 0 // this user is no administrator
			}
			switch err := startElevated(args); {
			case err == nil:
				return 0
			case errors.Is(err, windows.ERROR_CANCELLED):
				return 1 // the user said no to Windows
			default:
				wui.MsgError(nil, appName, "Cannot start as administrator", err.Error())
				return 1
			}
		}
		// Two that start at the same moment: the second waits for the
		// window of the first.
		if _, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr(`Local\`+appName)); errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			for i := 0; i < 20 && !ui.ShowRunning(!opts.Autostart); i++ {
				time.Sleep(250 * time.Millisecond)
			}
			return 0
		}
	}

	runtime.LockOSThread() // the Win32 GUI is single-threaded
	if !opts.Demo {
		diag.Start(appName, version, update.Verify)
	}
	defer func() {
		if r := recover(); r != nil {
			diag.Crash(r, debug.Stack())
			text := fmt.Sprintf("%v\n\n%s", r, debug.Stack())
			fmt.Fprintln(os.Stderr, appName+" crashed:", text) // for who started it with its output in a file
			wui.MsgError(nil, appName, appName+" crashed", text)
			os.Exit(2)
		}
	}()
	// COM is needed for the firewall and the file dialog.
	win.CoInitializeEx(co.COINIT_APARTMENTTHREADED | co.COINIT_DISABLE_OLE1DDE)
	defer win.CoUninitialize()

	return ui.Run(version, opts)
}

// startElevated starts sfw4win again with the rights of an administrator;
// Windows asks the user for them.
func startElevated(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	var params *uint16
	if len(args) > 0 {
		if params, err = windows.UTF16PtrFromString(windows.ComposeCommandLine(args)); err != nil {
			return err
		}
	}
	return windows.ShellExecute(0, verb, file, params, nil, windows.SW_SHOWNORMAL)
}
