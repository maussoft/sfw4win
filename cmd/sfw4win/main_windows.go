// Command sfw4win is a simple firewall on top of the firewall of Windows.
//
//	sfw4win                  the window: what was blocked, and the rules
//	sfw4win allow 22/tcp     a command in the style of ufw, see "sfw4win help"
//
// The window needs the rights of an administrator, to change the firewall
// and to read which connections Windows blocked. Without them it starts
// itself again and Windows asks for them. A second sfw4win shows the
// window of the first.
//
// --autostart is how Windows starts it when the user signs in: only the
// icon in the notification area is shown. --demo shows made-up rules and
// blocked connections, for a screenshot, and touches nothing.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/mevdschee/sfw4win/internal/cli"
	"github.com/mevdschee/sfw4win/internal/firewall"
	"github.com/mevdschee/sfw4win/internal/monitor"
	"github.com/mevdschee/sfw4win/internal/startup"
	"github.com/mevdschee/sfw4win/internal/ui"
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
	if opts, ok := windowOptions(args); ok {
		os.Exit(runWindow(opts, args))
	}
	os.Exit(runCommand(args))
}

// windowOptions reads the arguments of the window. Anything else is a
// command.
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

// runCommand runs a command of the command line.
func runCommand(args []string) int {
	runtime.LockOSThread() // the firewall is reached through COM
	win.CoInitializeEx(co.COINIT_APARTMENTTHREADED | co.COINIT_DISABLE_OLE1DDE)
	defer win.CoUninitialize()

	store := firewall.OpenStore()
	return cli.Run(cli.Env{
		Out:     os.Stdout,
		Err:     os.Stderr,
		In:      os.Stdin,
		Manager: firewall.NewManager(firewall.Open(), store),
		Version: version,
		Resolve: resolveProgram,
		RestoreAudit: func() error {
			return monitor.RestoreAudit(monitor.OpenAuditor(), store)
		},
		RemoveAutostart: startup.Disable,
	}, args)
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
		if leaveShell(args) {
			return 0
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
	leaveConsole()

	runtime.LockOSThread() // the Win32 GUI is single-threaded
	defer func() {
		if r := recover(); r != nil {
			wui.MsgError(nil, appName, appName+" crashed", fmt.Sprintf("%v\n\n%s", r, debug.Stack()))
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
	// Hidden: that is for the console that Windows before 11 24H2 gives
	// the new program. The window shows itself.
	return windows.ShellExecute(0, verb, file, params, nil, windows.SW_HIDE)
}

var (
	kernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procGetConsoleWindow      = kernel32.NewProc("GetConsoleWindow")
	procGetConsoleProcessList = kernel32.NewProc("GetConsoleProcessList")
	procFreeConsole           = kernel32.NewProc("FreeConsole")
)

// sfw4win is a console program, so that its commands work in a terminal
// like any other. Its manifest tells Windows 11 24H2 and later not to make
// a console when it is started without one, for the window. An older
// Windows makes one anyway.

// consoleUsers counts the programs in the console of this one: 0 without
// a console, 1 when it has one of its own, more in the terminal of a shell.
func consoleUsers() int {
	if h, _, _ := procGetConsoleWindow.Call(); h == 0 {
		return 0
	}
	var pids [8]uint32
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	return int(n)
}

// leaveShell starts sfw4win again without a console when it was started
// from a shell, which would otherwise wait until the window closes. It
// reports whether it did.
func leaveShell(args []string) bool {
	if consoleUsers() < 2 {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
	return cmd.Start() == nil
}

// leaveConsole closes the console that an older Windows made for the
// window.
func leaveConsole() {
	if consoleUsers() == 1 {
		procFreeConsole.Call()
	}
}
