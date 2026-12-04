// Command sfw4win-cli is the command line of sfw4win, a simple firewall on
// top of the firewall of Windows. It works like ufw:
//
//	sfw4win-cli status
//	sfw4win-cli allow 22/tcp     see "sfw4win-cli help"
//
// The window is another program, sfw4win. The commands change the firewall
// of Windows, so they need a terminal that was started as administrator.
package main

import (
	"os"
	"runtime"

	"github.com/mevdschee/sfw4win/internal/cli"
	"github.com/mevdschee/sfw4win/internal/firewall"
	"github.com/mevdschee/sfw4win/internal/monitor"
	"github.com/mevdschee/sfw4win/internal/startup"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/win"
)

// version is set at build time by release.sh (-ldflags -X main.version=...).
var version = "dev"

func main() {
	runtime.LockOSThread() // the firewall is reached through COM
	win.CoInitializeEx(co.COINIT_APARTMENTTHREADED | co.COINIT_DISABLE_OLE1DDE)

	store := firewall.OpenStore()
	code := cli.Run(cli.Env{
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
	}, os.Args[1:])
	win.CoUninitialize()
	os.Exit(code)
}
