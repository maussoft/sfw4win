//go:build windows

package ui

import (
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/maussoft/sfw4win/internal/config"
	"github.com/maussoft/sfw4win/internal/firewall"
	"github.com/maussoft/sfw4win/internal/listen"
	"github.com/maussoft/sfw4win/internal/monitor"
	"github.com/maussoft/sfw4win/internal/netif"
	"github.com/maussoft/sfw4win/internal/rule"
	"github.com/maussoft/sfw4win/internal/sign"
	"github.com/maussoft/sfw4win/internal/startup"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
)

const (
	appName = "sfw4win"
	repoURL = "https://github.com/maussoft/sfw4win"
	author  = "Maussoft B.V."

	// The class of the window is how a second sfw4win finds the first.
	className     = "sfw4win"
	demoClassName = "sfw4win-demo"
	// showMessage is the message that asks the first to show its window.
	showMessage = "sfw4win.show"

	// The icons, RT_GROUP_ICON in winres/winres.json.
	iconApp     = 1 // a green shield: the program, and "outgoing connections need a rule"
	iconOff     = 2 // a grey shield: outgoing connections are allowed
	iconWaiting = 3 // an amber shield: blocked programs wait for a rule

	wmTray = co.WM_APP + 1 // from the tray icon
	wmRun  = co.WM_APP + 2 // run what post queued

	timerTick = 1 // show what changed and look at the firewall again
	timerTray = 2 // try again to add the tray icon

	tickTime = 1000 // milliseconds

	// Windows tells when something changes its firewall. Where it does
	// not, the firewall is read again after this many ticks, to see what
	// the command line or Windows changed: all of it while the window
	// shows, and only the settings while it is hidden.
	reloadTicks = 5
	glanceTicks = 15

	// The monitor is tried again this long after it failed to start.
	monitorRetry = 30 * time.Second
)

// Options are the command line arguments.
type Options struct {
	// Autostart tells that Windows started the program when the user
	// signed in: only the icon is shown.
	Autostart bool
	// Demo shows made-up rules and blocked connections and touches
	// nothing of the computer.
	Demo bool
}

// App is the program: the window with its tray icon.
type App struct {
	wnd     *ui.Main
	version string
	opts    Options
	cfg     *config.Settings
	cfgDir  string

	mgr     *firewall.Manager
	tracker *monitor.Tracker
	session *monitor.Session // reads the log of Windows; nil while nothing is blocked
	monErr  error            // why it could not start
	monTry  time.Time        // when it was tried last
	seen    monitor.Stats    // what it read, as the window shows it

	// The firewall as it was read last.
	settings firewall.Settings
	rules    []rule.Rule
	trusted  []string // the trusted publishers
	fwErr    error
	stale    bool   // something changed the firewall since
	unwatch  func() // stops Windows telling so

	// What the tab of incoming connections shows next to the rules: the
	// network interfaces, the programs that listen, and the rules of
	// Windows that let connections in and are not of sfw4win.
	ifaces    []netif.Interface
	listeners []listen.Listener
	others    []firewall.Foreign

	// What other goroutines need to reach the window.
	hwnd    atomic.Uintptr
	queueMu sync.Mutex
	queue   []func()

	tray    tray
	view    view
	popups  popups
	showMsg co.WM // asks to show the window

	ticks     int
	dirty     bool // the lists have to be shown again
	autostart int  // 0 not known, 1 off, 2 on
	quitting  bool
}

// Run shows the window and the tray icon. It returns the exit code when
// the user quits. COM has to be started on the thread that calls it.
func Run(version string, opts Options) int {
	a := &App{version: version, opts: opts, tracker: monitor.NewTracker()}
	initTheme()
	if opts.Demo {
		a.cfg = config.Default()
		a.mgr = firewall.NewManager(firewall.NewFake(), &firewall.MemStore{})
		for _, r := range monitor.DemoRules() {
			a.mgr.Add(r)
		}
		a.mgr.SetDefault(rule.Out, rule.Deny)
		for _, name := range monitor.DemoPublishers {
			a.mgr.Trust(name)
		}
	} else {
		a.cfgDir, _ = config.Dir()
		a.cfg, _ = config.Load(a.cfgDir)
		a.mgr = firewall.NewManager(firewall.Open(), firewall.OpenStore())
	}

	class, cmdShow := className, co.SW_SHOWNORMAL
	if opts.Demo {
		class = demoClassName
	}
	if opts.Autostart {
		cmdShow = co.SW_HIDE
	}
	o := ui.OptsMain().
		Title(appName).
		ClassName(class).
		Size(ui.Dpi(980, 720)).
		Style(co.WS_CAPTION | co.WS_SYSMENU | co.WS_CLIPCHILDREN | co.WS_BORDER |
			co.WS_MINIMIZEBOX | co.WS_MAXIMIZEBOX | co.WS_SIZEBOX).
		CmdShow(cmdShow)
	// A build without the resources has no icon; windigo would panic.
	if r, _, _ := procFindResourceW.Call(0, iconApp, 14); r != 0 { // RT_GROUP_ICON
		o.ClassIconId(iconApp)
	}
	a.wnd = ui.NewMain(o)
	a.popups.init(a)
	a.view.build(a)
	a.events()
	return a.wnd.RunAsMain()
}

// ShowRunning looks for an sfw4win that runs already, and with show asks
// it to show its window. It reports whether there is one.
func ShowRunning(show bool) bool {
	h, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(utf16Ptr(className))), 0)
	if h == 0 {
		return false
	}
	if show {
		// The other one runs as administrator and this one may not: it
		// cannot be put in front from here, but it may do so itself.
		var pid uint32
		procGetWindowThreadProcessId.Call(h, uintptr(unsafe.Pointer(&pid)))
		procAllowSetForegroundWindow.Call(uintptr(pid))
		if msg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(utf16Ptr(showMessage)))); msg != 0 {
			procPostMessageW.Call(h, msg, 0, 0)
		}
	}
	return true
}

// post runs a function on the thread of the window, later. It is how the
// goroutine that reads the log reaches the user interface, and the
// firewall: its COM objects belong to that thread.
func (a *App) post(fn func()) {
	a.queueMu.Lock()
	a.queue = append(a.queue, fn)
	a.queueMu.Unlock()
	if h := win.HWND(a.hwnd.Load()); h != 0 {
		h.PostMessage(wmRun, 0, 0)
	}
}

func (a *App) runQueue() {
	for {
		a.queueMu.Lock()
		if len(a.queue) == 0 {
			a.queueMu.Unlock()
			return
		}
		fn := a.queue[0]
		a.queue = a.queue[1:]
		a.queueMu.Unlock()
		fn()
	}
}

func (a *App) events() {
	on := a.wnd.On()
	on.WmCreate(func(_ ui.WmCreate) int {
		h := a.wnd.Hwnd()
		a.hwnd.Store(uintptr(h))
		if a.showMsg != 0 {
			// The sfw4win that asks may run without the rights of an
			// administrator: Windows has to let its message through.
			procChangeWindowMessageFilterEx.Call(uintptr(h), uintptr(a.showMsg), 1, 0) // MSGFLT_ALLOW
		}
		a.view.create()
		a.restorePlacement()
		a.view.layout()
		a.tray.load(h)
		if !a.opts.Demo {
			// From now on Windows tells when the command line of
			// sfw4win, or anything else, changes the firewall.
			a.unwatch, _ = firewall.Watch(func() { a.post(func() { a.stale = true }) })
		}
		a.reload()
		if a.opts.Demo {
			for _, ev := range monitor.DemoEvents(a.tracker.Procs, time.Now()) {
				a.blocked(ev)
			}
			a.show()
		}
		h.SetTimer(timerTick, tickTime)
		a.wnd.UiThread(func() { // after the window is shown
			a.runQueue()
			if !a.opts.Autostart {
				// In front: a program that started itself again as
				// administrator does not always get there by itself.
				a.showWindow()
			}
		})
		return 0
	})
	on.Wm(wmRun, func(ui.Wm) uintptr {
		a.runQueue()
		return 0
	})
	on.Wm(wmTray, func(p ui.Wm) uintptr {
		switch uint32(p.LParam) & 0xffff {
		case wmLButtonUp:
			a.showWindow()
		case ninBalloonClick:
			a.showWindow()
		case wmRButtonUp, wmContextMenu:
			pt, _ := win.GetCursorPos()
			a.menu(pt, true)
		}
		return 0
	})
	// Another sfw4win was started: show the window.
	if msg, err := win.RegisterWindowMessage(showMessage); err == nil && !a.opts.Demo {
		a.showMsg = msg
		on.Wm(msg, func(ui.Wm) uintptr {
			a.showWindow()
			return 0
		})
	}
	// Explorer started again, and its taskbar lost the icons.
	if created, err := win.RegisterWindowMessage("TaskbarCreated"); err == nil {
		on.Wm(created, func(ui.Wm) uintptr {
			a.tray.added = false
			a.showTray()
			return 0
		})
	}
	on.WmTimer(timerTick, a.tick)
	on.WmTimer(timerTray, func() {
		a.wnd.Hwnd().KillTimer(timerTray)
		a.showTray()
	})

	// The close button hides the window: the icon stays.
	on.WmClose(func() {
		if a.opts.Demo || !a.tray.added {
			a.quit()
			return
		}
		a.wnd.Hwnd().ShowWindow(co.SW_HIDE)
		if !a.cfg.TrayHint {
			a.cfg.TrayHint = true
			a.saveSettings()
			a.tray.balloon(appName+" keeps running", "Its icon, a shield, is in the notification area. Quit is in the menu of the icon.")
		}
	})
	on.Wm(co.WM_QUERYENDSESSION, func(ui.Wm) uintptr { return 1 })
	on.Wm(co.WM_ENDSESSION, func(p ui.Wm) uintptr {
		if p.WParam != 0 {
			// The session ends, or an installer asks the program to
			// close so that it can replace it.
			a.quit()
		}
		return 0
	})
	on.WmSize(func(p ui.WmSize) {
		if p.Request() != co.SIZE_REQ_MINIMIZED {
			a.view.layout()
		}
	})
	on.WmGetMinMaxInfo(func(p ui.WmGetMinMaxInfo) {
		p.Info().PtMinTrackSize = win.POINT{X: int32(ui.DpiX(760)), Y: int32(ui.DpiY(640))}
	})
	on.WmEraseBkgnd(func(p ui.WmEraseBkgnd) int {
		a.view.erase(uintptr(p.Hdc()))
		return 1
	})
	on.WmCtlColorStatic(func(p ui.WmCtlColor) win.HBRUSH { return a.view.looks.brush(p, &colors) })
	on.WmCtlColorBtn(func(p ui.WmCtlColor) win.HBRUSH { return a.view.looks.brush(p, &colors) })
	for _, msg := range []co.WM{wmSettingChange, co.WM_SYSCOLORCHANGE, co.WM_THEMECHANGED} {
		on.Wm(msg, func(p ui.Wm) uintptr {
			if loadTheme() {
				a.view.themed()
				a.popups.themed()
			}
			return a.wnd.Hwnd().DefWindowProc(p.Msg, p.WParam, p.LParam)
		})
	}
	// Enter and Esc as the dialog manager sends them. Enter in a list
	// does what a double click does; Esc does nothing.
	on.WmCommandAccelMenu(uint16(co.ID_OK), a.view.enter)
	on.WmCommandAccelMenu(uint16(co.ID_CANCEL), func() {})

	on.WmDestroy(func() {
		h := a.wnd.Hwnd()
		h.KillTimer(timerTick)
		if a.unwatch != nil {
			a.unwatch()
			a.unwatch = nil
		}
		if a.session != nil {
			a.session.Stop() // Windows no longer has to log for sfw4win
			a.session = nil
		}
		a.popups.closeAll()
		a.tray.remove()
		a.view.destroy()
		a.hwnd.Store(0)
	})
	a.view.events()
}

// quit ends the program. The rules stay in the firewall of Windows.
func (a *App) quit() {
	if a.quitting {
		return
	}
	a.quitting = true
	a.savePlacement()
	a.saveSettings()
	a.wnd.Hwnd().DestroyWindow()
}

// showWindow shows the window and puts it in front.
func (a *App) showWindow() {
	h := a.wnd.Hwnd()
	if h.IsIconic() {
		h.ShowWindow(co.SW_RESTORE)
	} else if !h.IsWindowVisible() {
		h.ShowWindow(co.SW_SHOW)
		a.reload()
	}
	h.SetForegroundWindow()
}

// visible reports whether the user can see the window.
func (a *App) visible() bool {
	h := a.wnd.Hwnd()
	return h.IsWindowVisible() && !h.IsIconic()
}

func (a *App) saveSettings() {
	if a.opts.Demo {
		return
	}
	if err := a.cfg.Save(a.cfgDir); err != nil && !a.quitting {
		a.msgBox("Could not save the settings.\n\n"+err.Error(), co.MB_ICONEXCLAMATION)
	}
}

// restorePlacement puts the window where it was last time, when that is
// still on a screen.
func (a *App) restorePlacement() {
	c := a.cfg
	if c.WindowW < 200 || c.WindowH < 150 {
		return
	}
	rc := win.RECT{Left: int32(c.WindowX), Top: int32(c.WindowY), Right: int32(c.WindowX + c.WindowW), Bottom: int32(c.WindowY + c.WindowH)}
	if win.MonitorFromRect(&rc, co.MONITOR_DEFAULTTONULL) == 0 {
		return
	}
	a.wnd.Hwnd().SetWindowPos(0, win.POINT{X: rc.Left, Y: rc.Top},
		win.SIZE{Cx: rc.Right - rc.Left, Cy: rc.Bottom - rc.Top}, co.SWP_NOZORDER|co.SWP_NOACTIVATE)
}

func (a *App) savePlacement() {
	wp, err := a.wnd.Hwnd().GetWindowPlacement()
	if err != nil {
		return
	}
	if rc := wp.RcNormalPosition; rc.Right-rc.Left >= 200 && rc.Bottom-rc.Top >= 150 {
		a.cfg.WindowX, a.cfg.WindowY = int(rc.Left), int(rc.Top)
		a.cfg.WindowW, a.cfg.WindowH = int(rc.Right-rc.Left), int(rc.Bottom-rc.Top)
	}
}

// msgBox shows a message box and returns the button that closed it.
func (a *App) msgBox(text string, flags co.MB) co.ID {
	ret, _ := a.wnd.Hwnd().MessageBox(text, appName, flags|co.MB_SETFOREGROUND)
	return ret
}

// failed tells that a change of the firewall did not work.
func (a *App) failed(what string, err error) {
	text := what + "\n\n" + err.Error()
	if firewall.IsAccessDenied(err) {
		text = what + "\n\n" + appName + " needs the rights of an administrator for this. Quit it and start it again."
	}
	a.msgBox(text, co.MB_ICONEXCLAMATION)
}

// --- the firewall ---

// read reads the settings and the rules of the firewall.
func (a *App) read() {
	a.stale = false
	s, err := a.mgr.Settings()
	if err == nil {
		var rules []rule.Rule
		if rules, err = a.mgr.Rules(); err == nil {
			a.settings, a.rules = s, rules
			a.trusted, _ = a.mgr.Publishers()
		}
	}
	a.fwErr = err
}

// blocking reports whether a kind of network blocks outgoing connections
// that have no rule: then there is something to watch.
func (a *App) blocking() bool {
	if a.fwErr != nil {
		return false
	}
	for _, p := range a.settings.Profiles {
		if p.Enabled && p.Out == rule.Deny {
			return true
		}
	}
	return false
}

// reload reads the firewall and shows it.
func (a *App) reload() {
	a.read()
	// What the rules now decide leaves the list of blocked programs. A
	// program on it whose publisher is now trusted gets its rule.
	if a.fwErr == nil {
		if add := a.tracker.Apply(a.rules, a.trusted); len(add) > 0 {
			for _, r := range add {
				a.mgr.Add(r)
			}
			a.read()
		}
	}
	a.watch()
	if a.view.tab == tabIncoming {
		a.look(true)
	}
	a.show()
}

// look reads what the tab of incoming connections shows next to the
// rules: the network interfaces and the programs that listen. With all
// it reads the rules of Windows that are not of sfw4win too, which tell
// whether something else lets connections in to a program. That takes a
// moment, so it is not done every time.
func (a *App) look(all bool) {
	if a.opts.Demo {
		a.ifaces, a.listeners = netif.Demo(), listen.Group(listen.Demo())
		return
	}
	a.ifaces, _ = netif.List()
	sockets, _ := listen.List()
	a.listeners = listen.Group(sockets)
	if all && a.fwErr == nil {
		if others, err := a.mgr.Others(); err == nil {
			a.others = others
		}
	}
}

// watch starts reading the log of Windows when outgoing connections are
// blocked, and stops when they are not: Windows only has to write the log
// while somebody reads it.
func (a *App) watch() {
	want := a.blocking()
	if !want {
		a.tracker.Clear() // nothing is blocked for want of a rule
	}
	if a.opts.Demo {
		return
	}
	switch {
	case want && a.session == nil:
		if time.Since(a.monTry) < monitorRetry {
			return
		}
		a.monTry = time.Now()
		a.session, a.monErr = monitor.Start(a.tracker, a.mgr.Store(), func(ev *monitor.Blocked) {
			a.post(func() { a.blocked(ev) })
		})
	case want:
		// Somebody else may have switched the logging off.
		a.monErr = a.session.Keep()
	case a.session != nil:
		a.session.Stop()
		a.session, a.monErr, a.monTry = nil, nil, time.Time{}
	default:
		a.monErr = nil
	}
}

// blocked takes a blocked connection from the log.
func (a *App) blocked(ev *monitor.Blocked) {
	if a.stale {
		a.read() // the command line may have changed the rules
	}
	out, e, r := a.tracker.Blocked(ev, a.rules, a.trusted)
	if out == monitor.Allow {
		// Signed by a trusted publisher: it gets its rule without a
		// question. The next tick reads the firewall again.
		if _, err := a.mgr.Add(r); err == nil {
			a.rules = append(a.rules, r)
			a.stale, a.dirty = true, true
			return
		}
		// The rule could not be added: then it is for the user after all.
		out, e, _ = a.tracker.Blocked(ev, a.rules, nil)
	}
	switch out {
	case monitor.New:
		a.dirty = true
		a.popups.want(e)
		a.showTray()
	case monitor.Seen:
		// It tries again: the pop-up that Later hid is back.
		a.dirty = true
		a.popups.want(e)
	}
}

// tick runs every second.
func (a *App) tick() {
	a.ticks++
	if a.ticks%reloadTicks == 0 && !a.stale && a.fwErr == nil {
		// The command line can change the trusted publishers, and that
		// is not something that Windows tells.
		if names, err := a.mgr.Publishers(); err == nil && !slices.Equal(names, a.trusted) {
			a.stale = true
		}
	}
	if a.session != nil && a.tracker.Len() == 0 {
		// The empty list tells what the log of Windows gave so far.
		if seen := a.session.Stats(); seen != a.seen {
			a.seen, a.dirty = seen, true
		}
	}
	visible, watched := a.visible(), a.unwatch != nil
	if visible && a.view.tab == tabIncoming && a.ticks%reloadTicks == 0 {
		// Programs start and stop listening, and networks come and go.
		a.look(false)
		a.dirty = true
	}
	switch {
	case a.stale:
		a.reload()
	case a.fwErr != nil && a.ticks%reloadTicks == 0:
		a.reload() // the firewall could not be read: try again
	case !watched && visible && a.ticks%reloadTicks == 0:
		a.reload()
	case !watched && !visible && a.ticks%glanceTicks == 0:
		// Only the settings: reading every rule of Windows takes long.
		if s, err := a.mgr.Settings(); err != nil || s != a.settings || a.fwErr != nil {
			a.reload()
		} else {
			a.watch()
		}
	case a.ticks%glanceTicks == 0:
		a.watch() // keeps the log of Windows going
		if visible {
			a.show()
		}
	case a.dirty && visible:
		a.show()
	}
}

// show shows the firewall and the blocked programs in the window and in
// the tray icon.
func (a *App) show() {
	a.dirty = false
	if a.hwnd.Load() == 0 {
		return
	}
	a.view.show()
	a.popups.sync()
	a.showTray()
}

func (a *App) showTray() {
	h := win.HWND(a.hwnd.Load())
	if h == 0 {
		return
	}
	state, waiting := trayOff, a.tracker.Len()
	switch {
	case a.blocking() && waiting > 0:
		state = trayWaiting
	case a.blocking():
		state = trayOn
	}
	if !a.tray.show(state, trayTip(a.blocking(), waiting)) {
		h.SetTimer(timerTray, 2000) // the taskbar is not there yet
	}
}

// --- what the user does ---

// setBlocking switches "block outgoing connections without a rule" on or
// off.
func (a *App) setBlocking(on bool) {
	action := rule.Allow
	if on {
		action = rule.Deny
		text := "From now on a program can only connect out when a rule allows it.\n\n" +
			"A program without a rule is blocked. It then waits in the list and in a pop-up, where you allow or block it. Its first connection fails."
		if a.mgr.TrustsWindows() {
			text += "\n\nThe programs of Windows itself get their rule without a question, because \"" + firewall.WindowsPublisher +
				"\" is a trusted publisher. Tools such as PowerShell are the exception: they always ask."
		}
		installed := installed() && !a.opts.Demo
		if installed && !a.startsAtSignIn() {
			text += "\n\n" + appName + " will start when you sign in, to show what is blocked. You can switch that off in the menu."
		}
		if a.msgBox(text, co.MB_OKCANCEL|co.MB_ICONINFORMATION) != co.ID_OK {
			a.show()
			return
		}
		if installed && !a.startsAtSignIn() {
			a.setAutostart(true)
		}
		if !a.settings.Enabled() {
			if err := a.mgr.SetEnabled(true); err != nil {
				a.failed("Could not switch the firewall of Windows on.", err)
			}
		}
	}
	if err := a.mgr.SetDefault(rule.Out, action); err != nil {
		a.failed("Could not change the firewall of Windows.", err)
	}
	a.monTry = time.Time{}
	a.reload()
}

// addRule adds a rule, or changes the one that is about the same.
func (a *App) addRule(r rule.Rule) {
	if _, err := a.mgr.Add(r); err != nil {
		a.failed("Could not add the rule.", err)
	}
	a.reload()
}

// addProgram allows the outgoing connections of a program that the user
// picked. A program with a valid signature is allowed through its
// publisher, which becomes trusted: see monitor.Picked.
func (a *App) addProgram(path string) {
	restore := waitCursor() // checking the signature reads the whole file
	r, publisher := monitor.Picked(path, sign.Publisher(path))
	restore()
	if publisher != "" {
		if _, err := a.mgr.Trust(publisher); err != nil {
			a.failed("Could not trust the publisher.", err)
			a.reload()
			return
		}
	}
	// With a publisher the program gets the rule of a program of that
	// publisher now, and not when it is first blocked.
	a.addRule(r)
}

// setEnabled switches the firewall of Windows on or off.
func (a *App) setEnabled(on bool) {
	if !on {
		text := "Switch the firewall of Windows off?\n\n" +
			"Nothing is blocked then: every program can connect out, and everything can connect to the programs that listen."
		if a.msgBox(text, co.MB_OKCANCEL|co.MB_ICONEXCLAMATION|co.MB_DEFBUTTON2) != co.ID_OK {
			a.show()
			return
		}
	}
	if err := a.mgr.SetEnabled(on); err != nil {
		a.failed("Could not change the firewall of Windows.", err)
	}
	a.monTry = time.Time{}
	a.reload()
}

// setIncoming sets what happens to an incoming connection without a rule.
func (a *App) setIncoming(action rule.Action) {
	if action == a.settings.Default(rule.In) && !a.settings.Mixed() {
		return
	}
	if action == rule.Allow {
		text := "Let incoming connections in, unless a rule denies them?\n\n" +
			"Every program that listens can then be reached from the networks that this computer is in."
		if a.msgBox(text, co.MB_OKCANCEL|co.MB_ICONEXCLAMATION|co.MB_DEFBUTTON2) != co.ID_OK {
			a.show()
			return
		}
	}
	if err := a.mgr.SetDefault(rule.In, action); err != nil {
		a.failed("Could not change the firewall of Windows.", err)
	}
	a.reload()
}

// interfaces are the network interfaces as they are now, for the form of
// a rule.
func (a *App) interfaces() []netif.Interface {
	if a.opts.Demo {
		a.ifaces = netif.Demo()
	} else if list, err := netif.List(); err == nil {
		a.ifaces = list
	}
	return a.ifaces
}

// addIncoming asks for an incoming rule and adds it.
func (a *App) addIncoming() {
	if r, ok := ruleDialog(a.wnd, "Add incoming rule", "&Add", ruleForm{tab: formSimple, proto: rule.TCP}, a.interfaces()); ok {
		a.addRule(r)
	}
}

// listenerRule asks for an incoming rule for a program that listens,
// with the program and its port filled in, that allows or blocks.
func (a *App) listenerRule(l listen.Listener, block bool) {
	f := ruleForm{tab: formAdvanced, deny: block, ports: itoa(l.Port), proto: l.Proto}
	if strings.Contains(l.Program, `\`) {
		f.program = l.Program
	}
	if r, ok := ruleDialog(a.wnd, "Add incoming rule", "&Add", f, a.interfaces()); ok {
		a.addRule(r)
	}
}

// editRule shows the form of an incoming rule and puts what comes out of
// it in the place of the rule.
func (a *App) editRule(old rule.Rule) {
	r, ok := ruleDialog(a.wnd, "Edit incoming rule", "&Save", formFor(old), a.interfaces())
	if !ok || (r.Equal(old) && !old.Disabled) {
		return
	}
	if !r.SameTarget(old) {
		// About other connections: the old rule has to go first.
		if _, err := a.mgr.Delete(old); err != nil {
			a.failed("Could not change the rule.", err)
			a.reload()
			return
		}
	}
	a.addRule(r)
}

// choose makes the choice of the user for a program that waits: a rule
// that allows or blocks it. Allowing a program whose publisher can be
// trusted trusts the publisher, and with it every program that it
// signed, unless only the program is to be allowed. It returns what was
// chosen, for taking it back.
func (a *App) choose(e monitor.Entry, action rule.Action, programOnly bool) (choice, bool) {
	c := choice{entry: e, action: action}
	if action == rule.Allow && e.CanTrust() && !programOnly {
		added, err := a.mgr.Trust(e.Publisher)
		if err != nil {
			a.failed("Could not trust the publisher.", err)
			a.reload()
			return c, false
		}
		// Reading the firewall again gives the program its rule.
		c.publisher, c.wasTrusted = e.Publisher, !added
	} else if _, err := a.mgr.Add(rule.ForProgram(action, e.Program)); err != nil {
		a.failed("Could not add the rule.", err)
		a.reload()
		return c, false
	}
	a.reload()
	return c, true
}

// undo takes a choice back: the program has no rule again, and waits.
func (a *App) undo(c choice) {
	var err error
	switch {
	case c.publisher != "" && !c.wasTrusted:
		_, err = a.mgr.Untrust(c.publisher) // with the rules of its programs
	case c.publisher != "":
		_, err = a.mgr.Delete(monitor.Derived(c.entry.Program, c.publisher))
	default:
		_, err = a.mgr.Delete(rule.ForProgram(c.action, c.entry.Program))
	}
	if err != nil {
		a.failed("Could not take it back.", err)
	}
	a.tracker.Restore(c.entry)
	a.reload()
}

// later takes a program that waits off the list without a rule. It stays
// blocked, and is back when it tries again.
func (a *App) later(e monitor.Entry) {
	a.tracker.Later(e)
	a.popups.forget(e.Key())
	a.show()
}

// untrust takes a publisher out, with the rules that were added for it.
func (a *App) untrust(name string) {
	added := 0
	for _, r := range a.rules {
		if r.SignedBy == name {
			added++
		}
	}
	text := "No longer trust \"" + name + "\"?"
	switch {
	case added == 1:
		text += "\n\nThe rule that was added for its program is removed too."
	case added > 1:
		text += "\n\nThe " + itoa(added) + " rules that were added for its programs are removed too."
	}
	if name == firewall.WindowsPublisher {
		text += "\n\nThe programs of Windows itself then need a rule each, as other programs do."
	}
	if a.msgBox(text, co.MB_OKCANCEL|co.MB_ICONQUESTION) != co.ID_OK {
		return
	}
	if _, err := a.mgr.Untrust(name); err != nil {
		a.failed("Could not remove the publisher.", err)
	}
	a.reload()
}

func (a *App) removeRule(r rule.Rule) {
	if _, err := a.mgr.Delete(r); err != nil {
		a.failed("Could not remove the rule.", err)
	}
	a.reload()
}

// startsAtSignIn reports whether Windows starts sfw4win when a user signs
// in. Asking Windows takes a moment, so the answer is kept.
func (a *App) startsAtSignIn() bool {
	if a.autostart == 0 {
		a.autostart = 1
		if !a.opts.Demo && startup.Enabled() {
			a.autostart = 2
		}
	}
	return a.autostart == 2
}

func (a *App) setAutostart(on bool) {
	if a.opts.Demo {
		a.autostart = 1 + int(boolArg(on))
		return
	}
	var err error
	if on {
		var exe string
		if exe, err = os.Executable(); err == nil {
			err = startup.Enable(exe)
		}
	} else {
		err = startup.Disable()
	}
	if err != nil {
		a.failed("Could not change the start of "+appName+" in Windows.", err)
		a.autostart = 0
		return
	}
	a.autostart = 1 + int(boolArg(on))
}

// Menu commands.
const (
	cmdOpen uint16 = 100 + iota
	cmdBlocking
	cmdNotify
	cmdAutostart
	cmdUpdate
	cmdAbout
	cmdQuit
)

// menu shows the menu of the tray icon, which is also behind the button
// "More..." of the window.
func (a *App) menu(pos win.POINT, fromTray bool) {
	var items []menuItem
	if fromTray {
		items = append(items, menuItem{id: cmdOpen, text: "&Open " + appName, enabled: true, bold: true}, menuItem{})
	}
	items = append(items,
		menuItem{id: cmdBlocking, text: "&Block outgoing connections without a rule", enabled: a.fwErr == nil, checked: a.view.blockingChecked()},
		menuItem{id: cmdNotify, text: "Show a &pop-up when a program is blocked", enabled: true, checked: a.cfg.Notify},
		menuItem{id: cmdAutostart, text: "&Start when I sign in", enabled: true, checked: a.startsAtSignIn()},
		menuItem{},
		menuItem{id: cmdUpdate, text: "Check for &updates...", enabled: true},
		menuItem{id: cmdAbout, text: "&About " + appName, enabled: true},
		menuItem{},
		menuItem{id: cmdQuit, text: "&Quit", enabled: true},
	)
	switch popupMenu(a.wnd.Hwnd(), items, pos, !fromTray) {
	case cmdOpen:
		a.showWindow()
	case cmdBlocking:
		a.showWindow() // the question belongs to a window
		a.setBlocking(!a.view.blockingChecked())
	case cmdNotify:
		a.cfg.Notify = !a.cfg.Notify
		a.saveSettings()
		a.show()
	case cmdAutostart:
		a.toggleAutostart()
	case cmdUpdate:
		a.showWindow()
		a.checkForUpdates()
	case cmdAbout:
		a.showWindow()
		a.showAbout()
	case cmdQuit:
		a.quit()
	}
}

func (a *App) toggleAutostart() {
	on := !a.startsAtSignIn()
	if on && !installed() && !a.opts.Demo {
		a.showWindow()
		exe, _ := os.Executable()
		text := "Windows will start this copy of " + appName + " with the rights of an administrator when you sign in:\n\n" + exe +
			"\n\nKeep it in a folder that only administrators can change, such as Program Files. Somebody who can replace the file would get those rights."
		if a.msgBox(text, co.MB_OKCANCEL|co.MB_ICONEXCLAMATION) != co.ID_OK {
			return
		}
	}
	a.setAutostart(on)
}
