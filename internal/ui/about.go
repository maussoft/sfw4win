//go:build windows

package ui

// The About window, laid out like the one of the other programs of the
// series: the logo on the left; on the right the name, the version, a
// one-line description, the author's copyright, the licence and a link to
// the project. No buttons: Esc, Enter or the window's close button close it.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/mevdschee/sfw4win/internal/update"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"golang.org/x/sys/windows"
)

func inRect(rc win.RECT, pt win.POINT) bool {
	return pt.X >= rc.Left && pt.X < rc.Right && pt.Y >= rc.Top && pt.Y < rc.Bottom
}

func closeModal(wnd *ui.Modal) { wnd.Hwnd().SendMessage(co.WM_CLOSE, 0, 0) }

func (a *App) showAbout() {
	wnd := newModal(a.wnd, ui.OptsModal().Title("About "+appName).Size(ui.Dpi(460, 190)))
	x, w := 124, 320
	text := func(t string, y, h int) *ui.Static {
		return ui.NewStatic(wnd, ui.OptsStatic().Text(t).Position(ui.Dpi(x, y)).Size(ui.Dpi(w, h)).
			CtrlStyle(co.SS_LEFT|co.SS_NOPREFIX))
	}
	ver := "Version " + a.version
	if !update.IsRelease(a.version) {
		ver = "Development build (" + a.version + ")"
	}
	title := text(appName, 20, 34)
	text(ver, 58, 20)
	text("A simple firewall, on top of the one of Windows.", 86, 20)
	text(fmt.Sprintf("© %d %s", max(time.Now().Year(), 2026), author), 114, 20)
	text("Released under the MIT License.", 136, 20)

	wnd.On().WmCommandAccelMenu(uint16(co.ID_OK), func() { closeModal(wnd) })     // Enter
	wnd.On().WmCommandAccelMenu(uint16(co.ID_CANCEL), func() { closeModal(wnd) }) // Esc

	msg := messageFont()
	normal := createFont(&msg)
	big := msg
	big.Height = big.Height * 2
	big.Weight = 600
	titleFont := createFont(&big)
	iconSize := ui.DpiX(72)
	hInst, _ := a.wnd.Hwnd().HInstance()
	icon, _, _ := procLoadImageW.Call(uintptr(hInst), iconApp, 1, uintptr(iconSize), uintptr(iconSize), 0) // IMAGE_ICON

	wnd.On().WmCreate(func(_ ui.WmCreate) int {
		for _, c := range wnd.Hwnd().EnumChildWindows() {
			c.SendMessage(co.WM_SETFONT, win.WPARAM(normal), 1)
		}
		title.Hwnd().SendMessage(co.WM_SETFONT, win.WPARAM(titleFont), 1)
		return 0
	})
	// The link is painted by the window itself, in the accent colour.
	var linkRect win.RECT
	wnd.On().WmPaint(func() {
		var ps win.PAINTSTRUCT
		hdcW, err := wnd.Hwnd().BeginPaint(&ps)
		if err != nil {
			return
		}
		defer wnd.Hwnd().EndPaint(&ps)
		hdc := uintptr(hdcW)
		if icon != 0 {
			procDrawIconEx.Call(hdc, uintptr(ui.DpiX(26)), uintptr(ui.DpiY(24)), icon, uintptr(iconSize), uintptr(iconSize), 0, 0, 3) // DI_NORMAL
		}
		old, _, _ := procSelectObject.Call(hdc, normal)
		left, top := int32(ui.DpiX(x)), int32(ui.DpiY(158))
		linkRect = win.RECT{Left: left, Top: top, Right: left + textWidth(hdc, repoURL), Bottom: top + int32(ui.DpiY(20))}
		procSetBkMode.Call(hdc, 1)
		procSetTextColor.Call(hdc, uintptr(colors.accent))
		u, _ := syscall.UTF16FromString(repoURL)
		r := linkRect
		procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u[0])), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x0020|0x0800) // DT_SINGLELINE|DT_NOPREFIX
		procSelectObject.Call(hdc, old)
	})
	wnd.On().WmSetCursor(func(p ui.WmSetCursor) bool {
		if p.Hwnd() != wnd.Hwnd() || p.Raw.LParam.LoWord() != 1 { // not our client area
			return wnd.Hwnd().DefWindowProc(co.WM_SETCURSOR, p.Raw.WParam, p.Raw.LParam) != 0
		}
		pt, err := win.GetCursorPos()
		if err == nil {
			wnd.Hwnd().ScreenToClientPt(&pt)
		}
		if err == nil && inRect(linkRect, pt) {
			procSetCursor.Call(loadCursor(idcHand))
		} else {
			procSetCursor.Call(loadCursor(idcArrow))
		}
		return true
	})
	wnd.On().WmLButtonUp(func(p ui.WmMouse) {
		if inRect(linkRect, p.Pos()) {
			openURL(wnd.Hwnd(), repoURL)
		}
	})
	wnd.ShowModal()

	if icon != 0 {
		procDestroyIcon.Call(icon)
	}
	deleteObject(normal)
	deleteObject(titleFont)
}

// installed reports whether this is the copy that the MSI installed, in
// Program Files\sfw4win, and not a portable exe.
func installed() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	for _, name := range []string{"ProgramW6432", "ProgramFiles"} {
		if base := os.Getenv(name); base != "" &&
			strings.EqualFold(filepath.Clean(filepath.Dir(exe)), filepath.Join(base, appName)) {
			return true
		}
	}
	return false
}

// checkForUpdates runs from the menu: it asks GitHub for the latest release
// and offers to install it when it is newer. Nothing is checked
// automatically.
func (a *App) checkForUpdates() {
	if !update.IsRelease(a.version) {
		a.msgBox("This is a development build ("+a.version+"). Updates are only for installed releases.", co.MB_ICONINFORMATION)
		return
	}
	restore := waitCursor()
	r, ok, err := update.Latest(context.Background(), a.version)
	restore()
	switch {
	case err != nil:
		text := "Could not check for updates.\n\n" + err.Error()
		if a.blocking() {
			text += "\n\nOutgoing connections need a rule: look for " + appName + ".exe in the list of blocked programs and allow it."
		}
		a.msgBox(text, co.MB_ICONEXCLAMATION)
		return
	case !ok || !update.Newer(r.Version, a.version):
		a.msgBox(appName+" is up to date. You have the latest version ("+a.version+").", co.MB_ICONINFORMATION)
		return
	case !installed():
		// A portable copy: the MSI would install a second copy next to it.
		ret := a.msgBox(fmt.Sprintf("%s %s is available (you have %s).\n\nThis copy is not installed, so it cannot update itself. Open the download page?",
			appName, r.Version, a.version), co.MB_YESNO|co.MB_ICONINFORMATION)
		if ret == co.ID_YES {
			openURL(a.wnd.Hwnd(), repoURL+"/releases/latest")
		}
		return
	}
	ret := a.msgBox(fmt.Sprintf("%s %s is available (you have %s).\n\nDownload and install it now? %s closes for the installation. The rules keep working; start it again afterwards.",
		appName, r.Version, a.version, appName), co.MB_YESNO|co.MB_ICONINFORMATION)
	if ret != co.ID_YES {
		return
	}
	restore = waitCursor()
	dir, err := updateFolder()
	path := ""
	if err == nil {
		path, err = update.Download(context.Background(), r, dir, nil)
	}
	restore()
	if err == nil {
		// msiexec shows the installer; the MSI replaces the running
		// version, so quit to release sfw4win.exe.
		var system string
		if system, err = windows.GetSystemDirectory(); err == nil {
			err = exec.Command(filepath.Join(system, "msiexec.exe"), "/i", path, "/l*v", filepath.Join(dir, "install.log")).Start()
		}
	}
	if err != nil {
		a.msgBox("Could not install the update.\n\n"+err.Error(), co.MB_ICONEXCLAMATION)
		return
	}
	a.quit()
}

// updateFolder makes a new folder for the installer of an update. sfw4win
// runs as administrator and so does the installer that it starts: the
// folder is in the temporary folder of Windows, where a program without
// those rights cannot change the files of another. The folders of earlier
// updates are removed.
func updateFolder() (string, error) {
	root, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return "", err
	}
	temp := filepath.Join(root, "Temp")
	if old, err := filepath.Glob(filepath.Join(temp, appName+"-update-*")); err == nil {
		for _, dir := range old {
			os.RemoveAll(dir)
		}
	}
	return os.MkdirTemp(temp, appName+"-update-")
}

// openURL opens a web page in the browser of the user. sfw4win runs as
// administrator and the browser should not: Explorer, which does not,
// opens it.
func openURL(owner win.HWND, url string) {
	if !onWine {
		if root, err := windows.GetSystemWindowsDirectory(); err == nil {
			if exec.Command(filepath.Join(root, "explorer.exe"), url).Start() == nil {
				return
			}
		}
	}
	shellOpen(owner, url)
}

var (
	procOpenClipboard    = user32.NewProc("OpenClipboard")
	procEmptyClipboard   = user32.NewProc("EmptyClipboard")
	procSetClipboardData = user32.NewProc("SetClipboardData")
	procCloseClipboard   = user32.NewProc("CloseClipboard")
	procGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	procGlobalLock       = kernel32.NewProc("GlobalLock")
	procGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	procGlobalFree       = kernel32.NewProc("GlobalFree")
)

// copyText puts a text on the clipboard.
func copyText(owner win.HWND, text string) {
	u, err := syscall.UTF16FromString(text)
	if err != nil {
		return
	}
	if r, _, _ := procOpenClipboard.Call(uintptr(owner)); r == 0 {
		return
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()
	mem, _, _ := procGlobalAlloc.Call(0x0002, uintptr(len(u)*2)) // GMEM_MOVEABLE
	if mem == 0 {
		return
	}
	p, _, _ := procGlobalLock.Call(mem)
	if p == 0 {
		procGlobalFree.Call(mem)
		return
	}
	// The memory is of Windows, not of Go (the cast keeps go vet quiet).
	copy(unsafe.Slice(*(**uint16)(unsafe.Pointer(&p)), len(u)), u)
	procGlobalUnlock.Call(mem)
	if r, _, _ := procSetClipboardData.Call(13, mem); r == 0 { // CF_UNICODETEXT
		procGlobalFree.Call(mem)
	}
}
