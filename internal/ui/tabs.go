//go:build windows

package ui

import (
	"syscall"
	"unsafe"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
)

// tabStrip is a row of tabs: the tab control of Windows, of which only
// the tabs and the line under them show. The page under the tabs is of
// the window that has them: it draws the page and puts the controls of
// the chosen tab on it. In light mode Windows draws the tabs. It has no
// dark tabs, so in dark mode they are drawn here.
type tabStrip struct {
	hwnd   win.HWND
	labels []string
	font   uintptr
	height int // of what shows: the tabs and the line under them
}

const (
	tcsHotTrack = 0x0040 // TCS_HOTTRACK: a tab under the mouse lights up
	tcifText    = 0x0001
)

// tcItem is TCITEMW.
type tcItem struct {
	mask      uint32
	state     uint32
	stateMask uint32
	text      *uint16
	textMax   int32
	image     int32
	lParam    uintptr
}

var (
	tabStrips     = map[win.HWND]*tabStrip{}
	tabSubclassCb = syscall.NewCallback(tabSubclassProc)
)

// create makes the tabs in a window. The window hears of another tab
// with TCN_SELCHANGE from the control with this id.
func (t *tabStrip) create(parent win.HWND, id uint16, font uintptr, selected int, labels ...string) {
	hInst, _ := parent.HInstance()
	h, err := win.CreateWindowEx(0, win.ClassNameStr("SysTabControl32"), "",
		co.WS_CHILD|co.WS_VISIBLE|co.WS_TABSTOP|co.WS_CLIPSIBLINGS|co.WS(tcsHotTrack),
		win.POINT{}, win.SIZE{Cx: 200, Cy: 60}, parent, win.HMENU(id), hInst, 0)
	if err != nil {
		return
	}
	t.hwnd, t.labels, t.font = h, labels, font
	h.SendMessage(co.WM_SETFONT, win.WPARAM(font), 1)
	// Wider than Windows makes them: there are few.
	h.SendMessage(co.TCM_SETPADDING, 0, win.LPARAM(ui.DpiX(12)|ui.DpiY(4)<<16))
	for i, label := range labels {
		item := tcItem{mask: tcifText, text: utf16Ptr(label)}
		h.SendMessage(co.TCM_INSERTITEM, win.WPARAM(i), win.LPARAM(unsafe.Pointer(&item)))
	}
	h.SendMessage(co.TCM_SETCURSEL, win.WPARAM(selected), 0)
	tabStrips[h] = t
	procSetWindowSubclass.Call(uintptr(h), tabSubclassCb, 0x5346, 0) // id "SF"
	// Under the other controls: the Tab key gets to it last, as in the
	// windows of Windows that have tabs.
	h.SetWindowPos(win.HWND(1), win.POINT{}, win.SIZE{}, co.SWP_NOMOVE|co.SWP_NOSIZE|co.SWP_NOACTIVATE) // HWND_BOTTOM
}

func (t *tabStrip) itemRect(i int) win.RECT {
	var rc win.RECT
	t.hwnd.SendMessage(co.TCM_GETITEMRECT, win.WPARAM(i), win.LPARAM(unsafe.Pointer(&rc)))
	return rc
}

// place puts the tabs in their window and tells how high they are. The
// control is higher than that: of the frame that it draws under its tabs
// only the line at the top shows, and the chosen tab is open to it.
func (t *tabStrip) place(x, y, w int) int {
	if t.hwnd == 0 {
		return 0
	}
	t.height = int(t.itemRect(0).Bottom) + 1
	t.hwnd.SetWindowPos(0, win.POINT{X: int32(x), Y: int32(y)}, win.SIZE{Cx: int32(w), Cy: int32(t.height + ui.DpiY(24))},
		co.SWP_NOZORDER|co.SWP_NOACTIVATE)
	if rgn, err := win.CreateRectRgnIndirect(win.RECT{Right: int32(w), Bottom: int32(t.height)}); err == nil {
		t.hwnd.SetWindowRgn(rgn, true) // the region is of the window from now on
	}
	return t.height
}

// selected is the number of the chosen tab.
func (t *tabStrip) selected() int {
	if t.hwnd == 0 {
		return 0
	}
	i, _ := t.hwnd.SendMessage(co.TCM_GETCURSEL, 0, 0)
	return max(int(int32(i)), 0)
}

func (t *tabStrip) selectTab(i int) {
	if t.hwnd != 0 {
		t.hwnd.SendMessage(co.TCM_SETCURSEL, win.WPARAM(i), 0)
	}
}

func (t *tabStrip) destroyed() { delete(tabStrips, t.hwnd) }

func tabSubclassProc(hwnd, msg, wParam, lParam, id, ref uintptr) uintptr {
	if t := tabStrips[win.HWND(hwnd)]; t != nil && darkMode {
		switch co.WM(msg) {
		case co.WM_ERASEBKGND:
			return 1 // painting does it
		case co.WM_PAINT:
			t.paint()
			return 0
		}
	}
	r, _, _ := procDefSubclassProc.Call(hwnd, msg, wParam, lParam)
	return r
}

// paint draws the tabs in dark mode: the chosen one as a part of the
// page under it, the others as their names.
func (t *tabStrip) paint() {
	var ps win.PAINTSTRUCT
	hdcW, err := t.hwnd.BeginPaint(&ps)
	if err != nil {
		return
	}
	defer t.hwnd.EndPaint(&ps)
	hdc := uintptr(hdcW)
	rc, _ := t.hwnd.GetClientRect()
	line := int32(t.height - 1)
	fillRect(hdc, rc, colors.dialog)
	fillRect(hdc, win.RECT{Top: line, Right: rc.Right, Bottom: line + 1}, colors.line)

	// The tab under the mouse.
	hot := -1
	if pt, err := win.GetCursorPos(); err == nil {
		t.hwnd.ScreenToClientPt(&pt)
		hit := struct {
			pt    win.POINT
			flags uint32
		}{pt: pt}
		i, _ := t.hwnd.SendMessage(co.TCM_HITTEST, 0, win.LPARAM(unsafe.Pointer(&hit)))
		hot = int(int32(i))
	}
	focus, _, _ := procGetFocus.Call()
	selected := t.selected()
	procSetBkMode.Call(hdc, 1) // TRANSPARENT
	withFont(hdc, t.font, func() {
		for i, label := range t.labels {
			r := t.itemRect(i)
			color := colors.dim
			if i == selected {
				box := win.RECT{Left: r.Left - 2, Top: r.Top - 2, Right: r.Right + 2, Bottom: line + 1}
				fillRect(hdc, box, colors.line)
				fillRect(hdc, win.RECT{Left: box.Left + 1, Top: box.Top + 1, Right: box.Right - 1, Bottom: box.Bottom}, colors.field)
				color = colors.text
			} else if i == hot {
				color = colors.text
			}
			procSetTextColor.Call(hdc, uintptr(color))
			drawText(hdc, label, &r, dtCenter|dtVCenter|dtSingleLine)
			if i == selected && win.HWND(focus) == t.hwnd {
				mark := win.RECT{Left: r.Left + 3, Top: r.Top + 2, Right: r.Right - 3, Bottom: r.Bottom - 2}
				procDrawFocusRect.Call(hdc, uintptr(unsafe.Pointer(&mark)))
			}
		}
	})
}
