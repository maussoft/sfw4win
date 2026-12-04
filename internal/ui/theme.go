//go:build windows

package ui

// Light and dark mode, as in the other programs of the series. The window
// follows the "app mode" of Windows (Settings > Personalization > Colors),
// also when it changes while the program runs. Popup menus only turn dark
// through undocumented uxtheme functions, which exist on Windows 10 1809
// and later.
//
// SFW4WIN_THEME=dark (or light) overrides the system setting, which helps
// to try the dark look under Wine.

import (
	"os"
	"syscall"
	"unsafe"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// palette holds the colours of one mode (COLORREF, 0x00BBGGRR).
type palette struct {
	text   uint32
	dim    uint32 // text that matters less
	dialog uint32 // the background of the window
	field  uint32 // the lists and edit boxes, and the page of a tab
	accent uint32 // links
	line   uint32 // thin lines between the parts of a window
	bad    uint32 // text that warns
	// A box with a warning.
	warnBack uint32
	warnText uint32
	// The shields and dots that tell how much there is to check.
	red, amber, green, grey uint32
}

var (
	lightPalette = palette{
		accent:   0x00C06700, // #0067C0
		line:     0x00D9D9D9,
		bad:      0x002C26A4, // #A4262C
		warnBack: 0x00CEF4FF, // #FFF4CE
		warnText: 0x00003B5C, // #5C3B00
		red:      0x001C2BC4, // #C42B1C
		amber:    0x00005D9D, // #9D5D00
		green:    0x00578B2E, // #2E8B57
		grey:     0x008A8A8A,
	}
	darkPalette = palette{
		text:     0x00FFFFFF,
		dim:      0x00A0A0A0,
		dialog:   0x00202020,
		field:    0x002D2D2D,
		accent:   0x00FFCD60, // #60CDFF
		line:     0x00484848,
		bad:      0x00A499FF, // #FF99A4
		warnBack: 0x00193543, // #433519
		warnText: 0x00A6E9FF, // #FFE9A6
		red:      0x005E6BFF, // #FF6B5E
		amber:    0x004AB2F2, // #F2B24A
		green:    0x008FCF5F, // #5FCF8F
		grey:     0x00A0A0A0,
	}
	darkMode bool
	colors   palette
)

// look tells how a control is coloured: what is behind it and how much
// its text matters. See looks.
type look uint8

const (
	lookPage look = 1 << iota // on the page of a tab, which has the colour of a field
	lookBar                   // on the window itself, where the others are on a page
	lookDim                   // text that matters less
	lookLink                  // links, which have the colour of the accent
)

// looks are the looks of the controls of a window. With page, a control
// that is not in it is on the page of a tab.
type looks struct {
	of   map[win.HWND]look
	page bool
}

func (l *looks) set(h win.HWND, lk look) {
	if l.of == nil {
		l.of = map[win.HWND]look{}
	}
	l.of[h] = lk
}

// brush answers a control that asks for its colours.
func (l *looks) brush(p ui.WmCtlColor, pal *palette) win.HBRUSH {
	var lk look
	page := false
	if l != nil {
		lk = l.of[p.HwndControl()]
		page = l.page && lk&lookBar == 0
	}
	back, text := pal.dialog, pal.text
	if page || lk&lookPage != 0 {
		back = pal.field
	}
	switch {
	case lk&lookLink != 0:
		text = pal.accent
	case lk&lookDim != 0:
		text = pal.dim
	}
	procSetTextColor.Call(uintptr(p.Hdc()), uintptr(text))
	procSetBkColor.Call(uintptr(p.Hdc()), uintptr(back))
	return win.HBRUSH(solidBrush(back))
}

// Undocumented uxtheme exports, by ordinal (0 when missing).
var (
	uxAllowDarkModeForWindow uintptr // 133
	uxSetPreferredAppMode    uintptr // 135 (AllowDarkModeForApp on 1809)
	uxFlushMenuThemes        uintptr // 136
	uxRefreshImmersivePolicy uintptr // 104
)

// onWine: Wine has no dark themes, and its list header stays light.
var onWine = isWine()

func initTheme() {
	if !onWine { // Wine has no such exports, and might have others there
		if _, _, build := windows.RtlGetNtVersionNumbers(); build&0xffff >= 17763 {
			if h, err := windows.LoadLibraryEx("uxtheme.dll", 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32); err == nil {
				get := func(ord uintptr) uintptr {
					p, _ := windows.GetProcAddressByOrdinal(h, ord)
					return p
				}
				uxAllowDarkModeForWindow = get(133)
				uxSetPreferredAppMode = get(135)
				uxFlushMenuThemes = get(136)
				uxRefreshImmersivePolicy = get(104)
				if uxSetPreferredAppMode != 0 {
					syscall.SyscallN(uxSetPreferredAppMode, 1) // AllowDark: follow the system
				}
			}
		}
	}
	darkMode = !systemDark() // so that loadTheme sees a change
	loadTheme()
	// The links and the tabs are classes that Windows only has after
	// asking for them.
	icc := struct{ size, classes uint32 }{8, 0x8000 | 0x0008 | 0x0001} // ICC_LINK_CLASS, ICC_TAB_CLASSES, ICC_LISTVIEW_CLASSES
	procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))
}

// systemDark reports whether Windows apps should be dark. With a High
// Contrast theme the app stays light, which uses the system colours.
func systemDark() bool {
	switch os.Getenv("SFW4WIN_THEME") {
	case "dark":
		return true
	case "light":
		return false
	}
	if highContrast() {
		return false
	}
	k, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("AppsUseLightTheme")
	return err == nil && v == 0
}

func highContrast() bool {
	type highContrast struct {
		size, flags uint32
		scheme      uintptr
	}
	hc := highContrast{size: uint32(unsafe.Sizeof(highContrast{}))}
	r, _, _ := procSystemParametersInfoW.Call(spiGetHighContrast, uintptr(hc.size), uintptr(unsafe.Pointer(&hc)), 0)
	return r != 0 && hc.flags&1 != 0
}

// loadTheme reads the system mode into darkMode and colors; it reports
// whether the mode changed.
func loadTheme() bool {
	if uxRefreshImmersivePolicy != 0 {
		syscall.SyscallN(uxRefreshImmersivePolicy)
	}
	dark := systemDark()
	changed := dark != darkMode
	darkMode = dark
	if dark {
		colors = darkPalette
	} else {
		colors = lightPalette
		colors.text = sysColor(co.COLOR_WINDOWTEXT)
		colors.dim = sysColor(co.COLOR_GRAYTEXT)
		colors.dialog = sysColor(co.COLOR_BTNFACE)
		colors.field = sysColor(co.COLOR_WINDOW)
		if highContrast() {
			// Only the colours that the user chose.
			colors.accent = sysColor(co.COLOR_HOTLIGHT)
			colors.line, colors.bad = colors.text, colors.text
			colors.warnBack, colors.warnText = colors.field, colors.text
			colors.red, colors.amber, colors.green, colors.grey = colors.text, colors.text, colors.text, colors.dim
		}
	}
	if changed && uxFlushMenuThemes != 0 {
		syscall.SyscallN(uxFlushMenuThemes)
	}
	return changed
}

func setTheme(h win.HWND, name string) {
	var p *uint16
	if name != "" {
		p = utf16Ptr(name)
	}
	procSetWindowTheme.Call(uintptr(h), uintptr(unsafe.Pointer(p)), 0)
}

// allowDark lets a window use the dark variants of its theme (and of its
// menus and scrollbars), where Windows has the export for it.
func allowDark(h win.HWND) {
	if uxAllowDarkModeForWindow != 0 {
		syscall.SyscallN(uxAllowDarkModeForWindow, uintptr(h), boolArg(darkMode))
	}
}

// themeFrame makes a window's title bar dark or light.
func themeFrame(h win.HWND) {
	v := uint32(boolArg(darkMode))
	allowDark(h)
	if r, _, _ := procDwmSetWindowAttr.Call(uintptr(h), 20, uintptr(unsafe.Pointer(&v)), 4); r != 0 { // DWMWA_USE_IMMERSIVE_DARK_MODE
		procDwmSetWindowAttr.Call(uintptr(h), 19, uintptr(unsafe.Pointer(&v)), 4) // before Windows 10 20H1
	}
}

// themeControl gives a control the look of the current mode.
func themeControl(h win.HWND) {
	cls, _ := h.GetClassName()
	name := ""
	switch cls {
	case "Button", "ScrollBar":
		name = "DarkMode_Explorer"
	case "Edit", "ComboBox":
		name = "DarkMode_CFD"
	case "SysListView32":
		themeListView(h)
		return
	default:
		return
	}
	if !darkMode {
		name = "Explorer"
	}
	allowDark(h)
	setTheme(h, name)
	h.SendMessage(co.WM_THEMECHANGED, 0, 0)
}

// themeWindow themes a window and its controls.
func themeWindow(h win.HWND) {
	themeFrame(h)
	if darkMode || uxAllowDarkModeForWindow != 0 {
		for _, c := range h.EnumChildWindows() {
			themeControl(c)
		}
	}
	redrawAll(h)
}

// redrawAll repaints a window, its frame and all its children.
func redrawAll(h win.HWND) {
	procRedrawWindow.Call(uintptr(h), 0, 0, 0x0001|0x0004|0x0080|0x0400) // RDW_INVALIDATE|RDW_ERASE|RDW_ALLCHILDREN|RDW_FRAME
}

func listHeader(list win.HWND) win.HWND {
	h, _ := list.SendMessage(co.LVM_GETHEADER, 0, 0)
	return win.HWND(h)
}

// themeListView gives a list (and its header and scrollbars) the look of
// the file list of Explorer in the current mode.
func themeListView(h win.HWND) {
	header := listHeader(h)
	bg, fg := uintptr(sysColor(co.COLOR_WINDOW)), uintptr(sysColor(co.COLOR_WINDOWTEXT))
	allowDark(h)
	if darkMode {
		// ItemsView is the theme of the file list of Explorer. Allowed
		// dark, the window gets its dark variant with dark scrollbars;
		// without that export, ask for the dark variant by name.
		if uxAllowDarkModeForWindow != 0 {
			setTheme(h, "ItemsView")
		} else {
			setTheme(h, "DarkMode_ItemsView")
		}
		if header != 0 {
			setTheme(header, "DarkMode_ItemsView")
		}
		bg, fg = uintptr(colors.field), uintptr(colors.text)
	} else {
		setTheme(h, "Explorer")
		if header != 0 {
			setTheme(header, "")
		}
	}
	h.SendMessage(co.LVM_SETBKCOLOR, 0, win.LPARAM(bg))
	h.SendMessage(co.LVM_SETTEXTBKCOLOR, 0, win.LPARAM(bg))
	h.SendMessage(co.LVM_SETTEXTCOLOR, 0, win.LPARAM(fg))
	subclassOnce(h)
}

// The subclass of a list colours the text of its header: the dark theme of
// the header keeps black text.
var (
	subclassed     = map[win.HWND]bool{}
	listSubclassCb = syscall.NewCallback(listSubclassProc)
)

const nmCustomDraw = ^uint32(12 - 1) // NM_CUSTOMDRAW (-12)

func subclassOnce(h win.HWND) {
	if subclassed[h] {
		return
	}
	subclassed[h] = true
	procSetWindowSubclass.Call(uintptr(h), listSubclassCb, 0x5346, 0) // id "SF"
}

func listSubclassProc(hwnd, msg, wParam, lParam, id, ref uintptr) uintptr {
	if darkMode && !onWine && uint32(msg) == wmNotify {
		// lParam points to the notification (the cast keeps go vet quiet).
		hdr := *(**win.NMHDR)(unsafe.Pointer(&lParam))
		if hdr.HWndFrom == listHeader(win.HWND(hwnd)) && uint32(hdr.Code) == nmCustomDraw {
			cd := *(**win.NMCUSTOMDRAW)(unsafe.Pointer(&lParam))
			switch cd.DwDrawStage {
			case co.CDDS_PREPAINT:
				return uintptr(co.CDRF_NOTIFYITEMDRAW)
			case co.CDDS_ITEMPREPAINT:
				procSetTextColor.Call(uintptr(cd.Hdc), uintptr(colors.text))
				return uintptr(co.CDRF_DODEFAULT)
			}
		}
	}
	r, _, _ := procDefSubclassProc.Call(hwnd, msg, wParam, lParam)
	return r
}

// newModal is ui.NewModal in the current mode: the background, the colours
// of the labels and the dark themes of the controls.
func newModal(parent ui.Parent, opts *ui.VarOptsModal) *ui.Modal {
	return newModalLooks(parent, opts, nil)
}

// newModalLooks is newModal for a window whose controls do not all look
// the same: the looks tell which are on the page of a tab, and which
// have a text that matters less.
func newModalLooks(parent ui.Parent, opts *ui.VarOptsModal, lk *looks) *ui.Modal {
	pal := colors
	opts.ClassBrush(win.HBRUSH(solidBrush(pal.dialog))).ExStyle(co.WS_EX_DLGMODALFRAME)
	wnd := ui.NewModal(parent, opts)
	on := wnd.On()
	on.WmCtlColorStatic(func(p ui.WmCtlColor) win.HBRUSH { return lk.brush(p, &pal) })
	on.WmCtlColorBtn(func(p ui.WmCtlColor) win.HBRUSH { return lk.brush(p, &pal) })
	if darkMode {
		field := func(p ui.WmCtlColor) win.HBRUSH {
			procSetTextColor.Call(uintptr(p.Hdc()), uintptr(pal.text))
			procSetBkColor.Call(uintptr(p.Hdc()), uintptr(pal.field))
			return win.HBRUSH(solidBrush(pal.field))
		}
		on.WmCtlColorEdit(field)
		on.WmCtlColorListBox(field)
	}
	on.Wm(co.WM_SHOWWINDOW, func(p ui.Wm) uintptr {
		if p.WParam != 0 {
			themeWindow(wnd.Hwnd())
		}
		return wnd.Hwnd().DefWindowProc(p.Msg, p.WParam, p.LParam)
	})
	return wnd
}
