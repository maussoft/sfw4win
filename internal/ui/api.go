//go:build windows

package ui

import (
	"syscall"
	"unicode/utf16"
	"unsafe"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/win"
	"golang.org/x/sys/windows"
)

// Win32 functions that windigo does not wrap, or not in the form needed.
var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	uxtheme  = windows.NewLazySystemDLL("uxtheme.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	comctl32 = windows.NewLazySystemDLL("comctl32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	ntdll    = windows.NewLazySystemDLL("ntdll.dll")

	procSystemParametersInfoW       = user32.NewProc("SystemParametersInfoW")
	procGetSysColor                 = user32.NewProc("GetSysColor")
	procLoadImageW                  = user32.NewProc("LoadImageW")
	procDrawIconEx                  = user32.NewProc("DrawIconEx")
	procDestroyIcon                 = user32.NewProc("DestroyIcon")
	procDrawTextW                   = user32.NewProc("DrawTextW")
	procSetCursor                   = user32.NewProc("SetCursor")
	procLoadCursorW                 = user32.NewProc("LoadCursorW")
	procRedrawWindow                = user32.NewProc("RedrawWindow")
	procInvalidateRect              = user32.NewProc("InvalidateRect")
	procFillRect                    = user32.NewProc("FillRect")
	procFindWindowW                 = user32.NewProc("FindWindowW")
	procPostMessageW                = user32.NewProc("PostMessageW")
	procAllowSetForegroundWindow    = user32.NewProc("AllowSetForegroundWindow")
	procGetWindowThreadProcessId    = user32.NewProc("GetWindowThreadProcessId")
	procChangeWindowMessageFilterEx = user32.NewProc("ChangeWindowMessageFilterEx")
	procRegisterWindowMessageW      = user32.NewProc("RegisterWindowMessageW")
	procGetForegroundWindow         = user32.NewProc("GetForegroundWindow")
	procIsWindowEnabled             = user32.NewProc("IsWindowEnabled")
	procGetTextExtentPoint32W       = gdi32.NewProc("GetTextExtentPoint32W")
	procCreateFontIndirectW         = gdi32.NewProc("CreateFontIndirectW")
	procSelectObject                = gdi32.NewProc("SelectObject")
	procDeleteObject                = gdi32.NewProc("DeleteObject")
	procSetTextColor                = gdi32.NewProc("SetTextColor")
	procSetBkColor                  = gdi32.NewProc("SetBkColor")
	procSetBkMode                   = gdi32.NewProc("SetBkMode")
	procCreateSolidBrush            = gdi32.NewProc("CreateSolidBrush")
	procShellExecuteW               = shell32.NewProc("ShellExecuteW")
	procSetWindowTheme              = uxtheme.NewProc("SetWindowTheme")
	procDwmSetWindowAttr            = dwmapi.NewProc("DwmSetWindowAttribute")
	procSetWindowSubclass           = comctl32.NewProc("SetWindowSubclass")
	procDefSubclassProc             = comctl32.NewProc("DefSubclassProc")
	procFindResourceW               = kernel32.NewProc("FindResourceW")
	procWineGetVersion              = ntdll.NewProc("wine_get_version")
)

func isWine() bool { return procWineGetVersion.Find() == nil }

// logFont is LOGFONTW.
type logFont struct {
	Height, Width, Escapement, Orientation, Weight int32
	Italic, Underline, StrikeOut, CharSet          byte
	OutPrecision, ClipPrecision, Quality, Pitch    byte
	FaceName                                       [32]uint16
}

type size struct{ cx, cy int32 }

const (
	wmSettingChange    = 0x001A
	wmNotify           = 0x004E
	wmLButtonUp        = 0x0202
	wmRButtonUp        = 0x0205
	wmContextMenu      = 0x007B
	ninBalloonClick    = 0x0405 // NIN_BALLOONUSERCLICK
	spiNonClientMetric = 0x0029
	spiGetHighContrast = 0x0042

	idcArrow = 32512
	idcWait  = 32514
	idcHand  = 32649
)

func utf16Ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func boolArg(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

func sysColor(index co.COLOR) uint32 {
	c, _, _ := procGetSysColor.Call(uintptr(index))
	return uint32(c)
}

// brushes caches one solid brush per colour; there are only a few.
var brushes = map[uint32]uintptr{}

func solidBrush(c uint32) uintptr {
	b, ok := brushes[c]
	if !ok {
		b, _, _ = procCreateSolidBrush.Call(uintptr(c))
		brushes[c] = b
	}
	return b
}

func fillRect(hdc uintptr, rc win.RECT, color uint32) {
	procFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), solidBrush(color))
}

func loadCursor(id uintptr) uintptr {
	h, _, _ := procLoadCursorW.Call(0, id)
	return h
}

// waitCursor shows the hourglass until the returned function is called.
func waitCursor() func() {
	old, _, _ := procSetCursor.Call(loadCursor(idcWait))
	return func() { procSetCursor.Call(old) }
}

// shellOpen opens a file or URL with its default application.
func shellOpen(owner win.HWND, target string) {
	procShellExecuteW.Call(uintptr(owner), uintptr(unsafe.Pointer(utf16Ptr("open"))),
		uintptr(unsafe.Pointer(utf16Ptr(target))), 0, 0, 1) // SW_SHOWNORMAL
}

// nonClientMetrics is NONCLIENTMETRICSW.
type nonClientMetrics struct {
	size                                   uint32
	borderWidth, scrollWidth, scrollHeight int32
	captionWidth, captionHeight            int32
	captionFont                            logFont
	smCaptionWidth, smCaptionHeight        int32
	smCaptionFont                          logFont
	menuWidth, menuHeight                  int32
	menuFont, statusFont, messageFont      logFont
	paddedBorderWidth                      int32
}

// messageFont returns the font of message boxes and dialogs.
func messageFont() logFont {
	var ncm nonClientMetrics
	ncm.size = uint32(unsafe.Sizeof(ncm))
	procSystemParametersInfoW.Call(spiNonClientMetric, uintptr(ncm.size), uintptr(unsafe.Pointer(&ncm)), 0)
	return ncm.messageFont
}

func createFont(lf *logFont) uintptr {
	h, _, _ := procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(lf)))
	return h
}

func deleteObject(h uintptr) {
	if h != 0 {
		procDeleteObject.Call(h)
	}
}

func textWidth(hdc uintptr, s string) int32 {
	u, _ := syscall.UTF16FromString(s)
	var sz size
	procGetTextExtentPoint32W.Call(hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&sz)))
	return sz.cx
}

// move places a child window.
func move(h win.HWND, x, y, cx, cy int) {
	// Without copying the old pixels: a control that moves has to be drawn
	// again, or its text stays where it was.
	h.SetWindowPos(0, win.POINT{X: int32(x), Y: int32(y)}, win.SIZE{Cx: int32(max(cx, 0)), Cy: int32(max(cy, 0))},
		co.SWP_NOZORDER|co.SWP_NOACTIVATE|co.SWP_NOCOPYBITS)
	procInvalidateRect.Call(uintptr(h), 0, 1)
}

// shown reports whether a window is not hidden.
func shown(h win.HWND) bool {
	style, _ := h.GetWindowLongPtr(co.GWLP_STYLE)
	return style&uintptr(co.WS_VISIBLE) != 0
}

// show shows or hides a child window without activating it.
func show(h win.HWND, on bool) {
	if on == shown(h) {
		return
	}
	if on {
		h.ShowWindow(co.SW_SHOWNA)
	} else {
		h.ShowWindow(co.SW_HIDE)
	}
}

func enabled(h win.HWND) bool {
	r, _, _ := procIsWindowEnabled.Call(uintptr(h))
	return r != 0
}

// setText changes the text of a control when it is another one, so that it
// does not flicker.
func setText(h win.HWND, text string) {
	if old, _ := h.GetWindowText(); old != text {
		h.SetWindowText(text)
	}
}

// menuItem is one entry of a popup menu; an empty text is a separator.
type menuItem struct {
	id      uint16
	text    string
	enabled bool
	bold    bool // the default action
	checked bool // shows a check mark
}

// menuText makes a text safe for a menu, where & underlines a letter.
func menuText(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r == '&' {
			out = append(out, '&')
		}
		out = append(out, r)
	}
	return string(out)
}

// popupMenu shows a popup menu at a place on the screen and returns the id
// that was chosen, or 0. With above the menu is above that place.
func popupMenu(owner win.HWND, items []menuItem, pos win.POINT, above bool) uint16 {
	hMenu, err := win.CreatePopupMenu()
	if err != nil {
		return 0
	}
	defer hMenu.DestroyMenu()
	for i, it := range items {
		var mii win.MENUITEMINFO
		mii.SetCbSize()
		if it.text == "" {
			mii.FMask = co.MIIM_FTYPE
			mii.FType = co.MFT_SEPARATOR
		} else {
			mii.FMask = co.MIIM_FTYPE | co.MIIM_ID | co.MIIM_STRING | co.MIIM_STATE
			mii.FType = co.MFT_STRING
			mii.WId = uint32(it.id)
			text := utf16.Encode([]rune(it.text + "\x00"))
			mii.DwTypeData = &text[0]
			if !it.enabled {
				mii.FState |= co.MFS_DISABLED
			}
			if it.bold {
				mii.FState |= co.MFS_DEFAULT
			}
			if it.checked {
				mii.FState |= co.MFS_CHECKED
			}
		}
		_ = hMenu.InsertMenuItemByPos(i, &mii)
	}
	// The window has to be in the foreground, or the menu does not close
	// when the user clicks next to it.
	owner.SetForegroundWindow()
	flags := co.TPM_RETURNCMD | co.TPM_LEFTBUTTON | co.TPM_RIGHTBUTTON
	if above {
		flags |= co.TPM_BOTTOMALIGN
	}
	id, _ := hMenu.TrackPopupMenu(flags, int(pos.X), int(pos.Y), owner)
	owner.PostMessage(co.WM_NULL, 0, 0)
	return uint16(id)
}
