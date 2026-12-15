//go:build windows

package ui

import (
	"log/slog"
	"math"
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
	procGetDC                       = user32.NewProc("GetDC")
	procReleaseDC                   = user32.NewProc("ReleaseDC")
	procGetFocus                    = user32.NewProc("GetFocus")
	procDrawFocusRect               = user32.NewProc("DrawFocusRect")
	procCreateIconIndirect          = user32.NewProc("CreateIconIndirect")
	procCreateDIBSection            = gdi32.NewProc("CreateDIBSection")
	procCreateBitmap                = gdi32.NewProc("CreateBitmap")
	procInitCommonControlsEx        = comctl32.NewProc("InitCommonControlsEx")
	procGetTextExtentPoint32W       = gdi32.NewProc("GetTextExtentPoint32W")
	procCreateFontIndirectW         = gdi32.NewProc("CreateFontIndirectW")
	procSelectObject                = gdi32.NewProc("SelectObject")
	procDeleteObject                = gdi32.NewProc("DeleteObject")
	procGetObjectW                  = gdi32.NewProc("GetObjectW")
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

// logBrush is LOGBRUSH.
type logBrush struct {
	style uint32
	color uint32
	hatch uintptr
}

// solidBrush is the brush of a colour. It is made again when it is no
// longer there: a control that gets a brush for its background should
// leave it alone, and the link control of Wine deletes it.
func solidBrush(c uint32) uintptr {
	b, ok := brushes[c]
	if ok {
		var lb logBrush
		n, _, _ := procGetObjectW.Call(b, unsafe.Sizeof(lb), uintptr(unsafe.Pointer(&lb)))
		ok = n != 0 && lb.color == c
	}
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

// Flags of DrawText.
const (
	dtCenter      = 0x0001
	dtVCenter     = 0x0004
	dtWordBreak   = 0x0010
	dtSingleLine  = 0x0020
	dtCalcRect    = 0x0400
	dtNoPrefix    = 0x0800
	dtEditControl = 0x2000
	dtEndEllipsis = 0x8000
)

// drawText draws a text in a rectangle, or with dtCalcRect only tells in
// the rectangle how much room it takes.
func drawText(hdc uintptr, s string, rc *win.RECT, flags uintptr) {
	u, _ := syscall.UTF16FromString(s)
	procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u[0])), ^uintptr(0), uintptr(unsafe.Pointer(rc)), flags|dtNoPrefix)
}

// withFont runs a function with a font on a canvas, for measuring and
// for drawing, and puts the old font back.
func withFont(hdc, font uintptr, fn func()) {
	old, _, _ := procSelectObject.Call(hdc, font)
	fn()
	procSelectObject.Call(hdc, old)
}

// measure tells how wide a text is in a font.
func measure(font uintptr, s string) int {
	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return 0
	}
	defer procReleaseDC.Call(0, hdc)
	w := int32(0)
	withFont(hdc, font, func() { w = textWidth(hdc, s) })
	return int(w)
}

// wrapped tells how high a text is in a font when it is wrapped to a
// width.
func wrapped(font uintptr, s string, width int) int {
	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return 0
	}
	defer procReleaseDC.Call(0, hdc)
	rc := win.RECT{Right: int32(width)}
	withFont(hdc, font, func() { drawText(hdc, s, &rc, dtCalcRect|dtWordBreak|dtEditControl) })
	return int(rc.Bottom)
}

// fontLike makes a font from the font of dialogs: num/den as large, with
// a weight (400 is normal, 600 semi-bold) and, when given, another face.
func fontLike(num, den int, weight int32, face string) uintptr {
	lf := messageFont()
	lf.Height = int32(math.Round(float64(lf.Height) * float64(num) / float64(den)))
	lf.Weight = weight
	if face != "" {
		lf.FaceName = [32]uint16{}
		copy(lf.FaceName[:31], utf16.Encode([]rune(face)))
	}
	return createFont(&lf)
}

// makeIcon makes an icon of pixels as picture gives them.
func makeIcon(size int, pixels []byte) win.HICON {
	type bitmapInfoHeader struct {
		size          uint32
		width, height int32
		planes, bits  uint16
		compression   uint32
		sizeImage     uint32
		xPerMeter     int32
		yPerMeter     int32
		used, needed  uint32
	}
	type iconInfo struct {
		icon         int32
		x, y         uint32
		mask, colour uintptr
	}
	if size <= 0 || len(pixels) != size*size*4 {
		return 0
	}
	header := bitmapInfoHeader{width: int32(size), height: -int32(size), planes: 1, bits: 32} // top row first
	header.size = uint32(unsafe.Sizeof(header))
	var bits uintptr
	colour, _, _ := procCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&header)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if colour == 0 || bits == 0 {
		return 0
	}
	defer deleteObject(colour)
	// The memory is of Windows, not of Go (the cast keeps go vet quiet).
	copy(unsafe.Slice(*(**byte)(unsafe.Pointer(&bits)), len(pixels)), pixels)
	// The mask is all zero: how solid a pixel is tells what shows.
	row := (size + 15) / 16 * 2
	zero := make([]byte, row*size)
	mask, _, _ := procCreateBitmap.Call(uintptr(size), uintptr(size), 1, 1, uintptr(unsafe.Pointer(&zero[0])))
	if mask == 0 {
		return 0
	}
	defer deleteObject(mask)
	info := iconInfo{icon: 1, mask: mask, colour: colour}
	icon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&info)))
	return win.HICON(icon)
}

func destroyIcon(icon win.HICON) {
	if icon != 0 {
		procDestroyIcon.Call(uintptr(icon))
	}
}

// drawIcon draws an icon at a size.
func drawIcon(hdc uintptr, icon win.HICON, x, y, size int) {
	if icon != 0 {
		procDrawIconEx.Call(hdc, uintptr(x), uintptr(y), uintptr(icon), uintptr(size), uintptr(size), 0, 0, 3) // DI_NORMAL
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
	bold    bool       // the default action
	checked bool       // shows a check mark
	sub     []menuItem // a menu that opens from the entry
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

// buildMenu makes a popup menu of its entries.
func buildMenu(items []menuItem) (win.HMENU, error) {
	hMenu, err := win.CreatePopupMenu()
	if err != nil {
		return 0, err
	}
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
			if len(it.sub) > 0 {
				// The menu that has it destroys it too.
				if sub, err := buildMenu(it.sub); err == nil {
					mii.FMask |= co.MIIM_SUBMENU
					mii.HSubMenu = sub
				}
			}
		}
		_ = hMenu.InsertMenuItemByPos(i, &mii)
	}
	return hMenu, nil
}

// popupMenu shows a popup menu at a place on the screen and returns the id
// that was chosen, or 0. With above the menu is above that place.
func popupMenu(owner win.HWND, items []menuItem, pos win.POINT, above bool) uint16 {
	hMenu, err := buildMenu(items)
	if err != nil {
		return 0
	}
	defer hMenu.DestroyMenu()
	// The window has to be in the foreground, or the menu does not close
	// when the user clicks next to it.
	owner.SetForegroundWindow()
	flags := co.TPM_RETURNCMD | co.TPM_LEFTBUTTON | co.TPM_RIGHTBUTTON
	if above {
		flags |= co.TPM_BOTTOMALIGN
	}
	id, _ := hMenu.TrackPopupMenu(flags, int(pos.X), int(pos.Y), owner)
	slog.Debug("menu", "id", id)
	owner.PostMessage(co.WM_NULL, 0, 0)
	return uint16(id)
}
