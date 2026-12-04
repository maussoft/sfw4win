//go:build windows

package ui

import (
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/mevdschee/sfw4win/internal/monitor"
	"github.com/mevdschee/sfw4win/internal/rule"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
)

// The pop-ups above the clock: one for every program that was blocked
// and has no rule. A pop-up tells what there is to know about the
// program and has the buttons Allow, Block and Later. After a choice it
// tells what was chosen, with a link to take it back, and goes away by
// itself. Later hides the pop-up until the program tries again.
//
// A pop-up never takes the keyboard: it shows without becoming the
// window that is typed in. Its buttons do nothing in their first second,
// so that a click or a key that was meant for what was there before does
// not allow a program by accident.

const (
	cardClass = "sfw4win-popup"
	maxCards  = 3   // at a time; the others wait for room
	cardWidth = 380 // pixels at 96 DPI

	cardAllow = 101
	cardBlock = 102
	cardLater = 103
	cardUndo  = 104

	cardTimer = 1
	// doneTime is how long a pop-up tells what was chosen.
	doneTime = 8 * time.Second
	// guardTime is how long the buttons of a new pop-up do nothing.
	guardTime = time.Second
)

// popups are the pop-ups that show, and the programs that wait for one.
type popups struct {
	a          *App
	registered bool
	cards      []*cardWnd           // the one nearest to the clock first
	queue      []string             // the keys of the programs that wait for room
	quiet      map[string]time.Time // put off with Later: until when
	fonts      struct{ text, title, big, small, bold uintptr }
	shields    map[[2]uint32]win.HICON // by colour and size
}

// cardWnd is one pop-up.
type cardWnd struct {
	p     *popups
	hwnd  win.HWND
	key   string // of the program
	entry monitor.Entry
	card  card
	done  *choice // what was chosen, once that is what the pop-up tells
	busy  bool    // the choice is being made
	shown time.Time

	buttons  []win.HWND
	link     win.HWND
	linkFont uintptr // of the link alone: the link of Wine deletes the font that it gets

	// Where its parts are.
	height    int
	icon      win.RECT
	title     win.RECT
	subtitle  win.RECT
	labels    []win.RECT
	values    []win.RECT
	warning   win.RECT // the box
	warnText  win.RECT
	doneWords []doneWord
}

// doneWord is a part of the line that tells what was chosen: the words
// that follow each other on a line in the same letters.
type doneWord struct {
	text string
	bold bool
	x, y int
}

var (
	cardWnds   = map[win.HWND]*cardWnd{}
	cardProcCb uintptr // made by load
)

func (p *popups) init(a *App) {
	p.a = a
	p.quiet = map[string]time.Time{}
	p.shields = map[[2]uint32]win.HICON{}
}

// load makes what every pop-up needs. It returns false when Windows does
// not give it.
func (p *popups) load() bool {
	if p.registered {
		return true
	}
	if cardProcCb == 0 {
		cardProcCb = syscall.NewCallback(cardProc)
	}
	hInst, _ := p.a.wnd.Hwnd().HInstance()
	var wcx win.WNDCLASSEX
	wcx.SetCbSize()
	wcx.Style = co.CS_DROPSHADOW
	wcx.LpfnWndProc = cardProcCb
	wcx.HInstance = hInst
	wcx.HCursor = win.HCURSOR(loadCursor(idcArrow))
	wcx.LpszClassName = utf16Ptr(cardClass)
	if _, err := win.RegisterClassEx(&wcx); err != nil {
		return false
	}
	p.registered = true
	p.fonts.text = fontLike(1, 1, 400, "")
	p.fonts.bold = fontLike(1, 1, 600, "")
	p.fonts.title = fontLike(14, 13, 600, "")
	p.fonts.big = fontLike(17, 13, 600, "")
	p.fonts.small = fontLike(12, 13, 400, "")
	return true
}

// shield is the shield in a colour, at a size.
func (p *popups) shield(color uint32, size int) win.HICON {
	key := [2]uint32{color, uint32(size)}
	icon, ok := p.shields[key]
	if !ok {
		icon = makeIcon(size, shieldPicture(size, color))
		p.shields[key] = icon
	}
	return icon
}

// want asks for a pop-up for a program that was blocked. It gets none
// when it has one, when the user chose Later a moment ago, or when the
// user does not want pop-ups. When there is no room it waits for room.
func (p *popups) want(e monitor.Entry) {
	a := p.a
	key := e.Key()
	if !a.cfg.Notify || p.find(key) != nil || slices.Contains(p.queue, key) {
		return
	}
	if until, ok := p.quiet[key]; ok {
		if time.Now().Before(until) {
			return
		}
		delete(p.quiet, key) // it tries again
	}
	if fg, _, _ := procGetForegroundWindow.Call(); win.HWND(fg) == a.wnd.Hwnd() && a.visible() && a.view.tab == tabOutgoing {
		return // the user is looking at the list
	}
	p.queue = append(p.queue, key)
	p.fill()
}

// find is the pop-up that asks about a program.
func (p *popups) find(key string) *cardWnd {
	for _, c := range p.cards {
		if c.key == key && c.done == nil {
			return c
		}
	}
	return nil
}

// fill shows the pop-ups that there is room for.
func (p *popups) fill() {
	for len(p.queue) > 0 && len(p.cards) < maxCards {
		key := p.queue[0]
		p.queue = p.queue[1:]
		if e, ok := p.a.tracker.Entry(key); ok {
			p.open(e)
		}
	}
}

// sync takes the pop-ups away of the programs that no longer wait: they
// got a rule, in the window or from the command line.
func (p *popups) sync() {
	waits := func(key string) bool {
		_, ok := p.a.tracker.Entry(key)
		return ok && p.a.cfg.Notify
	}
	for _, c := range slices.Clone(p.cards) {
		if c.done == nil && !c.busy && !waits(c.key) {
			p.close(c)
		}
	}
	p.queue = slices.DeleteFunc(p.queue, func(key string) bool { return !waits(key) })
	p.fill()
}

// forget takes the pop-up of a program away without a choice.
func (p *popups) forget(key string) {
	if c := p.find(key); c != nil {
		p.close(c)
	}
	p.queue = slices.DeleteFunc(p.queue, func(k string) bool { return k == key })
	p.fill()
}

// open shows a pop-up for a program.
func (p *popups) open(e monitor.Entry) {
	if !p.load() {
		return
	}
	c := &cardWnd{p: p, key: e.Key(), entry: e, card: cardFor(e, time.Now()), shown: time.Now()}
	hInst, _ := p.a.wnd.Hwnd().HInstance()
	h, err := win.CreateWindowEx(co.WS_EX_TOOLWINDOW|co.WS_EX_TOPMOST, win.ClassNameStr(cardClass), appName+": "+c.card.title,
		co.WS_POPUP|co.WS_CLIPCHILDREN, win.POINT{}, win.SIZE{Cx: int32(ui.DpiX(cardWidth)), Cy: 100}, 0, 0, hInst, 0)
	if err != nil {
		return
	}
	c.hwnd = h
	cardWnds[h] = c
	for i, text := range []string{"Allow", "Block", "Later"} {
		c.buttons = append(c.buttons, c.child("Button", text, cardAllow+i, p.fonts.text))
	}
	c.arrange()
	p.cards = append(p.cards, c)
	p.stack()
	h.ShowWindow(co.SW_SHOWNOACTIVATE)
}

// child makes a control of a pop-up.
func (c *cardWnd) child(class, text string, id int, font uintptr) win.HWND {
	hInst, _ := c.hwnd.HInstance()
	h, err := win.CreateWindowEx(0, win.ClassNameStr(class), text, co.WS_CHILD|co.WS_VISIBLE|co.WS_TABSTOP,
		win.POINT{}, win.SIZE{Cx: 10, Cy: 10}, c.hwnd, win.HMENU(id), hInst, 0)
	if err != nil {
		return 0
	}
	h.SendMessage(co.WM_SETFONT, win.WPARAM(font), 1)
	themeControl(h)
	return h
}

// close takes a pop-up away.
func (p *popups) close(c *cardWnd) {
	if i := slices.Index(p.cards, c); i >= 0 {
		p.cards = slices.Delete(p.cards, i, i+1)
	}
	delete(cardWnds, c.hwnd)
	if c.hwnd != 0 {
		c.hwnd.DestroyWindow()
		c.hwnd = 0
	}
	deleteObject(c.linkFont)
	c.linkFont = 0
	p.stack()
}

// closeAll takes every pop-up away, when sfw4win ends.
func (p *popups) closeAll() {
	for _, c := range slices.Clone(p.cards) {
		p.close(c)
	}
	p.queue = nil
	for _, icon := range p.shields {
		destroyIcon(icon)
	}
	clear(p.shields)
	for _, font := range []uintptr{p.fonts.text, p.fonts.title, p.fonts.big, p.fonts.small, p.fonts.bold} {
		deleteObject(font)
	}
	p.fonts.text, p.fonts.title, p.fonts.big, p.fonts.small, p.fonts.bold = 0, 0, 0, 0, 0
}

// themed runs when Windows goes from light to dark, or back.
func (p *popups) themed() {
	for _, icon := range p.shields {
		destroyIcon(icon)
	}
	clear(p.shields)
	for _, c := range p.cards {
		for _, child := range c.hwnd.EnumChildWindows() {
			themeControl(child)
		}
		redrawAll(c.hwnd)
	}
}

// stack puts the pop-ups above the clock: the first one at the bottom
// right of the screen, without the taskbar, and the others above it.
func (p *popups) stack() {
	var work win.RECT
	if r, _, _ := procSystemParametersInfoW.Call(uintptr(co.SPI_GETWORKAREA), 0, uintptr(unsafe.Pointer(&work)), 0); r == 0 {
		return
	}
	margin, gap := ui.DpiX(12), ui.DpiY(8)
	w := ui.DpiX(cardWidth)
	y := int(work.Bottom) - margin
	for _, c := range p.cards {
		y -= c.height
		c.hwnd.SetWindowPos(win.HWND(^uintptr(0)), win.POINT{X: work.Right - int32(margin+w), Y: int32(y)}, // HWND_TOPMOST
			win.SIZE{Cx: int32(w), Cy: int32(c.height)}, co.SWP_NOACTIVATE)
		y -= gap
	}
}

// lineHeight is the height of a line of text in a font.
func lineHeight(font uintptr) int { return max(wrapped(font, "Xg", 1000), 1) }

// arrange decides where the parts of a pop-up are, and how high it is.
func (c *cardWnd) arrange() {
	dx, dy := ui.DpiX, ui.DpiY
	f := &c.p.fonts
	w := dx(cardWidth)
	rect := func(x, y, cx, cy int) win.RECT {
		return win.RECT{Left: int32(x), Top: int32(y), Right: int32(x + cx), Bottom: int32(y + cy)}
	}
	textH := lineHeight(f.text)
	if c.done != nil {
		// A shield, the line and the link to take it back.
		padX, padY, icon := dx(16), dy(12), dx(18)
		linkW := measure(f.text, "Undo") + dx(4)
		textX := padX + icon + dx(10)
		linkX := w - padX - linkW
		room := linkX - dx(10) - textX
		bold, rest := c.done.text()
		c.doneWords = c.doneWords[:0]
		x, line, space := 0, 0, measure(f.text, "x x")-measure(f.text, "xx")
		place := func(text string, isBold bool) {
			font := f.text
			if isBold {
				font = f.bold
			}
			for _, word := range strings.Fields(text) {
				ww := measure(font, word)
				if x > 0 && x+ww > room {
					x, line = 0, line+1
				}
				// A word after one in the same letters is drawn with it,
				// so that the room between them is that of the letters.
				if n := len(c.doneWords); n > 0 && x > 0 && c.doneWords[n-1].bold == isBold {
					last := &c.doneWords[n-1]
					last.text += " " + word
					x = last.x - textX + measure(font, last.text) + space
					continue
				}
				c.doneWords = append(c.doneWords, doneWord{text: word, bold: isBold, x: textX + x, y: line})
				x += ww + space
			}
		}
		place(bold, true)
		place(rest, false)
		lines := line + 1
		inner := max(icon, lines*textH)
		c.height = inner + 2*padY
		top := padY + (inner-lines*textH)/2
		for i := range c.doneWords {
			c.doneWords[i].y = top + c.doneWords[i].y*textH
		}
		c.icon = rect(padX, padY+(inner-icon)/2, icon, icon)
		move(c.link, linkX, padY+(inner-textH)/2, linkW, textH)
		return
	}

	pad, gap, icon := dx(16), dy(10), dx(20)
	textX := pad + icon + dx(10)
	textW := w - textX - pad
	y := pad
	if c.card.publisher {
		// The name of the publisher in large letters, and under it what
		// happened.
		bigH, smallH := lineHeight(f.big), lineHeight(f.small)
		head := bigH + dy(1) + smallH
		c.title = rect(textX, y, textW, bigH)
		c.subtitle = rect(textX, y+bigH+dy(1), textW, smallH)
		c.icon = rect(pad, y+(head-icon)/2, icon, icon)
		y += head
	} else {
		titleH := lineHeight(f.title)
		head := max(icon, titleH)
		c.title = rect(textX, y+(head-titleH)/2, textW, titleH)
		c.icon = rect(pad, y+(head-icon)/2, icon, icon)
		y += head
	}
	y += gap
	labelW := dx(92)
	valueX := pad + labelW + dx(8)
	valueW := w - valueX - pad
	c.labels, c.values = c.labels[:0], c.values[:0]
	for _, row := range c.card.rows {
		h := min(max(wrapped(f.text, row[1], valueW), textH), 2*textH)
		c.labels = append(c.labels, rect(pad, y, labelW, textH))
		c.values = append(c.values, rect(valueX, y, valueW, h))
		y += h + dy(4)
	}
	y += gap - dy(4)
	c.warning = win.RECT{}
	if c.card.warning != "" {
		inner := w - 2*pad - 2*dx(10)
		h := wrapped(f.text, c.card.warning, inner)
		c.warning = rect(pad, y, w-2*pad, h+2*dy(8))
		c.warnText = rect(pad+dx(10), y+dy(8), inner, h)
		y += h + 2*dy(8) + gap
	}
	x := pad
	for _, b := range c.buttons {
		move(b, x, y, dx(80), dy(28))
		x += dx(80) + dx(8)
	}
	c.height = y + dy(28) + pad
}

// paint draws a pop-up: everything but its buttons and its link.
func (c *cardWnd) paint() {
	var ps win.PAINTSTRUCT
	hdcW, err := c.hwnd.BeginPaint(&ps)
	if err != nil {
		return
	}
	defer c.hwnd.EndPaint(&ps)
	hdc := uintptr(hdcW)
	f := &c.p.fonts
	rc, _ := c.hwnd.GetClientRect()
	fillRect(hdc, rc, colors.line)
	fillRect(hdc, win.RECT{Left: 1, Top: 1, Right: rc.Right - 1, Bottom: rc.Bottom - 1}, colors.field)
	procSetBkMode.Call(hdc, 1) // TRANSPARENT
	text := func(font uintptr, color uint32, s string, r win.RECT, flags uintptr) {
		procSetTextColor.Call(hdc, uintptr(color))
		withFont(hdc, font, func() { drawText(hdc, s, &r, flags) })
	}
	size := int(c.icon.Right - c.icon.Left)
	if c.done != nil {
		color := colors.green
		if c.done.action == rule.Deny {
			color = colors.grey
		}
		drawIcon(hdc, c.p.shield(color, size), int(c.icon.Left), int(c.icon.Top), size)
		for _, word := range c.doneWords {
			font := f.text
			if word.bold {
				font = f.bold
			}
			text(font, colors.text, word.text, win.RECT{Left: int32(word.x), Top: int32(word.y), Right: rc.Right, Bottom: rc.Bottom}, dtSingleLine)
		}
		return
	}
	if c.card.publisher {
		drawIcon(hdc, c.p.shield(colors.amber, size), int(c.icon.Left), int(c.icon.Top), size)
		text(f.big, colors.text, c.card.title, c.title, dtSingleLine|dtEndEllipsis)
		text(f.small, colors.dim, c.card.subtitle, c.subtitle, dtSingleLine|dtEndEllipsis)
	} else {
		drawIcon(hdc, c.p.shield(colors.red, size), int(c.icon.Left), int(c.icon.Top), size)
		text(f.title, colors.text, c.card.title, c.title, dtSingleLine|dtEndEllipsis)
	}
	for i, row := range c.card.rows {
		color := colors.text
		if i == c.card.bad {
			color = colors.bad
		}
		text(f.text, colors.dim, row[0], c.labels[i], dtSingleLine)
		text(f.text, color, row[1], c.values[i], dtWordBreak|dtEditControl|dtEndEllipsis)
	}
	if c.card.warning != "" {
		fillRect(hdc, c.warning, colors.warnBack)
		text(f.text, colors.warnText, c.card.warning, c.warnText, dtWordBreak)
	}
}

// choose makes the choice of a button, and has the pop-up tell so.
func (c *cardWnd) choose(action rule.Action) {
	if c.done != nil || c.busy {
		return
	}
	c.busy = true
	done, ok := c.p.a.choose(c.entry, action, false)
	c.busy = false
	if c.hwnd == 0 {
		return
	}
	if !ok {
		c.p.sync()
		return
	}
	c.done = &done
	for _, b := range c.buttons {
		b.DestroyWindow()
	}
	c.buttons = nil
	c.linkFont = fontLike(1, 1, 400, "")
	c.link = c.child("SysLink", "<a>Undo</a>", cardUndo, c.linkFont)
	if darkMode {
		// The link in the colour of the accent, not in the blue that
		// Windows has for a light window.
		item := win.LITEM{Mask: co.LIF_ITEMINDEX | co.LIF_STATE, State: co.LIS_DEFAULTCOLORS, StateMask: co.LIS_DEFAULTCOLORS}
		c.link.SendMessage(lmSetItem, 0, win.LPARAM(unsafe.Pointer(&item)))
	}
	c.arrange()
	c.p.stack()
	redrawAll(c.hwnd)
	c.hwnd.SetTimer(cardTimer, int(doneTime/time.Millisecond))
}

// later hides the pop-up until the program tries again.
func (c *cardWnd) later() {
	p := c.p
	if c.done == nil {
		if len(p.quiet) >= 1024 {
			clear(p.quiet)
		}
		p.quiet[c.key] = time.Now().Add(monitor.LaterQuiet)
	}
	p.close(c)
	p.fill()
}

// undo takes the choice back. The program waits again, and asks again.
func (c *cardWnd) undo() {
	if c.done == nil {
		return
	}
	p, done := c.p, *c.done
	p.close(c)
	p.a.undo(done)
	if e, ok := p.a.tracker.Entry(done.entry.Key()); ok && p.find(e.Key()) == nil && p.a.cfg.Notify {
		p.queue = append([]string{e.Key()}, p.queue...)
	}
	p.fill()
}

func cardProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	h := win.HWND(hwnd)
	c := cardWnds[h]
	if c == nil {
		return h.DefWindowProc(co.WM(msg), win.WPARAM(wParam), win.LPARAM(lParam))
	}
	// What a click does runs after this message: it can take the pop-up
	// away.
	after := func(fn func()) {
		c.p.a.post(func() {
			if c.hwnd != 0 {
				fn()
			}
		})
	}
	switch co.WM(msg) {
	case co.WM_ERASEBKGND:
		return 1 // painting does it
	case co.WM_PAINT:
		c.paint()
		return 0
	case co.WM_COMMAND:
		id := int(wParam & 0xffff)
		if c.done != nil {
			if id == int(co.ID_CANCEL) { // Esc
				after(c.later)
			}
			return 0
		}
		if time.Since(c.shown) < guardTime {
			return 0
		}
		switch id {
		case cardAllow:
			after(func() { c.choose(rule.Allow) })
		case cardBlock:
			after(func() { c.choose(rule.Deny) })
		case cardLater, int(co.ID_CANCEL):
			after(c.later)
		}
		return 0
	case co.WM_NOTIFY:
		// lParam points to the notification (the cast keeps go vet quiet).
		hdr := *(**win.NMHDR)(unsafe.Pointer(&lParam))
		if hdr.HWndFrom == c.link && c.link != 0 && (co.NM(hdr.Code) == co.NM_CLICK || co.NM(hdr.Code) == co.NM_RETURN) {
			after(c.undo)
		}
		return 0
	case co.WM_CTLCOLORSTATIC, co.WM_CTLCOLORBTN:
		color := colors.text
		if win.HWND(lParam) == c.link && darkMode {
			color = colors.accent
		}
		procSetTextColor.Call(wParam, uintptr(color))
		procSetBkColor.Call(wParam, uintptr(colors.field))
		return solidBrush(colors.field)
	case co.WM_TIMER:
		if wParam == cardTimer {
			h.KillTimer(cardTimer)
			after(c.later)
		}
		return 0
	case co.WM_LBUTTONUP:
		// A click next to the buttons shows the program in the window.
		if c.done == nil && time.Since(c.shown) >= guardTime {
			after(func() {
				c.p.a.showWindow()
				c.p.a.view.selectBlocked(c.key)
			})
		}
		return 0
	case co.WM_CLOSE:
		after(c.later)
		return 0
	}
	return h.DefWindowProc(co.WM(msg), win.WPARAM(wParam), win.LPARAM(lParam))
}
