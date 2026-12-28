//go:build windows

package ui

import (
	"strings"
	"time"

	"github.com/maussoft/sfw4win/internal/monitor"
	"github.com/maussoft/sfw4win/internal/rule"
	"github.com/maussoft/sfw4win/internal/sign"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
)

// The tab of outgoing connections: whether programs need a rule to
// connect out, the programs that were blocked and wait for a choice, and
// the rules.

const modeText = "A program with no Allow or Block rule is blocked and you get a pop-up, every time it tries again, until you choose. " +
	"Later only hides the pop-up."

func (v *view) buildOutgoing() {
	const p = tabOutgoing
	v.hdrMode = v.heading(p, "Programs that connect out")
	v.radAllow = v.box(p, co.BS_RADIOBUTTON)
	v.lblAllow = v.text(p, "Allow all", 0, co.SS_NOTIFY)
	v.radBlock = v.box(p, co.BS_RADIOBUTTON)
	v.lblBlock = v.text(p, "Block, unless a rule allows it, and ask about new programs", 0, co.SS_NOTIFY)
	v.txtMode = v.text(p, modeText, lookDim, 0)

	v.hdrWaiting = v.heading(p, "Waiting for you")
	v.txtWaiting = v.text(p, "", lookDim, 0)
	v.waiting = v.list(p, "Program", "Why it is here", "Wanted to reach", "Last")
	v.hint = ui.NewStatic(v.a.wnd, ui.OptsStatic().Text("").Position(0, 0).Size(ui.Dpi(400, 80)).
		CtrlStyle(co.SS_CENTER|co.SS_NOPREFIX).WndStyle(co.WS_CHILD))
	v.btnAllow = v.button(p, "&Allow")
	v.btnBlock = v.button(p, "&Block")
	v.btnLater = v.button(p, "&Later")
	v.txtNote = v.text(p, "", lookDim, co.SS_RIGHT|co.SS_ENDELLIPSIS)

	v.hdrRules = v.heading(p, "Rules")
	v.rules = v.list(p, "Program or publisher", "Outgoing", "Details")
	v.btnRuleAllow = v.button(p, "A&llow")
	v.btnRuleBlock = v.button(p, "Bl&ock")
	v.btnRuleRemove = v.button(p, "&Remove")
	v.btnRuleAdd = v.button(p, "Add &program…")
	v.btnMore = v.button(p, "&More…")
}

func (v *view) layoutOutgoing(x, y, w, bottom int) {
	dx, dy := ui.DpiX, ui.DpiY
	gap, rowH, btnH, small := dx(8), dy(20), dy(28), dx(88)

	move(v.hdrMode.Hwnd(), x, y, w, rowH)
	y += rowH + dy(6)
	rx := x
	for _, row := range []struct {
		box  *ui.CheckBox
		text *ui.Static
	}{{v.radAllow, v.lblAllow}, {v.radBlock, v.lblBlock}} {
		tw := v.textWidth(row.text, v.font)
		move(row.box.Hwnd(), rx, y, dx(18), dy(22))
		move(row.text.Hwnd(), rx+dx(22), y+dy(3), tw, dy(18))
		rx += dx(22) + tw + dx(22)
	}
	y += dy(22) + dy(6)
	modeH := max(wrapped(v.font, modeText, w), dy(16)) + dy(2)
	move(v.txtMode.Hwnd(), x, y, w, modeH)
	y += modeH + dy(14)

	// What is left is for the two lists.
	fixed := 2*(rowH+dy(6)) + 2*(dy(6)+btnH) + dy(14)
	rest := max(bottom-y-fixed, dy(160))
	waitH := rest * 45 / 100
	rulesH := rest - waitH

	hw := v.textWidth(v.hdrWaiting, v.headingFont)
	move(v.hdrWaiting.Hwnd(), x, y, hw, rowH)
	move(v.txtWaiting.Hwnd(), x+hw+gap, y, w-hw-gap, rowH)
	y += rowH + dy(6)
	move(v.waiting.Hwnd(), x, y, w, waitH)
	v.hintArea = win.RECT{Left: int32(x), Top: int32(y), Right: int32(x + w), Bottom: int32(y + waitH)}
	v.placeHint()
	v.spread(v.waiting, w, 22, 34, 30, 0)
	y += waitH + dy(6)
	bx := x
	for _, b := range []*ui.Button{v.btnAllow, v.btnBlock, v.btnLater} {
		move(b.Hwnd(), bx, y, small, btnH)
		bx += small + gap
	}
	move(v.txtNote.Hwnd(), bx, y+dy(6), x+w-bx, dy(18))
	y += btnH + dy(14)

	move(v.hdrRules.Hwnd(), x, y, w, rowH)
	y += rowH + dy(6)
	move(v.rules.Hwnd(), x, y, w, rulesH)
	v.spread(v.rules, w, 30, 16, 0)
	y += rulesH + dy(6)
	bx = x
	for _, b := range []*ui.Button{v.btnRuleAllow, v.btnRuleBlock, v.btnRuleRemove} {
		move(b.Hwnd(), bx, y, small, btnH)
		bx += small + gap
	}
	move(v.btnRuleAdd.Hwnd(), bx, y, dx(124), btnH)
	move(v.btnMore.Hwnd(), x+w-small, y, small, btnH)
}

func (v *view) eventsOutgoing() {
	a := v.a
	block := func(on bool) func() {
		return func() {
			if a.fwErr == nil && on != v.blockingChecked() {
				a.setBlocking(on)
			}
		}
	}
	v.radAllow.On().BnClicked(block(false))
	v.lblAllow.On().StnClicked(block(false))
	v.radBlock.On().BnClicked(block(true))
	v.lblBlock.On().StnClicked(block(true))

	// The programs that wait.
	v.waiting.On().LvnItemChanged(func(_ *win.NMLISTVIEW) { v.selectionChanged() })
	v.waiting.On().NmRClick(func(_ *win.NMITEMACTIVATE) { v.waitingMenu() })
	v.waiting.On().NmDblClk(func(_ *win.NMITEMACTIVATE) { v.details() })
	v.waiting.On().LvnKeyDown(func(p *win.NMLVKEYDOWN) {
		if p.WVKey == co.VK_DELETE {
			v.later()
		}
	})
	v.btnAllow.On().BnClicked(func() { v.decide(rule.Allow, false) })
	v.btnBlock.On().BnClicked(func() { v.decide(rule.Deny, false) })
	v.btnLater.On().BnClicked(v.later)

	// The rules.
	v.rules.On().LvnItemChanged(func(_ *win.NMLISTVIEW) { v.ruleSelected() })
	v.rules.On().NmRClick(func(_ *win.NMITEMACTIVATE) { v.ruleMenu() })
	v.rules.On().NmDblClk(func(_ *win.NMITEMACTIVATE) { v.ruleDetails() })
	v.rules.On().LvnKeyDown(func(p *win.NMLVKEYDOWN) {
		if p.WVKey == co.VK_DELETE {
			v.removeRule()
		}
	})
	// The headings have the colour of the accent, and the details matter
	// less than what they are the details of.
	tint(v.rules, func(row, col int) uint32 {
		switch {
		case row < len(v.items) && v.items[row].heading != "":
			return colors.accent
		case col == 2:
			return colors.dim
		}
		return colors.text
	})
	v.btnRuleAllow.On().BnClicked(func() { v.setAction(rule.Allow) })
	v.btnRuleBlock.On().BnClicked(func() { v.setAction(rule.Deny) })
	v.btnRuleRemove.On().BnClicked(v.removeRule)
	v.btnRuleAdd.On().BnClicked(v.addProgram)
	v.btnMore.On().BnClicked(func() {
		// Above the button: it is at the bottom of the window.
		rc, _ := v.btnMore.Hwnd().GetWindowRect()
		a.menu(win.POINT{X: rc.Left, Y: rc.Top}, false)
	})
}

// blockingChecked reports whether every kind of network blocks outgoing
// connections without a rule.
func (v *view) blockingChecked() bool {
	a := v.a
	return a.fwErr == nil && a.settings.Enabled() && a.settings.Default(rule.Out) == rule.Deny
}

// fillOutgoing shows the firewall and the monitor in the tab.
func (v *view) fillOutgoing() {
	a := v.a
	// When the kinds of network differ neither is true.
	v.radAllow.SetCheck(a.fwErr == nil && !a.blocking())
	v.radBlock.SetCheck(v.blockingChecked())
	v.radAllow.Hwnd().EnableWindow(a.fwErr == nil)
	v.radBlock.Hwnd().EnableWindow(a.fwErr == nil)

	now := time.Now()
	v.entries = a.tracker.Entries()
	keys := make([]string, len(v.entries))
	rows := make([][]string, len(v.entries))
	dots := make([]int, len(v.entries))
	for i, e := range v.entries {
		row := waitingRow(e, now)
		if !e.CheckFirst(now) {
			dots[i] = 1 // grey
		}
		keys[i], rows[i] = e.Key()+"|"+itoa(dots[i]), row[:]
	}
	v.fill(v.waiting, &v.entryKeys, keys, rows, func(row int) int { return dots[row] }, nil)
	setText(v.txtWaiting.Hwnd(), waitingText(len(v.entries)))

	v.items = outgoingItems(a.rules, a.trusted)
	keys = make([]string, len(v.items))
	rows = make([][]string, len(v.items))
	for i, it := range v.items {
		row := it.row()
		keys[i], rows[i] = it.key(), row[:]
	}
	v.fill(v.rules, &v.itemKeys, keys, rows, nil, func(row int) bool { return v.items[row].heading != "" })

	// Instead of an empty list: why it is empty.
	hint := ""
	if len(v.entries) == 0 {
		switch {
		case a.fwErr != nil:
			hint = "Cannot read the firewall of Windows.\n\n" + a.fwErr.Error()
		case !a.blocking():
			hint = "Every program can connect out, so no program waits here.\n\n" +
				"Choose Block above to let a program connect only when a rule allows it. A program without a rule is then blocked, and waits here until you allow or block it."
		case a.monErr != nil:
			hint = "Cannot see what the firewall of Windows blocks.\n\n" + a.monErr.Error()
		default:
			hint = "No program waits for you.\n\n" +
				"A program without a rule is blocked when it connects, and then appears here and in a pop-up."
			if a.session != nil {
				hint += "\n\n" + statsText(a.seen)
			}
		}
	}
	if old, _ := v.hint.Hwnd().GetWindowText(); old != hint {
		setText(v.hint.Hwnd(), hint)
		v.placeHint()
	}
	v.showHint()
}

// placeHint puts the text in the middle of the place of the list, as high
// as its lines and never over the buttons under it.
func (v *view) placeHint() {
	text, _ := v.hint.Hwnd().GetWindowText()
	a := v.hintArea
	margin := ui.DpiX(30)
	w, room := int(a.Right-a.Left)-2*margin, int(a.Bottom-a.Top)
	h := min(wrapped(v.font, text, w)+ui.DpiY(2), room)
	move(v.hint.Hwnd(), int(a.Left)+margin, int(a.Top)+(room-h)/2, w, h)
}

// showHint shows the list of programs that wait, or the text that tells
// why there are none.
func (v *view) showHint() {
	text, _ := v.hint.Hwnd().GetWindowText()
	out := v.tab == tabOutgoing
	show(v.waiting.Hwnd(), out && text == "")
	show(v.hint.Hwnd(), out && text != "")
}

// selectBlocked shows a program that waits, by its key, for the user who
// clicked its pop-up.
func (v *view) selectBlocked(key string) {
	v.showTab(tabOutgoing)
	for i, e := range v.entries {
		if e.Key() == key && key != "" {
			v.waiting.Item(i).Select(true).Focus()
			v.waiting.Hwnd().SendMessage(co.LVM_ENSUREVISIBLE, win.WPARAM(i), 0)
			v.waiting.Hwnd().SetFocus()
			return
		}
	}
}

// entry is the selected program that waits.
func (v *view) entry() (monitor.Entry, bool) {
	if i := selectedIndex(v.waiting); i >= 0 && i < len(v.entries) && shown(v.waiting.Hwnd()) {
		return v.entries[i], true
	}
	return monitor.Entry{}, false
}

// item is the selected line of the list of rules, when it is not a
// heading.
func (v *view) item() (outItem, bool) {
	if i := selectedIndex(v.rules); i >= 0 && i < len(v.items) && v.items[i].heading == "" {
		return v.items[i], true
	}
	return outItem{}, false
}

// ruleSelected runs when another line of the rules is selected. A
// heading cannot be: the selection goes on to the line after it, or to
// the one before it for who comes from below.
func (v *view) ruleSelected() {
	if v.filling {
		return
	}
	i := selectedIndex(v.rules)
	switch {
	case i < 0 || i >= len(v.items):
	case v.items[i].heading == "":
		v.lastItem = i
	default:
		next := i + 1
		if v.lastItem > i && i > 0 {
			next = i - 1
		}
		// Not while the list tells of the change.
		v.a.wnd.UiThread(func() {
			if next < len(v.items) && selectedIndex(v.rules) == i {
				v.rules.Item(next).Select(true).Focus()
			}
		})
		return
	}
	v.selectionChanged()
}

func (v *view) selectedOutgoing() {
	e, ok := v.entry()
	for _, b := range []*ui.Button{v.btnAllow, v.btnBlock, v.btnLater} {
		b.Hwnd().EnableWindow(ok)
	}
	note := ""
	if ok {
		note = allowNote(e)
	}
	setText(v.txtNote.Hwnd(), note)

	it, any := v.item()
	isRule := any && it.publisher == ""
	v.btnRuleAllow.Hwnd().EnableWindow(isRule && (it.rule.Action != rule.Allow || it.rule.Disabled))
	v.btnRuleBlock.Hwnd().EnableWindow(isRule && (it.rule.Action != rule.Deny || it.rule.Disabled))
	v.btnRuleRemove.Hwnd().EnableWindow(any)
}

// --- the programs that wait ---

// decide makes the choice for the selected program: allow or block it.
// Allowing a program with a publisher that can be trusted trusts the
// publisher, unless only the program is to be allowed.
func (v *view) decide(action rule.Action, programOnly bool) {
	if e, ok := v.entry(); ok {
		v.a.choose(e, action, programOnly)
	}
}

// later takes the selected program off the list until it tries again.
func (v *view) later() {
	if e, ok := v.entry(); ok {
		v.a.later(e)
	}
}

// details shows what is known about the selected program.
func (v *view) details() {
	if e, ok := v.entry(); ok {
		showDetails(v.a.wnd, "Details of "+shorten(rule.Base(e.Program), 60), detailsText(e))
	}
}

// ruleDetails shows everything about the selected line of the rules.
func (v *view) ruleDetails() {
	it, ok := v.item()
	if !ok {
		return
	}
	title, file := it.publisher, fileFacts{}
	if title == "" {
		title = rule.Base(it.rule.Program)
		if title == "" {
			title = "the rule"
		}
		if path := it.rule.Program; strings.Contains(path, `\`) {
			restore := waitCursor() // checking the signature reads the whole file
			file = fileFacts{signer: sign.Publisher(path), created: monitor.Created(path)}
			restore()
		}
	}
	showDetails(v.a.wnd, "Details of "+shorten(title, 60), ruleDetailsText(it, file))
}

const (
	cmdAllow uint16 = 200 + iota
	cmdAllowOnly
	cmdBlock
	cmdLater
	cmdCopyPath
	cmdRemove
	cmdEdit
	cmdAdd
	cmdListenAllow
	cmdListenBlock
	cmdDetails

	cmdBlockProgram uint16 = 400 // and the ones after it: the programs of a publisher
)

// waitingMenu is the menu of a program that waits.
func (v *view) waitingMenu() {
	e, ok := v.entry()
	if !ok {
		return
	}
	name := menuText(shorten(rule.Base(e.Program), 40))
	var items []menuItem
	if e.CanTrust() {
		items = append(items,
			menuItem{id: cmdAllow, text: "&Allow all of " + menuText(shorten(e.Publisher, 40)), enabled: true},
			menuItem{id: cmdAllowOnly, text: "Allow &only " + name, enabled: true})
	} else {
		items = append(items, menuItem{id: cmdAllow, text: "&Allow " + name, enabled: true})
	}
	items = append(items,
		menuItem{id: cmdBlock, text: "&Block " + name, enabled: true},
		menuItem{},
		menuItem{id: cmdDetails, text: "&Details…\tEnter", enabled: true, bold: true},
		menuItem{id: cmdLater, text: "&Later\tDel", enabled: true})
	pos, _ := win.GetCursorPos()
	switch popupMenu(v.a.wnd.Hwnd(), items, pos, false) {
	case cmdAllow:
		v.a.choose(e, rule.Allow, false)
	case cmdAllowOnly:
		v.a.choose(e, rule.Allow, true)
	case cmdBlock:
		v.a.choose(e, rule.Deny, false)
	case cmdLater:
		v.a.later(e)
	case cmdDetails:
		v.details()
	}
}

// --- the rules ---

// setAction makes the selected rule allow or block.
func (v *view) setAction(action rule.Action) {
	if it, ok := v.item(); ok && it.publisher == "" {
		r := it.rule
		r.Action, r.Disabled = action, false
		v.a.addRule(r)
	}
}

// removeRule removes the selected rule, or the trust in the selected
// publisher.
func (v *view) removeRule() {
	switch it, ok := v.item(); {
	case !ok:
	case it.publisher != "":
		v.a.untrust(it.publisher)
	default:
		v.a.removeRule(it.rule)
	}
}

// addProgram asks for a program and allows its outgoing connections.
func (v *view) addProgram() {
	if path, ok := pickProgram(v.a.wnd.Hwnd()); ok {
		v.a.addProgram(path)
	}
}

// ruleMenu is the menu of a line of the rules. A publisher has the
// programs that got a rule through it: one of them can be blocked.
func (v *view) ruleMenu() {
	it, any := v.item()
	var items []menuItem
	if any && it.publisher != "" {
		var programs []menuItem
		for i, r := range it.programs {
			if i == 40 {
				break
			}
			programs = append(programs, menuItem{id: cmdBlockProgram + uint16(i), text: menuText(shorten(rule.Base(r.Program), 48)), enabled: true})
		}
		items = []menuItem{
			{id: cmdDetails, text: "&Details…\tEnter", enabled: true, bold: true},
			{},
			{id: cmdRemove, text: "&No longer trust " + menuText(shorten(it.publisher, 40)) + "\tDel", enabled: true},
			{id: cmdEdit, text: "&Block one of its programs", enabled: len(programs) > 0, sub: programs},
		}
	} else {
		r := it.rule
		items = []menuItem{
			{id: cmdDetails, text: "&Details…\tEnter", enabled: any, bold: true},
			{},
			{id: cmdAllow, text: "&Allow", enabled: any, checked: any && r.Action == rule.Allow && !r.Disabled},
			{id: cmdBlock, text: "&Block", enabled: any, checked: any && r.Action == rule.Deny && !r.Disabled},
			{},
			{id: cmdCopyPath, text: "&Copy the path", enabled: any && r.Program != ""},
			{id: cmdRemove, text: "&Remove\tDel", enabled: any},
		}
	}
	items = append(items, menuItem{}, menuItem{id: cmdAdd, text: "Add &program…", enabled: true})
	pos, _ := win.GetCursorPos()
	switch id := popupMenu(v.a.wnd.Hwnd(), items, pos, false); {
	case id == cmdAllow:
		v.setAction(rule.Allow)
	case id == cmdBlock:
		v.setAction(rule.Deny)
	case id == cmdDetails:
		v.ruleDetails()
	case id == cmdCopyPath:
		copyText(v.a.wnd.Hwnd(), it.rule.Program)
	case id == cmdRemove:
		v.removeRule()
	case id == cmdAdd:
		v.addProgram()
	case id >= cmdBlockProgram && int(id-cmdBlockProgram) < len(it.programs):
		// It keeps the name of its publisher, and is a rule of the user
		// from now on.
		r := it.programs[id-cmdBlockProgram]
		r.Action = rule.Deny
		v.a.addRule(r)
	}
}
