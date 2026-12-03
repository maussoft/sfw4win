//go:build windows

package ui

import (
	"slices"
	"strconv"
	"strings"

	"github.com/mevdschee/sfw4win/internal/monitor"
	"github.com/mevdschee/sfw4win/internal/rule"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"github.com/rodrigocfd/windigo/x/cosh"
	"github.com/rodrigocfd/windigo/x/winsh"
)

func itoa(n int) string { return strconv.Itoa(n) }

// view is what is in the window: two switches, the list of blocked
// programs with its buttons, the list of rules (incoming and outgoing)
// with its buttons and a line that tells how the firewall is set.
type view struct {
	a *App

	chkBlocking, chkNotify *ui.CheckBox
	lblBlocking, lblNotify *ui.Static

	hdrBlocked *ui.Static
	blocked    *ui.ListView
	hint       *ui.Static // instead of the list while it is empty
	btnAllow   *ui.Button
	btnBlock   *ui.Button
	btnDismiss *ui.Button
	btnTrust   *ui.Button // allow all from its publisher

	hdrRules      *ui.Static
	rules         *ui.ListView
	btnRuleAllow  *ui.Button
	btnRuleBlock  *ui.Button
	btnRuleRemove *ui.Button
	btnRuleEdit   *ui.Button
	btnRuleAdd    *ui.Button // a program, for outgoing connections
	btnRuleAddIn  *ui.Button // a port, for incoming connections
	btnMore       *ui.Button
	status        *ui.Static

	// The rows of the lists, and what tells them apart.
	entries     []monitor.Entry
	entryKeys   []string
	items       []ruleItem
	ruleKeys    []string
	filling     bool
	headingFont uintptr
}

// ruleItem is a line of the list of rules: a trusted publisher, or a rule.
type ruleItem struct {
	publisher string
	rule      rule.Rule
}

func (v *view) build(a *App) {
	v.a = a
	w := a.wnd
	// The place and size of everything is set by layout.
	check := func() *ui.CheckBox {
		return ui.NewCheckBox(w, ui.OptsCheckBox().Position(0, 0).Size(ui.Dpi(18, 20)))
	}
	// The text of a check box is a label of its own: a themed check box
	// draws its text black, also in dark mode.
	text := func(t string, style co.SS) *ui.Static {
		return ui.NewStatic(w, ui.OptsStatic().Text(t).Position(0, 0).Size(ui.Dpi(100, 20)).CtrlStyle(co.SS_NOPREFIX|style))
	}
	button := func(t string) *ui.Button {
		return ui.NewButton(w, ui.OptsButton().Text(t).Position(0, 0).Width(ui.DpiX(88)).Height(ui.DpiY(28)))
	}
	list := func() *ui.VarOptsListView {
		return ui.OptsListView().Position(0, 0).Size(ui.Dpi(400, 100)).
			CtrlStyle(co.LVS_REPORT | co.LVS_SHOWSELALWAYS | co.LVS_SINGLESEL | co.LVS_NOSORTHEADER).
			CtrlExStyle(co.LVS_EX_FULLROWSELECT | co.LVS_EX_DOUBLEBUFFER | co.LVS_EX_LABELTIP)
	}

	v.chkBlocking = check()
	v.lblBlocking = text("Block all outgoing connections, unless a rule allows them", co.SS_NOTIFY)
	v.chkNotify = check()
	v.lblNotify = text("Show a notification when a program is blocked", co.SS_NOTIFY)

	v.hdrBlocked = text("Blocked outgoing connections", 0)
	v.blocked = ui.NewListView(w, list().
		Column("Program", ui.DpiX(180)).
		Column("Signed by", ui.DpiX(180)).
		Column("Started by", ui.DpiX(180)).
		Column("To", ui.DpiX(165)).
		Column("Times", ui.DpiX(50)).
		Column("Last", ui.DpiX(70)))
	v.hint = ui.NewStatic(w, ui.OptsStatic().Text("").Position(0, 0).Size(ui.Dpi(400, 80)).
		CtrlStyle(co.SS_CENTER|co.SS_NOPREFIX).WndStyle(co.WS_CHILD))
	v.btnAllow = button("&Allow")
	v.btnBlock = button("&Block")
	v.btnDismiss = button("&Dismiss")
	v.btnTrust = button(publisherLabel(""))

	v.hdrRules = text("Rules", 0)
	v.rules = ui.NewListView(w, list().
		Column("Program, port or publisher", ui.DpiX(190)).
		Column("Action", ui.DpiX(130)).
		Column("Details", ui.DpiX(400)))
	v.btnRuleAllow = button("A&llow")
	v.btnRuleBlock = button("Bl&ock")
	v.btnRuleRemove = button("&Remove")
	v.btnRuleEdit = button("&Edit...")
	v.btnRuleAdd = button("Add &program...")
	v.btnRuleAddIn = button("Add &incoming...")
	v.btnMore = button("&More...")
	v.status = text("", co.SS_ENDELLIPSIS)
}

// create runs when the controls exist.
func (v *view) create() {
	h := v.a.wnd.Hwnd()
	lf := messageFont()
	lf.Weight = 600
	if v.headingFont = createFont(&lf); v.headingFont != 0 {
		for _, s := range []*ui.Static{v.hdrBlocked, v.hdrRules} {
			s.Hwnd().SendMessage(co.WM_SETFONT, win.WPARAM(v.headingFont), 1)
		}
	}
	themeWindow(h)
	if !darkMode {
		themeListView(v.blocked.Hwnd())
		themeListView(v.rules.Hwnd())
	}
}

func (v *view) destroy() {
	deleteObject(v.headingFont)
	v.headingFont = 0
}

// layout places the controls in the window.
func (v *view) layout() {
	rc, err := v.a.wnd.Hwnd().GetClientRect()
	if err != nil || v.status == nil || v.status.Hwnd() == 0 {
		return
	}
	dx, dy := ui.DpiX, ui.DpiY
	m, gap := dx(14), dx(8)
	w, h := int(rc.Right)-2*m, int(rc.Bottom)
	btnH, rowH := dy(28), dy(22)

	y := dy(12)
	for _, row := range []struct {
		box  *ui.CheckBox
		text *ui.Static
	}{{v.chkBlocking, v.lblBlocking}, {v.chkNotify, v.lblNotify}} {
		move(row.box.Hwnd(), m, y, dx(18), rowH)
		move(row.text.Hwnd(), m+dx(22), y+dy(2), w-dx(22), rowH-dy(2))
		y += rowH + dy(4)
	}
	y += dy(8)

	// The line at the bottom, and what is left for the two lists.
	statusY := h - dy(10) - rowH
	fixed := 2*(rowH+dy(2)) + 2*(dy(8)+btnH) + dy(16) + dy(10)
	rest := max(statusY-y-fixed, dy(120))
	blockedH := rest * 55 / 100
	rulesH := rest - blockedH

	move(v.hdrBlocked.Hwnd(), m, y, w, rowH)
	y += rowH + dy(2)
	move(v.blocked.Hwnd(), m, y, w, blockedH)
	move(v.hint.Hwnd(), m+dx(30), y+max(dy(24), blockedH/2-dy(44)), w-dx(60), max(blockedH-dy(30), 0))
	v.fit(v.blocked, w, 2, dx(110), []int{dx(180), dx(180), 0, dx(165), dx(50), dx(70)})
	y += blockedH + dy(8)
	small := dx(88)
	x := m
	for _, b := range []*ui.Button{v.btnAllow, v.btnBlock, v.btnDismiss} {
		move(b.Hwnd(), x, y, small, btnH)
		x += small + gap
	}
	move(v.btnTrust.Hwnd(), x, y, min(m+w-x, dx(340)), btnH)
	y += btnH + dy(16)

	move(v.hdrRules.Hwnd(), m, y, w, rowH)
	y += rowH + dy(2)
	move(v.rules.Hwnd(), m, y, w, rulesH)
	v.fit(v.rules, w, 2, dx(160), []int{dx(190), dx(130), 0})
	y += rulesH + dy(8)
	x = m
	for _, b := range []*ui.Button{v.btnRuleAllow, v.btnRuleBlock, v.btnRuleRemove, v.btnRuleEdit} {
		move(b.Hwnd(), x, y, small, btnH)
		x += small + gap
	}
	for _, b := range []*ui.Button{v.btnRuleAdd, v.btnRuleAddIn} {
		move(b.Hwnd(), x, y, dx(124), btnH)
		x += dx(124) + gap
	}
	move(v.btnMore.Hwnd(), m+w-small, y, small, btnH)
	move(v.status.Hwnd(), m, statusY, w, rowH)
}

// fit sizes the columns of a list like Explorer does: one column takes
// what the others leave, so that there is no horizontal scrollbar until
// the window gets really narrow.
func (v *view) fit(list *ui.ListView, listW, flex, minW int, widths []int) {
	rest := listW - ui.DpiX(26) // room for the vertical scrollbar
	for i, w := range widths {
		if i != flex {
			list.Col(i).SetWidth(w)
			rest -= w
		}
	}
	list.Col(flex).SetWidth(max(rest, minW))
}

func (v *view) events() {
	a := v.a
	v.chkBlocking.On().BnClicked(func() { a.setBlocking(v.chkBlocking.IsChecked()) })
	v.lblBlocking.On().StnClicked(func() {
		if enabled(v.chkBlocking.Hwnd()) {
			a.setBlocking(!v.chkBlocking.IsChecked())
		}
	})
	setNotify := func(on bool) {
		a.cfg.Notify = on
		a.saveSettings()
		a.show()
	}
	v.chkNotify.On().BnClicked(func() { setNotify(v.chkNotify.IsChecked()) })
	v.lblNotify.On().StnClicked(func() { setNotify(!a.cfg.Notify) })

	// The list of blocked programs.
	v.blocked.On().LvnItemChanged(func(_ *win.NMLISTVIEW) { v.selectionChanged() })
	v.blocked.On().NmDblClk(func(_ *win.NMITEMACTIVATE) { v.decide(rule.Allow) })
	v.blocked.On().NmRClick(func(_ *win.NMITEMACTIVATE) { v.blockedMenu() })
	v.blocked.On().LvnKeyDown(func(p *win.NMLVKEYDOWN) {
		if p.WVKey == co.VK_DELETE {
			v.dismiss()
		}
	})
	v.btnAllow.On().BnClicked(func() { v.decide(rule.Allow) })
	v.btnBlock.On().BnClicked(func() { v.decide(rule.Deny) })
	v.btnDismiss.On().BnClicked(v.dismiss)
	v.btnTrust.On().BnClicked(v.trust)

	// The list of rules.
	v.rules.On().LvnItemChanged(func(_ *win.NMLISTVIEW) { v.selectionChanged() })
	v.rules.On().NmDblClk(func(_ *win.NMITEMACTIVATE) { v.editRule() })
	v.rules.On().NmRClick(func(_ *win.NMITEMACTIVATE) { v.ruleMenu() })
	v.rules.On().LvnKeyDown(func(p *win.NMLVKEYDOWN) {
		if p.WVKey == co.VK_DELETE {
			v.removeRule()
		}
	})
	v.btnRuleAllow.On().BnClicked(func() { v.setAction(rule.Allow) })
	v.btnRuleBlock.On().BnClicked(func() { v.setAction(rule.Deny) })
	v.btnRuleRemove.On().BnClicked(v.removeRule)
	v.btnRuleEdit.On().BnClicked(v.editRule)
	v.btnRuleAdd.On().BnClicked(v.addProgram)
	v.btnRuleAddIn.On().BnClicked(a.addIncoming)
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

// show puts the state of the firewall and of the monitor in the controls.
func (v *view) show() {
	a := v.a
	v.chkBlocking.SetCheck(v.blockingChecked())
	v.chkBlocking.Hwnd().EnableWindow(a.fwErr == nil)
	v.chkNotify.SetCheck(a.cfg.Notify)

	v.entries = a.tracker.Entries()
	keys := make([]string, len(v.entries))
	rows := make([][]string, len(v.entries))
	for i, e := range v.entries {
		row := blockedRow(e)
		keys[i], rows[i] = e.Key(), row[:]
	}
	v.fill(v.blocked, &v.entryKeys, keys, rows)

	// The incoming rules first. Then what allows outgoing connections:
	// the trusted publishers, which are the widest rules, and the rules
	// of the programs.
	v.items = v.items[:0]
	for _, r := range a.rules {
		if r.Dir == rule.In {
			v.items = append(v.items, ruleItem{rule: r})
		}
	}
	for _, name := range a.trusted {
		v.items = append(v.items, ruleItem{publisher: name})
	}
	for _, r := range a.rules {
		if r.Dir != rule.In {
			v.items = append(v.items, ruleItem{rule: r})
		}
	}
	keys = make([]string, len(v.items))
	rows = make([][]string, len(v.items))
	for i, it := range v.items {
		if it.publisher != "" {
			row := publisherRow(it.publisher)
			keys[i], rows[i] = "publisher|"+it.publisher, row[:]
			continue
		}
		row := ruleRow(it.rule)
		keys[i], rows[i] = it.rule.String()+"|"+it.rule.SignedBy+"|"+strconv.FormatBool(it.rule.Disabled), row[:]
	}
	v.fill(v.rules, &v.ruleKeys, keys, rows)

	// Instead of an empty list: why it is empty.
	hint := ""
	if len(v.entries) == 0 {
		switch {
		case a.fwErr != nil:
			hint = "Cannot read the firewall of Windows.\n\n" + a.fwErr.Error()
		case !a.blocking():
			hint = "Outgoing connections are allowed, so there is nothing to show here.\n\n" +
				"Check the box above to block every program that has no rule. The programs that are blocked then appear in this list, where you can allow them."
		case a.monErr != nil:
			hint = "Cannot see what the firewall of Windows blocks.\n\n" + a.monErr.Error()
		default:
			hint = "No program was blocked since " + appName + " started.\n\n" +
				"A program that is blocked appears here, and one click allows it. Its first connection fails: let the program try again after you allowed it."
			if a.session != nil {
				hint += "\n\n" + statsText(a.seen)
			}
		}
	}
	setText(v.hint.Hwnd(), hint)
	show(v.blocked.Hwnd(), hint == "")
	show(v.hint.Hwnd(), hint != "")

	heading := "Blocked outgoing connections"
	if n := len(v.entries); n > 0 {
		heading += " (" + itoa(n) + ")"
	}
	setText(v.hdrBlocked.Hwnd(), heading)
	setText(v.status.Hwnd(), v.statusText())
	v.selectionChanged()
}

// statusText tells how the firewall of Windows is set.
func (v *view) statusText() string {
	a := v.a
	if a.fwErr != nil {
		return "The firewall of Windows cannot be read."
	}
	s := a.settings
	on := 0
	for _, p := range s.Profiles {
		if p.Enabled {
			on++
		}
	}
	text := ""
	switch {
	case on == 0:
		return "The firewall of Windows is switched off: nothing is blocked. Switch it on with \"" + appName + " enable\"."
	case on < len(s.Profiles):
		text = "The firewall of Windows is on for some kinds of network."
	default:
		text = "The firewall of Windows is on."
	}
	action := func(a rule.Action) string {
		if a == rule.Deny {
			return "blocked"
		}
		return "allowed"
	}
	text += " Without a rule, incoming connections are " + action(s.Default(rule.In)) + " and outgoing connections " + action(s.Default(rule.Out)) + "."
	if s.Mixed() {
		text += " The kinds of network differ: see \"" + appName + " status verbose\"."
	}
	if a.opts.Demo {
		text = "Demo: nothing here is real. " + text
	}
	return text
}

// fill shows rows in a list. The keys tell the rows apart: while they
// stay the same only the texts that changed are written, so that the list
// does not flicker and keeps its selection.
func (v *view) fill(list *ui.ListView, shown *[]string, keys []string, rows [][]string) {
	v.filling = true
	defer func() { v.filling = false }()
	if slices.Equal(*shown, keys) {
		for i, row := range rows {
			item := list.Item(i)
			for col, text := range row {
				if item.Text(col) != text {
					item.SetText(col, text)
				}
			}
		}
		return
	}
	// The row that was selected stays selected. When it is gone the row
	// that took its place is: the user goes through the list from the top.
	at := selectedIndex(list)
	if at >= 0 && at < len(*shown) {
		if i := slices.Index(keys, (*shown)[at]); i >= 0 {
			at = i
		}
	}
	at = min(at, len(keys)-1)
	list.SetRedraw(false)
	list.DeleteAllItems()
	for i, row := range rows {
		item := list.AddItem(row...)
		if i == at {
			item.Select(true).Focus()
		}
	}
	list.SetRedraw(true)
	*shown = slices.Clone(keys)
}

func selectedIndex(list *ui.ListView) int {
	if list.Hwnd() == 0 {
		return -1
	}
	if items := list.SelectedItems(); len(items) == 1 {
		return items[0].Index()
	}
	return -1
}

// selectBlocked selects a blocked program by its key, for the user who
// clicked its notification.
func (v *view) selectBlocked(key string) {
	for i, k := range v.entryKeys {
		if k == key && key != "" {
			v.blocked.Item(i).Select(true).Focus()
			v.blocked.Hwnd().SendMessage(co.LVM_ENSUREVISIBLE, win.WPARAM(i), 0)
			v.blocked.Hwnd().SetFocus()
			return
		}
	}
}

func (v *view) entry() (monitor.Entry, bool) {
	if i := selectedIndex(v.blocked); i >= 0 && i < len(v.entries) && shown(v.blocked.Hwnd()) {
		return v.entries[i], true
	}
	return monitor.Entry{}, false
}

// item is the selected line of the list of rules.
func (v *view) item() (ruleItem, bool) {
	if i := selectedIndex(v.rules); i >= 0 && i < len(v.items) {
		return v.items[i], true
	}
	return ruleItem{}, false
}

// rule is the selected rule, when the selected line is one.
func (v *view) rule() (rule.Rule, bool) {
	it, ok := v.item()
	return it.rule, ok && it.publisher == ""
}

// selectionChanged enables the buttons that have something to work on.
func (v *view) selectionChanged() {
	if v.filling {
		return
	}
	e, ok := v.entry()
	for _, b := range []*ui.Button{v.btnAllow, v.btnBlock, v.btnDismiss} {
		b.Hwnd().EnableWindow(ok)
	}
	publisher := ""
	if ok && e.CanTrust() {
		publisher = e.Publisher
	}
	setText(v.btnTrust.Hwnd(), publisherLabel(publisher))
	v.btnTrust.Hwnd().EnableWindow(publisher != "")

	r, isRule := v.rule()
	_, any := v.item()
	v.btnRuleAllow.Hwnd().EnableWindow(isRule && (r.Action != rule.Allow || r.Disabled))
	v.btnRuleBlock.Hwnd().EnableWindow(isRule && (r.Action != rule.Deny || r.Disabled))
	v.btnRuleRemove.Hwnd().EnableWindow(any)
	v.btnRuleEdit.Hwnd().EnableWindow(isRule && canEdit(r))
}

// --- the blocked programs ---

// decide makes a rule for the selected blocked program: allow or block
// it.
func (v *view) decide(action rule.Action) {
	if e, ok := v.entry(); ok {
		v.a.addRule(rule.ForProgram(action, e.Program))
	}
}

// trust trusts the publisher of the selected blocked program: it, and
// every other program with that signature, gets its rule without a
// question.
func (v *view) trust() {
	if e, ok := v.entry(); ok && e.CanTrust() {
		v.a.trust(e.Publisher)
	}
}

func (v *view) dismiss() {
	if e, ok := v.entry(); ok {
		v.a.dismiss(e)
	}
}

const (
	cmdAllow uint16 = 200 + iota
	cmdBlock
	cmdTrust
	cmdDismiss
	cmdCopyPath
	cmdRemove
	cmdEdit
	cmdAdd
	cmdAddIn
)

// blockedMenu is the menu of a blocked program.
func (v *view) blockedMenu() {
	e, ok := v.entry()
	if !ok {
		return
	}
	name := menuText(shorten(rule.Base(e.Program), 40))
	items := []menuItem{
		{id: cmdAllow, text: "&Allow " + name, enabled: true, bold: true},
		{id: cmdBlock, text: "&Block " + name, enabled: true},
	}
	if e.Publisher != "" {
		items = append(items, menuItem{id: cmdTrust, text: menuText(publisherLabel(e.Publisher)), enabled: e.CanTrust()})
	}
	items = append(items, menuItem{},
		menuItem{id: cmdCopyPath, text: "&Copy the path", enabled: true},
		menuItem{id: cmdDismiss, text: "&Dismiss\tDel", enabled: true})
	pos, _ := win.GetCursorPos()
	switch popupMenu(v.a.wnd.Hwnd(), items, pos, false) {
	case cmdAllow:
		v.decide(rule.Allow)
	case cmdBlock:
		v.decide(rule.Deny)
	case cmdTrust:
		v.a.trust(e.Publisher)
	case cmdDismiss:
		v.a.dismiss(e)
	case cmdCopyPath:
		copyText(v.a.wnd.Hwnd(), e.Program)
	}
}

// --- the rules ---

// setAction makes the selected rule allow or block.
func (v *view) setAction(action rule.Action) {
	if r, ok := v.rule(); ok {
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

// editRule shows the form of the selected rule, when it is an incoming
// rule that the form can show.
func (v *view) editRule() {
	if r, ok := v.rule(); ok && canEdit(r) {
		v.a.editRule(r)
	}
}

// addProgram asks for a program and allows its outgoing connections.
func (v *view) addProgram() {
	if path, ok := pickProgram(v.a.wnd.Hwnd()); ok {
		v.a.addProgram(path)
	}
}

func (v *view) ruleMenu() {
	r, ok := v.rule()
	_, any := v.item()
	items := []menuItem{
		{id: cmdAllow, text: "&Allow", enabled: ok, checked: ok && r.Action == rule.Allow && !r.Disabled},
		{id: cmdBlock, text: "&Block", enabled: ok, checked: ok && r.Action == rule.Deny && !r.Disabled},
		{id: cmdEdit, text: "&Edit...", enabled: ok && canEdit(r)},
		{},
		{id: cmdCopyPath, text: "&Copy the path", enabled: ok && r.Program != ""},
		{id: cmdRemove, text: "&Remove\tDel", enabled: any},
		{},
		{id: cmdAdd, text: "Add &program...", enabled: true},
		{id: cmdAddIn, text: "Add &incoming rule...", enabled: true},
	}
	pos, _ := win.GetCursorPos()
	switch popupMenu(v.a.wnd.Hwnd(), items, pos, false) {
	case cmdAllow:
		v.setAction(rule.Allow)
	case cmdBlock:
		v.setAction(rule.Deny)
	case cmdCopyPath:
		copyText(v.a.wnd.Hwnd(), r.Program)
	case cmdRemove:
		v.removeRule()
	case cmdEdit:
		v.editRule()
	case cmdAdd:
		v.addProgram()
	case cmdAddIn:
		v.a.addIncoming()
	}
}

// pickProgram shows a file dialog for a program.
func pickProgram(owner win.HWND) (string, bool) {
	rel := win.NewOleReleaser()
	defer rel.Release()

	var fod *winsh.IFileOpenDialog
	if err := win.CoCreateInstance(rel, &cosh.CLSID_FileOpenDialog, nil, co.CLSCTX_INPROC_SERVER, &fod); err != nil {
		return "", false
	}
	opts, _ := fod.GetOptions()
	_ = fod.SetOptions(opts | cosh.FOS_FORCEFILESYSTEM | cosh.FOS_FILEMUSTEXIST)
	_ = fod.SetTitle("Choose a program")
	_ = fod.SetFileTypes([]winsh.COMDLG_FILTERSPEC{{Name: "Programs (*.exe)", Spec: "*.exe"}, {Name: "All files", Spec: "*.*"}})
	if ok, _ := fod.Show(owner); !ok {
		return "", false
	}
	item, err := fod.GetResult(rel)
	if err != nil {
		return "", false
	}
	path, err := item.GetDisplayName(cosh.SIGDN_FILESYSPATH)
	return path, err == nil && strings.TrimSpace(path) != ""
}
