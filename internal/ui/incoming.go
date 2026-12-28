//go:build windows

package ui

import (
	"strconv"
	"strings"

	"github.com/maussoft/sfw4win/internal/cli"
	"github.com/maussoft/sfw4win/internal/listen"
	"github.com/maussoft/sfw4win/internal/rule"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
)

// The tab of incoming connections: the firewall and what it does without
// a rule, the network interfaces, the rules as "sfw4win-cli status
// numbered" has them, and the programs that listen with who can reach
// them.

func (v *view) buildIncoming() {
	const p = tabIncoming
	v.lblFirewall = v.text(p, "Firewall", 0, 0)
	v.chkOn = v.box(p, co.BS_CHECKBOX)
	v.lblOn = v.text(p, "On", 0, co.SS_NOTIFY)
	v.lblIncoming = v.text(p, "Incoming", 0, 0)
	v.cmbIncoming = ui.NewComboBox(v.a.wnd, ui.OptsComboBox().Position(0, 0).Width(ui.DpiX(180)).Texts("Deny", "Allow"))
	v.pages[p] = append(v.pages[p], v.cmbIncoming)
	v.txtIncoming = v.text(p, "", lookDim, co.SS_ENDELLIPSIS)

	v.hdrIfaces = v.heading(p, "Interfaces")
	v.ifaces = v.list(p, "Name", "Address", "Kind", "State")

	v.hdrInRules = v.heading(p, "Rules")
	v.inRules = v.list(p, "#", "To", "Action", "From", "On interface")
	v.btnInAdd = v.button(p, "+ &Add…")
	v.btnInRemove = v.button(p, "− &Remove")
	v.btnInEdit = v.button(p, "&Edit…")
	v.txtCommand = v.text(p, cli.Name+" status numbered", lookDim, co.SS_RIGHT)

	v.hdrListen = v.heading(p, "Listening now")
	v.txtListen = v.text(p, "programs waiting for incoming connections on this computer", lookDim, co.SS_ENDELLIPSIS)
	v.listening = v.list(p, "Program", "Port", "Listening on", "Reachable from")
	v.btnListenAllow = v.button(p, "A&llow…")
	v.txtListenAllow = v.text(p, "opens the rule with program and port filled in", lookDim, co.SS_ENDELLIPSIS)
}

func (v *view) layoutIncoming(x, y, w, bottom int) {
	dx, dy := ui.DpiX, ui.DpiY
	gap, rowH, btnH, small := dx(8), dy(20), dy(28), dx(88)
	labelW, fieldH := dx(150), dy(24)

	move(v.lblFirewall.Hwnd(), x, y+dy(3), labelW, dy(18))
	move(v.chkOn.Hwnd(), x+labelW, y+dy(1), dx(18), dy(22))
	move(v.lblOn.Hwnd(), x+labelW+dx(22), y+dy(3), dx(60), dy(18))
	y += fieldH + dy(8)
	move(v.lblIncoming.Hwnd(), x, y+dy(3), labelW, dy(18))
	move(v.cmbIncoming.Hwnd(), x+labelW, y, dx(180), dy(200))
	move(v.txtIncoming.Hwnd(), x+labelW+dx(220), y+dy(3), w-labelW-dx(220), dy(18))
	y += fieldH + dy(14)

	// The interfaces get the room that they need, the other two lists
	// share what is left.
	rows := min(max(len(v.a.ifaces), 2), 5)
	ifacesH := headerHeight(v.ifaces) + rows*rowHeight(v.ifaces) + dy(6)
	fixed := 3*(rowH+dy(6)) + ifacesH + dy(14) + 2*(dy(6)+btnH) + dy(14)
	rest := max(bottom-y-fixed, dy(150))
	rulesH := rest / 2
	listenH := rest - rulesH

	move(v.hdrIfaces.Hwnd(), x, y, w, rowH)
	y += rowH + dy(6)
	move(v.ifaces.Hwnd(), x, y, w, ifacesH)
	v.spread(v.ifaces, w, 22, 22, 18, 0)
	y += ifacesH + dy(14)

	move(v.hdrInRules.Hwnd(), x, y, w, rowH)
	y += rowH + dy(6)
	move(v.inRules.Hwnd(), x, y, w, rulesH)
	v.spread(v.inRules, w, -40, 18, 13, 22, 0)
	y += rulesH + dy(6)
	bx := x
	for _, b := range []*ui.Button{v.btnInAdd, v.btnInRemove, v.btnInEdit} {
		move(b.Hwnd(), bx, y, small, btnH)
		bx += small + gap
	}
	move(v.txtCommand.Hwnd(), bx, y+dy(6), x+w-bx, dy(18))
	y += btnH + dy(14)

	hw := v.textWidth(v.hdrListen, v.headingFont)
	move(v.hdrListen.Hwnd(), x, y, hw, rowH)
	move(v.txtListen.Hwnd(), x+hw+gap, y, w-hw-gap, rowH)
	y += rowH + dy(6)
	move(v.listening.Hwnd(), x, y, w, listenH)
	v.spread(v.listening, w, 18, 12, 28, 0)
	y += listenH + dy(6)
	move(v.btnListenAllow.Hwnd(), x, y, small, btnH)
	move(v.txtListenAllow.Hwnd(), x+small+gap, y+dy(6), w-small-gap, dy(18))
}

func (v *view) eventsIncoming() {
	a := v.a
	toggle := func() {
		if a.fwErr == nil {
			a.setEnabled(!a.settings.Enabled())
		}
	}
	v.chkOn.On().BnClicked(toggle)
	v.lblOn.On().StnClicked(toggle)
	v.cmbIncoming.On().CbnSelChange(func() {
		action := rule.Deny
		if v.cmbIncoming.SelectedIndex() == 1 {
			action = rule.Allow
		}
		a.setIncoming(action)
	})

	// What is not there, or does nothing, has a lighter colour.
	tint(v.ifaces, func(row, col int) uint32 {
		if row < len(a.ifaces) {
			if i := a.ifaces[row]; (col == 1 && i.Address() == "") || (col == 3 && !i.Up) {
				return colors.dim
			}
		}
		return colors.text
	})
	tint(v.inRules, func(row, col int) uint32 {
		if row < len(v.inList) && v.inList[row].rule.Disabled {
			return colors.dim
		}
		return colors.text
	})
	tint(v.listening, func(row, col int) uint32 {
		if col == 3 && row < len(v.nobody) && v.nobody[row] {
			return colors.dim
		}
		return colors.text
	})

	v.inRules.On().LvnItemChanged(func(_ *win.NMLISTVIEW) { v.selectionChanged() })
	v.inRules.On().NmDblClk(func(_ *win.NMITEMACTIVATE) { v.editIncoming() })
	v.inRules.On().NmRClick(func(_ *win.NMITEMACTIVATE) { v.incomingMenu() })
	v.inRules.On().LvnKeyDown(func(p *win.NMLVKEYDOWN) {
		if p.WVKey == co.VK_DELETE {
			v.removeIncoming()
		}
	})
	v.btnInAdd.On().BnClicked(a.addIncoming)
	v.btnInRemove.On().BnClicked(v.removeIncoming)
	v.btnInEdit.On().BnClicked(v.editIncoming)

	v.listening.On().LvnItemChanged(func(_ *win.NMLISTVIEW) { v.selectionChanged() })
	v.listening.On().NmDblClk(func(_ *win.NMITEMACTIVATE) { v.allowListener() })
	v.listening.On().NmRClick(func(_ *win.NMITEMACTIVATE) { v.listenMenu() })
	v.btnListenAllow.On().BnClicked(v.allowListener)
}

// fillIncoming shows the firewall, the network and the programs that
// listen in the tab.
func (v *view) fillIncoming() {
	a := v.a
	ok := a.fwErr == nil
	v.chkOn.SetCheck(ok && a.settings.Enabled())
	v.chkOn.Hwnd().EnableWindow(ok)
	v.cmbIncoming.Hwnd().EnableWindow(ok)
	action, text := a.settings.Default(rule.In), ""
	if ok {
		text = incomingText(action)
	}
	if want := int(boolArg(action == rule.Allow)); v.cmbIncoming.SelectedIndex() != want {
		v.cmbIncoming.SelectIndex(want)
	}
	setText(v.txtIncoming.Hwnd(), text)

	keys := make([]string, len(a.ifaces))
	rows := make([][]string, len(a.ifaces))
	for i, iface := range a.ifaces {
		row := ifaceRow(iface)
		keys[i], rows[i] = strings.Join(row[:], "|"), row[:]
	}
	grew := len(keys) != len(v.ifaceKeys)
	v.fill(v.ifaces, &v.ifaceKeys, keys, rows, nil, nil)

	v.inList = v.inList[:0]
	for i, r := range a.rules {
		if r.Dir == rule.In {
			v.inList = append(v.inList, numbered{n: i + 1, rule: r})
		}
	}
	keys = make([]string, len(v.inList))
	rows = make([][]string, len(v.inList))
	for i, it := range v.inList {
		row := incomingRow(it.n, it.rule)
		keys[i], rows[i] = it.rule.String()+"|"+strconv.FormatBool(it.rule.Disabled)+"|"+row[0], row[:]
	}
	v.fill(v.inRules, &v.inKeys, keys, rows, nil, nil)

	v.listeners = a.listeners
	v.nobody = make([]bool, len(v.listeners))
	v.windows = make([]bool, len(v.listeners))
	keys = make([]string, len(v.listeners))
	rows = make([][]string, len(v.listeners))
	for i, l := range v.listeners {
		r := listen.Reachable(l, a.rules, a.others, a.ifaces, a.settings)
		reach, nobody := reachText(r, a.rules)
		row := listenRow(l, a.ifaces, reach)
		keys[i], rows[i], v.nobody[i], v.windows[i] = l.Key(), row[:], nobody, r.Who == listen.Foreign
	}
	v.selectedIncoming() // the button may have to say Block instead
	v.fill(v.listening, &v.listenKeys, keys, rows, nil, nil)
	if grew && v.tab == tabIncoming {
		v.layout() // the list of interfaces is as high as its rows
	}
}

// inRule is the selected incoming rule.
func (v *view) inRule() (rule.Rule, bool) {
	if i := selectedIndex(v.inRules); i >= 0 && i < len(v.inList) {
		return v.inList[i].rule, true
	}
	return rule.Rule{}, false
}

// listener is the selected program that listens.
func (v *view) listener() (listen.Listener, bool) {
	if i := selectedIndex(v.listening); i >= 0 && i < len(v.listeners) {
		return v.listeners[i], true
	}
	return listen.Listener{}, false
}

func (v *view) selectedIncoming() {
	_, ok := v.inRule()
	v.btnInRemove.Hwnd().EnableWindow(ok)
	v.btnInEdit.Hwnd().EnableWindow(ok)
	// What listens for this computer only needs no rule.
	l, ok := v.listener()
	v.btnListenAllow.Hwnd().EnableWindow(ok && !l.Local())
	text := "A&llow…"
	if v.listenerBlock() {
		text = "B&lock…"
	}
	setText(v.btnListenAllow.Hwnd(), text)
}

// listenerBlock reports whether the selected program that listens gets a
// block rule proposed: a rule of Windows lets connections in to it, and
// only a rule that blocks stops them.
func (v *view) listenerBlock() bool {
	i := selectedIndex(v.listening)
	return i >= 0 && i < len(v.windows) && v.windows[i]
}

func (v *view) removeIncoming() {
	if r, ok := v.inRule(); ok {
		v.a.removeRule(r)
	}
}

// editIncoming shows the form of the selected rule.
func (v *view) editIncoming() {
	if r, ok := v.inRule(); ok {
		v.a.editRule(r)
	}
}

// allowListener shows the form for a rule for the selected program that
// listens: one that lets connections in, or one that blocks them when a
// rule of Windows lets them in.
func (v *view) allowListener() {
	if l, ok := v.listener(); ok && !l.Local() {
		v.a.listenerRule(l, v.listenerBlock())
	}
}

func (v *view) incomingMenu() {
	_, ok := v.inRule()
	items := []menuItem{
		{id: cmdEdit, text: "&Edit…\tEnter", enabled: ok, bold: true},
		{id: cmdRemove, text: "&Remove\tDel", enabled: ok},
		{},
		{id: cmdAdd, text: "&Add…", enabled: true},
	}
	pos, _ := win.GetCursorPos()
	switch popupMenu(v.a.wnd.Hwnd(), items, pos, false) {
	case cmdEdit:
		v.editIncoming()
	case cmdRemove:
		v.removeIncoming()
	case cmdAdd:
		v.a.addIncoming()
	}
}

func (v *view) listenMenu() {
	l, ok := v.listener()
	can, block := ok && !l.Local(), v.listenerBlock()
	allow, deny := "A&llow…", "B&lock…"
	if block {
		deny += "\tEnter"
	} else {
		allow += "\tEnter"
	}
	items := []menuItem{
		{id: cmdListenAllow, text: allow, enabled: can, bold: !block},
		{id: cmdListenBlock, text: deny, enabled: can, bold: block},
		{},
		{id: cmdCopyPath, text: "&Copy the path", enabled: ok && strings.Contains(l.Program, `\`)},
	}
	pos, _ := win.GetCursorPos()
	switch popupMenu(v.a.wnd.Hwnd(), items, pos, false) {
	case cmdListenAllow:
		v.a.listenerRule(l, false)
	case cmdListenBlock:
		v.a.listenerRule(l, true)
	case cmdCopyPath:
		copyText(v.a.wnd.Hwnd(), l.Program)
	}
}
