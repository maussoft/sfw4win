//go:build windows

package ui

import (
	"strings"
	"unsafe"

	"github.com/mevdschee/sfw4win/internal/cli"
	"github.com/mevdschee/sfw4win/internal/netif"
	"github.com/mevdschee/sfw4win/internal/rule"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
)

// The texts under the form, one for each of its tabs.
var formHints = [3]string{
	formPreset:   "Simple is for a port that you name yourself. Advanced has the program and the addresses too.",
	formSimple:   "Preset has SSH, Remote Desktop, file sharing, web server and more, like Gufw.",
	formAdvanced: "Empty is any. Ports are written as 22, or more of them as 80,443 or 6000:6007.",
}

const (
	fillID = 61 // the links that fill in an address

	lmSetItem = 0x0702 // LM_SETITEM
)

// ruleDialog shows the form for an incoming rule: what the command
// "sfw4win-cli allow in on Ethernet 22/tcp" makes. It has three tabs: a
// service to choose, a port to give, and every part of a rule. Under
// them it tells how the rule is typed. It returns false on cancel. A
// rule that makes no sense cannot leave the form.
func ruleDialog(parent ui.Parent, title, button string, f ruleForm, ifaces []netif.Interface) (rule.Rule, bool) {
	const (
		width  = 420
		lx     = 16            // the labels
		fx     = lx + 100 + 10 // the fields
		fw     = width - fx - lx
		fieldH = 24
		step   = fieldH + 12
	)
	dx, dy := ui.DpiX, ui.DpiY
	lk := &looks{}
	wnd := newModalLooks(parent, ui.OptsModal().Title(title).Size(ui.Dpi(width, 500)), lk)

	// The place and size of everything is set by arrange.
	var onPage []control
	type row struct {
		label  *ui.Static
		field  control
		extra  control // a button after the field
		tabs   [3]bool // the tabs that have it
		isList bool
	}
	var rows []*row
	label := func(text string) *ui.Static {
		s := ui.NewStatic(wnd, ui.OptsStatic().Text(text).Position(0, 0).Size(ui.Dpi(100, 18)).CtrlStyle(co.SS_NOPREFIX))
		onPage = append(onPage, s)
		return s
	}
	combo := func(text string, tabs [3]bool, selected int, texts ...string) *ui.ComboBox {
		l := label(text)
		c := ui.NewComboBox(wnd, ui.OptsComboBox().Position(0, 0).Width(dx(fw)).Texts(texts...).Select(selected))
		rows = append(rows, &row{label: l, field: c, tabs: tabs, isList: true})
		return c
	}
	edit := func(text, value string, tabs [3]bool) *ui.Edit {
		l := label(text)
		e := ui.NewEdit(wnd, ui.OptsEdit().Text(value).Position(0, 0).Width(dx(fw)).Height(dy(fieldH)).CtrlStyle(co.ES_AUTOHSCROLL))
		rows = append(rows, &row{label: l, field: e, tabs: tabs})
		return e
	}
	all, typedOnes, advanced := [3]bool{true, true, true}, [3]bool{false, true, true}, [3]bool{false, false, true}

	// The interfaces to choose from. One that the rule has and that is
	// not there, such as a VPN that is off, stays in the list.
	ifaceNames, ifaceTexts, ifaceAt := []string{""}, []string{"Any"}, 0
	for _, i := range ifaces {
		ifaceNames, ifaceTexts = append(ifaceNames, i.Name), append(ifaceTexts, ifaceChoice(i))
	}
	for i, name := range ifaceNames {
		if f.iface != "" && strings.EqualFold(name, f.iface) {
			ifaceAt = i
		}
	}
	if f.iface != "" && ifaceAt == 0 {
		ifaceNames, ifaceTexts = append(ifaceNames, f.iface), append(ifaceTexts, f.iface+dotSep+"not here now")
		ifaceAt = len(ifaceNames) - 1
	}
	protoAt := 0
	for i, p := range formProtos {
		if p == f.proto {
			protoAt = i
		}
	}
	services := make([]string, len(presets))
	for i, p := range presets {
		services[i] = p.label()
	}

	// In the order of the Tab key, which is the order on every tab.
	cmbService := combo("Service", [3]bool{true, false, false}, min(max(f.preset, 0), len(presets)-1), services...)
	cmbAction := combo("Action", all, int(boolArg(f.deny)), "Allow", "Deny")
	edtPort := edit("Port", f.ports, typedOnes)
	cmbProto := combo("Protocol", typedOnes, protoAt, "TCP", "UDP", "Both")
	edtProgram := edit("Program", f.program, advanced)
	btnBrowse := ui.NewButton(wnd, ui.OptsButton().Text("…").Position(0, 0).Width(dx(28)).Height(dy(fieldH)))
	rows[len(rows)-1].extra = btnBrowse
	edtTo := edit("To address", f.to, advanced)
	cmbIface := combo("On interface", all, ifaceAt, ifaceTexts...)
	edtFrom := edit("From", f.from, all)
	fills := fillIns(ifaces)
	links, plain := make([]string, len(fills)), make([]string, len(fills))
	for i, fill := range fills {
		links[i], plain[i] = "<a>"+fill.label+"</a>", fill.label
	}
	fillText := strings.Join(plain, dotSep)
	lblFill := ui.NewStatic(wnd, ui.OptsStatic().Text("Fill in:").Position(0, 0).Size(ui.Dpi(50, 16)).CtrlStyle(co.SS_NOPREFIX))
	lnkFill := ui.NewSysLink(wnd, ui.OptsSysLink().Text(strings.Join(links, dotSep)).Position(0, 0).
		Size(ui.Dpi(fw, 34)).CtrlId(fillID).CtrlStyle(0))
	fromRow := len(rows) - 1
	edtFromPort := edit("From port", f.fromPort, advanced)

	// How the rule is typed: in a box, where it can be copied from.
	lblSame := ui.NewStatic(wnd, ui.OptsStatic().Text("Same as typing").Position(0, 0).Size(ui.Dpi(200, 16)).CtrlStyle(co.SS_NOPREFIX))
	edtCommand := ui.NewEdit(wnd, ui.OptsEdit().Text("").Position(0, 0).Width(dx(200)).Height(dy(48)).
		CtrlStyle(co.ES_MULTILINE|co.ES_READONLY|co.ES_AUTOVSCROLL).WndStyle(co.WS_CHILD|co.WS_VISIBLE).WndExStyle(0))
	txtHint := ui.NewStatic(wnd, ui.OptsStatic().Text("").Position(0, 0).Size(ui.Dpi(200, 32)).CtrlStyle(co.SS_NOPREFIX))
	onPage = append(onPage, btnBrowse, lblFill, lnkFill, txtHint)

	ok := ui.NewButton(wnd, ui.OptsButton().Text(button).Position(0, 0).Width(dx(88)).Height(dy(28)).
		CtrlId(uint16(co.ID_OK)).CtrlStyle(co.BS_DEFPUSHBUTTON))
	cancel := ui.NewButton(wnd, ui.OptsButton().Text("Cancel").Position(0, 0).Width(dx(88)).Height(dy(28)).
		CtrlId(uint16(co.ID_CANCEL)))

	var (
		tabs               tabStrip
		tab                = f.tab
		mono, small        uintptr
		pageTop, pageEnd   int
		boxTop, boxBottom  int
		clientW, clientEnd int
	)
	// read takes what the fields have.
	read := func() ruleForm {
		return ruleForm{
			tab: tab, deny: cmbAction.SelectedIndex() == 1, preset: cmbService.SelectedIndex(), ports: edtPort.Text(),
			proto: formProtos[min(max(cmbProto.SelectedIndex(), 0), len(formProtos)-1)],
			iface: ifaceNames[min(max(cmbIface.SelectedIndex(), 0), len(ifaceNames)-1)],
			from:  edtFrom.Text(), to: edtTo.Text(), fromPort: edtFromPort.Text(), program: edtProgram.Text(),
		}
	}
	// update shows how the rule is typed, or what it still needs.
	update := func() {
		r, _, err := read().rule()
		title, text := "Same as typing", cli.Name+" "+typed(r)
		if err != nil {
			title, text = "Not a rule yet", capital(err.Error())+"."
		}
		setText(lblSame.Hwnd(), title)
		setText(edtCommand.Hwnd(), text)
	}
	// arrange places the controls of the tab that is chosen, and makes
	// the window as high as they need.
	arrange := func() {
		h := wnd.Hwnd()
		rc, _ := h.GetClientRect()
		clientW = int(rc.Right)
		pageTop = dy(8) + tabs.place(0, dy(8), clientW)
		y := pageTop + dy(16)
		for i, r := range rows {
			on := r.tabs[tab]
			show(r.label.Hwnd(), on)
			show(r.field.Hwnd(), on)
			if r.extra != nil {
				show(r.extra.Hwnd(), on)
			}
			if !on {
				continue
			}
			w, fh := dx(fw), dy(fieldH)
			if r.extra != nil {
				w -= dx(28 + 6)
				move(r.extra.Hwnd(), dx(fx)+w+dx(6), y, dx(28), fh)
			}
			if r.isList {
				fh = dy(240) // with the list that drops down
			}
			move(r.label.Hwnd(), dx(lx), y+dy(4), dx(fx-lx-4), dy(18))
			move(r.field.Hwnd(), dx(fx), y, w, fh)
			y += dy(step)
			if i == fromRow {
				// As high as its lines: they wrap where there are many
				// networks.
				labelW := measure(small, "Fill in: ")
				linkW := dx(fw) - labelW
				linkH := min(wrapped(small, fillText, linkW-dx(6))+dy(2), dy(52))
				move(lblFill.Hwnd(), dx(fx), y-dy(6), labelW, dy(16))
				move(lnkFill.Hwnd(), dx(fx)+labelW, y-dy(6), linkW, linkH)
				y += linkH + dy(4)
			}
		}
		y += dy(4)
		inner := clientW - 2*dx(lx) - 2*dx(12)
		commandH := 3 * max(wrapped(mono, "Xg", inner), dy(14))
		boxTop = y
		move(lblSame.Hwnd(), dx(lx+12), y+dy(10), inner, dy(16))
		move(edtCommand.Hwnd(), dx(lx+12), y+dy(30), inner, commandH)
		boxBottom = y + dy(30) + commandH + dy(10)
		y = boxBottom + dy(10)
		setText(txtHint.Hwnd(), formHints[tab])
		hintH := wrapped(small, formHints[tab], clientW-2*dx(lx)) + dy(2)
		move(txtHint.Hwnd(), dx(lx), y, clientW-2*dx(lx), hintH)
		pageEnd = y + hintH + dy(14)
		y = pageEnd + dy(12)
		move(ok.Hwnd(), clientW-dx(lx)-2*dx(88)-dx(8), y, dx(88), dy(28))
		move(cancel.Hwnd(), clientW-dx(lx)-dx(88), y, dx(88), dy(28))
		clientEnd = y + dy(28) + dy(12)
		// As high as that.
		if wr, err := h.GetWindowRect(); err == nil {
			frame := int(wr.Bottom-wr.Top) - int(rc.Bottom)
			h.SetWindowPos(0, win.POINT{}, win.SIZE{Cx: wr.Right - wr.Left, Cy: int32(clientEnd + frame)},
				co.SWP_NOMOVE|co.SWP_NOZORDER|co.SWP_NOACTIVATE)
		}
		redrawAll(h)
	}
	focus := func(field int) {
		var e *ui.Edit
		switch field {
		case fieldPorts:
			e = edtPort
		case fieldFrom:
			e = edtFrom
		case fieldTo:
			e = edtTo
		case fieldFromPort:
			e = edtFromPort
		case fieldProgram:
			e = edtProgram
		}
		switch {
		case e != nil && shown(e.Hwnd()):
			e.Focus()
			e.SetSelection(0, -1)
		case tab == formPreset:
			cmbService.Focus()
		default:
			cmbIface.Focus()
		}
	}

	on := wnd.On()
	on.WmCreate(func(_ ui.WmCreate) int {
		h := wnd.Hwnd()
		font, _ := ok.Hwnd().SendMessage(co.WM_GETFONT, 0, 0)
		mono, small = fontLike(1, 1, 400, "Consolas"), fontLike(12, 13, 400, "")
		edtCommand.Hwnd().SendMessage(co.WM_SETFONT, win.WPARAM(mono), 1)
		for _, c := range []control{lblSame, txtHint, lblFill, lnkFill} {
			c.Hwnd().SendMessage(co.WM_SETFONT, win.WPARAM(small), 1)
		}
		for _, c := range onPage {
			lk.set(c.Hwnd(), lookPage)
		}
		lk.set(txtHint.Hwnd(), lookPage|lookDim)
		lk.set(lblSame.Hwnd(), lookDim)
		lk.set(lblFill.Hwnd(), lookPage|lookDim)
		lk.set(lnkFill.Hwnd(), lookPage|lookDim)
		if darkMode {
			// The links in the colour of the accent, and not in the blue
			// that Windows has for a light window.
			lk.set(lnkFill.Hwnd(), lookPage|lookLink)
			for i := range fills {
				item := win.LITEM{Mask: co.LIF_ITEMINDEX | co.LIF_STATE, ILink: int32(i), State: co.LIS_DEFAULTCOLORS, StateMask: co.LIS_DEFAULTCOLORS}
				lnkFill.Hwnd().SendMessage(lmSetItem, 0, win.LPARAM(unsafe.Pointer(&item)))
			}
		}
		tabs.create(h, tabsID, font, tab, "Preset", "Simple", "Advanced")
		arrange()
		update()
		wnd.UiThread(func() { focus(fieldPorts) })
		return 0
	})
	// Behind the controls: the window around the tabs, the page with the
	// box in it, and the buttons under a line.
	on.WmEraseBkgnd(func(p ui.WmEraseBkgnd) int {
		rc, err := wnd.Hwnd().GetClientRect()
		if err != nil {
			return 0
		}
		hdc := uintptr(p.Hdc())
		fillRect(hdc, rc, colors.dialog)
		if pageEnd > pageTop {
			fillRect(hdc, win.RECT{Top: int32(pageTop), Right: rc.Right, Bottom: int32(pageEnd)}, colors.field)
			fillRect(hdc, win.RECT{Left: int32(dx(lx)), Top: int32(boxTop), Right: rc.Right - int32(dx(lx)), Bottom: int32(boxBottom)}, colors.dialog)
			fillRect(hdc, win.RECT{Top: int32(pageEnd), Right: rc.Right, Bottom: int32(pageEnd) + 1}, colors.line)
		}
		return 1
	})
	on.WmNotify(tabsID, co.NM(co.TCN_SELCHANGE), func(_ unsafe.Pointer) uintptr {
		tab = tabs.selected()
		arrange()
		update()
		return 0
	})
	fill := func(p unsafe.Pointer) uintptr {
		if i := int((*win.NMLINK)(p).Item.ILink); i >= 0 && i < len(fills) {
			edtFrom.SetText(fills[i].value)
			update()
		}
		return 0
	}
	on.WmNotify(fillID, co.NM_CLICK, fill)
	on.WmNotify(fillID, co.NM_RETURN, fill)
	for _, c := range []*ui.ComboBox{cmbService, cmbAction, cmbProto, cmbIface} {
		c.On().CbnSelChange(update)
	}
	for _, e := range []*ui.Edit{edtPort, edtProgram, edtTo, edtFrom, edtFromPort} {
		e.On().EnChange(update)
	}
	btnBrowse.On().BnClicked(func() {
		if path, picked := pickProgram(wnd.Hwnd()); picked {
			edtProgram.SetText(path)
			update()
		}
	})
	on.WmDestroy(func() {
		tabs.destroyed()
		deleteObject(mono)
		deleteObject(small)
	})

	var result rule.Rule
	accepted := false
	cancel.On().BnClicked(func() { closeModal(wnd) })
	ok.On().BnClicked(func() {
		made, field, err := read().rule()
		if err != nil {
			ui.MsgError(wnd, appName, "Cannot save the rule", capital(err.Error())+".")
			focus(field)
			return
		}
		result, accepted = made, true
		closeModal(wnd)
	})
	wnd.ShowModal()
	return result, accepted
}
