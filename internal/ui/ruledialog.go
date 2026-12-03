//go:build windows

package ui

import (
	"strings"

	"github.com/mevdschee/sfw4win/internal/rule"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
)

// The protocols of the dialog, in the order of its list.
var dialogProtos = []rule.Proto{rule.TCP, rule.UDP, rule.AnyProto}

// editIncoming shows the form for an incoming rule: what the command
// "sfw4win allow 22/tcp" makes. It returns false on cancel. A rule that
// makes no sense cannot leave the form.
func editIncoming(parent ui.Parent, title string, r rule.Rule) (rule.Rule, bool) {
	const (
		lx, fx, fw = 16, 110, 294 // labels, fields, the width of a field
		width      = fx + fw + 16
		height     = 244
	)
	wnd := newModal(parent, ui.OptsModal().Title(title).Size(ui.Dpi(width, height)))
	y := 16
	label := func(text string) {
		ui.NewStatic(wnd, ui.OptsStatic().Text(text).Position(ui.Dpi(lx, y+3)).Size(ui.Dpi(fx-lx-4, 20)))
	}
	combo := func(text string, selected int, texts ...string) *ui.ComboBox {
		label(text)
		c := ui.NewComboBox(wnd, ui.OptsComboBox().Position(ui.Dpi(fx, y)).Width(ui.DpiX(fw)).
			Texts(texts...).Select(selected))
		y += 32
		return c
	}
	edit := func(text, value string) *ui.Edit {
		label(text)
		e := ui.NewEdit(wnd, ui.OptsEdit().Text(value).Position(ui.Dpi(fx, y)).Width(ui.DpiX(fw)).
			CtrlStyle(co.ES_AUTOHSCROLL))
		y += 32
		return e
	}

	action := 0
	if r.Action == rule.Deny {
		action = 1
	}
	proto := 0
	for i, p := range dialogProtos {
		if p == r.Proto {
			proto = i
		}
	}
	actions := combo("Connections", action, "Allow", "Block")
	ports := edit("To port", r.LocalPort)
	protos := combo("Protocol", proto, "TCP", "UDP", "Any")
	from := edit("From", r.RemoteAddr)
	ui.NewStatic(wnd, ui.OptsStatic().Position(ui.Dpi(lx, y+2)).Size(ui.Dpi(width-2*lx, 54)).CtrlStyle(co.SS_NOPREFIX).
		Text("Ports: 22, or more as 80,443 or 6000-6007. Empty is every port.\r\n"+
			"From: an address or a network, such as 192.168.1.0/24. Empty is from anywhere."))

	ok := ui.NewButton(wnd, ui.OptsButton().Text("&Save").Position(ui.Dpi(width-16-184, height-42)).
		CtrlId(uint16(co.ID_OK)).CtrlStyle(co.BS_DEFPUSHBUTTON))
	cancel := ui.NewButton(wnd, ui.OptsButton().Text("Cancel").Position(ui.Dpi(width-16-88, height-42)).
		CtrlId(uint16(co.ID_CANCEL)))
	cancel.On().BnClicked(func() { closeModal(wnd) })
	wnd.On().WmCreate(func(_ ui.WmCreate) int {
		wnd.UiThread(func() {
			ports.Focus()
			ports.SetSelection(0, -1)
		})
		return 0
	})

	var result rule.Rule
	accepted := false
	ok.On().BnClicked(func() {
		a := rule.Allow
		if actions.SelectedIndex() == 1 {
			a = rule.Deny
		}
		p := dialogProtos[min(max(protos.SelectedIndex(), 0), len(dialogProtos)-1)]
		made, err := incomingRule(a, p, ports.Text(), from.Text())
		if err != nil {
			text := err.Error() // errors start in lower case, a message does not
			ui.MsgError(wnd, appName, "Cannot save the rule", strings.ToUpper(text[:1])+text[1:]+".")
			field := ports
			if strings.Contains(text, "address") && !strings.Contains(text, "port") {
				field = from
			}
			field.Focus()
			field.SetSelection(0, -1)
			return
		}
		result, accepted = made, true
		closeModal(wnd)
	})
	wnd.ShowModal()
	return result, accepted
}
