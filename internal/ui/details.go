//go:build windows

package ui

import (
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
)

// showDetails shows a text that can be selected and copied, and not
// changed. Esc, Enter or the window's close button close it.
func showDetails(parent ui.Parent, title, text string) {
	const width, height, pad = 640, 420, 12
	lk := &looks{}
	wnd := newModalLooks(parent, ui.OptsModal().Title(title).Size(ui.Dpi(width, height)), lk)
	edt := ui.NewEdit(wnd, ui.OptsEdit().Text(text).Position(ui.Dpi(pad, pad)).
		Width(ui.DpiX(width-2*pad)).Height(ui.DpiY(height-2*pad)).
		CtrlStyle(co.ES_MULTILINE|co.ES_READONLY|co.ES_AUTOVSCROLL).
		WndStyle(co.WS_CHILD|co.WS_VISIBLE|co.WS_TABSTOP|co.WS_VSCROLL))
	wnd.On().WmCommandAccelMenu(uint16(co.ID_OK), func() { closeModal(wnd) })     // Enter
	wnd.On().WmCommandAccelMenu(uint16(co.ID_CANCEL), func() { closeModal(wnd) }) // Esc
	wnd.On().WmCreate(func(_ ui.WmCreate) int {
		lk.set(edt.Hwnd(), lookField)
		wnd.UiThread(func() {
			edt.Focus()
			edt.SetSelection(0, 0)
		})
		return 0
	})
	wnd.ShowModal()
}
