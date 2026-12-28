//go:build windows

package ui

import (
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"github.com/maussoft/sfw4win/internal/listen"
	"github.com/maussoft/sfw4win/internal/monitor"
	"github.com/maussoft/sfw4win/internal/rule"
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"github.com/rodrigocfd/windigo/x/cosh"
	"github.com/rodrigocfd/windigo/x/winsh"
)

func itoa(n int) string { return strconv.Itoa(n) }

// The tabs of the window.
const (
	tabOutgoing = iota
	tabIncoming

	tabsID = 60 // the control of the tabs
)

// control is anything in the window.
type control interface{ Hwnd() win.HWND }

// view is what is in the window: two tabs, each with its page, and a line
// at the bottom that tells how the firewall is set. The tab of outgoing
// connections is in outgoing.go, the one of incoming connections in
// incoming.go.
type view struct {
	a *App

	tabs   tabStrip
	tab    int          // the tab that shows
	pages  [2][]control // the controls of each tab
	status *ui.Static

	// How the controls are coloured. The marks are the looks to give
	// once the controls exist.
	looks looks
	marks []mark

	font        uintptr // of the controls; not ours
	headingFont uintptr
	monoFont    uintptr
	headings    []*ui.Static
	dots        win.HIMAGELIST // the dots of the programs that wait

	// Where the parts of the window are, for drawing what is behind them.
	pageTop, statusTop int

	// Outgoing connections.
	hdrMode            *ui.Static
	radAllow, radBlock *ui.CheckBox
	lblAllow, lblBlock *ui.Static
	txtMode            *ui.Static
	hdrWaiting         *ui.Static
	txtWaiting         *ui.Static
	waiting            *ui.ListView
	hint               *ui.Static // instead of the list while it is empty
	hintArea           win.RECT   // the place of that list
	btnAllow           *ui.Button
	btnBlock           *ui.Button
	btnLater           *ui.Button
	txtNote            *ui.Static // what Allow does
	hdrRules           *ui.Static
	rules              *ui.ListView
	btnRuleAllow       *ui.Button
	btnRuleBlock       *ui.Button
	btnRuleRemove      *ui.Button
	btnRuleAdd         *ui.Button
	btnMore            *ui.Button

	// Incoming connections.
	lblFirewall    *ui.Static
	chkOn          *ui.CheckBox
	lblOn          *ui.Static
	lblIncoming    *ui.Static
	cmbIncoming    *ui.ComboBox
	txtIncoming    *ui.Static
	hdrIfaces      *ui.Static
	ifaces         *ui.ListView
	hdrInRules     *ui.Static
	inRules        *ui.ListView
	btnInAdd       *ui.Button
	btnInRemove    *ui.Button
	btnInEdit      *ui.Button
	txtCommand     *ui.Static // how the command line shows the list
	hdrListen      *ui.Static
	txtListen      *ui.Static
	listening      *ui.ListView
	btnListenAllow *ui.Button
	txtListenAllow *ui.Static

	// The rows of the lists, and what tells them apart.
	entries    []monitor.Entry
	entryKeys  []string
	items      []outItem
	itemKeys   []string
	lastItem   int // the line of the rules that was selected last
	ifaceKeys  []string
	inList     []numbered
	inKeys     []string
	listeners  []listen.Listener
	nobody     []bool // the listeners that nobody else can reach
	windows    []bool // the listeners that only a rule of Windows lets in
	listenKeys []string
	filling    bool
}

// numbered is an incoming rule with its number in "sfw4win-cli status
// numbered".
type numbered struct {
	n    int
	rule rule.Rule
}

type mark struct {
	c control
	l look
}

func (v *view) build(a *App) {
	v.a = a
	v.tab = min(max(a.cfg.Tab, tabOutgoing), tabIncoming)
	v.buildOutgoing()
	v.buildIncoming()
	v.status = ui.NewStatic(a.wnd, ui.OptsStatic().Text("").Position(0, 0).Size(ui.Dpi(100, 20)).
		CtrlStyle(co.SS_NOPREFIX|co.SS_ENDELLIPSIS))
	v.marks = append(v.marks, mark{v.status, lookDim})
}

// The place and size of everything is set by layout: here the controls
// are only made.

// text makes a line of text on a tab. The text of a check box is such a
// line too: a themed check box draws its text black, also in dark mode.
func (v *view) text(page int, t string, l look, style co.SS) *ui.Static {
	s := ui.NewStatic(v.a.wnd, ui.OptsStatic().Text(t).Position(0, 0).Size(ui.Dpi(100, 20)).CtrlStyle(co.SS_NOPREFIX|style))
	v.pages[page] = append(v.pages[page], s)
	if l != 0 {
		v.marks = append(v.marks, mark{s, l})
	}
	return s
}

// heading makes the name of a part of a tab.
func (v *view) heading(page int, t string) *ui.Static {
	s := v.text(page, t, 0, 0)
	v.headings = append(v.headings, s)
	return s
}

func (v *view) button(page int, t string) *ui.Button {
	b := ui.NewButton(v.a.wnd, ui.OptsButton().Text(t).Position(0, 0).Width(ui.DpiX(88)).Height(ui.DpiY(28)))
	v.pages[page] = append(v.pages[page], b)
	return b
}

// box makes a check box or a radio button without a text. What it shows
// is set by show, not by the click.
func (v *view) box(page int, style co.BS) *ui.CheckBox {
	c := ui.NewCheckBox(v.a.wnd, ui.OptsCheckBox().Position(0, 0).Size(ui.Dpi(18, 20)).CtrlStyle(style))
	v.pages[page] = append(v.pages[page], c)
	return c
}

func (v *view) list(page int, columns ...string) *ui.ListView {
	opts := ui.OptsListView().Position(0, 0).Size(ui.Dpi(400, 100)).
		CtrlStyle(co.LVS_REPORT | co.LVS_SHOWSELALWAYS | co.LVS_SINGLESEL | co.LVS_NOSORTHEADER).
		CtrlExStyle(co.LVS_EX_FULLROWSELECT | co.LVS_EX_DOUBLEBUFFER | co.LVS_EX_LABELTIP)
	for _, name := range columns {
		opts.Column(name, ui.DpiX(120))
	}
	l := ui.NewListView(v.a.wnd, opts)
	v.pages[page] = append(v.pages[page], l)
	return l
}

// create runs when the controls exist.
func (v *view) create() {
	h := v.a.wnd.Hwnd()
	font, _ := v.status.Hwnd().SendMessage(co.WM_GETFONT, 0, 0)
	v.font = font
	if v.headingFont = fontLike(1, 1, 600, ""); v.headingFont != 0 {
		for _, s := range v.headings {
			s.Hwnd().SendMessage(co.WM_SETFONT, win.WPARAM(v.headingFont), 1)
		}
	}
	if v.monoFont = fontLike(1, 1, 400, "Consolas"); v.monoFont != 0 {
		v.txtCommand.Hwnd().SendMessage(co.WM_SETFONT, win.WPARAM(v.monoFont), 1)
	}
	for _, m := range v.marks {
		v.looks.set(m.c.Hwnd(), m.l)
	}
	v.tabs.create(h, tabsID, v.font, v.tab, "Outgoing", "Incoming")
	v.loadDots()
	themeWindow(h)
	if !darkMode {
		for _, l := range v.lists() {
			themeListView(l.Hwnd())
		}
	}
	v.showPage()
}

func (v *view) lists() []*ui.ListView {
	return []*ui.ListView{v.waiting, v.rules, v.ifaces, v.inRules, v.listening}
}

// loadDots makes the dots before the programs that wait: red for the
// ones to check first, grey for the others.
func (v *view) loadDots() {
	size := int(win.GetSystemMetrics(co.SM_CXSMICON))
	list, err := win.ImageListCreate(size, size, co.ILC_COLOR32, 2, 0)
	if err != nil {
		return
	}
	for _, color := range []uint32{colors.red, colors.grey} {
		icon := makeIcon(size, dotPicture(size, color))
		list.AddIcon(icon)
		destroyIcon(icon)
	}
	// The list destroys the ones that it had.
	v.waiting.Hwnd().SendMessage(co.LVM_SETIMAGELIST, win.WPARAM(co.LVSIL_SMALL), win.LPARAM(list))
	v.dots = list
}

// themed runs when Windows goes from light to dark, or back.
func (v *view) themed() {
	v.loadDots()
	v.entryKeys = nil // the dots are other ones
	themeWindow(v.a.wnd.Hwnd())
	v.show()
}

func (v *view) destroy() {
	v.tabs.destroyed()
	deleteObject(v.headingFont)
	deleteObject(v.monoFont)
	v.headingFont, v.monoFont = 0, 0
}

// showTab goes to a tab.
func (v *view) showTab(tab int) {
	if tab == v.tab {
		return
	}
	v.tab = tab
	v.a.cfg.Tab = tab
	v.tabs.selectTab(tab)
	if tab == tabIncoming {
		v.a.look(true) // what only this tab shows
	}
	v.show()
	v.showPage()
}

// showPage shows the controls of the tab that is chosen and hides the
// ones of the other tab.
func (v *view) showPage() {
	for page, controls := range v.pages {
		for _, c := range controls {
			show(c.Hwnd(), page == v.tab)
		}
	}
	v.showHint()
	v.layout()
	redrawAll(v.a.wnd.Hwnd())
}

// layout places the controls in the window.
func (v *view) layout() {
	rc, err := v.a.wnd.Hwnd().GetClientRect()
	if err != nil || v.status == nil || v.status.Hwnd() == 0 || v.tabs.hwnd == 0 {
		return
	}
	dx, dy := ui.DpiX, ui.DpiY
	w, h := int(rc.Right), int(rc.Bottom)
	top := dy(8)
	v.pageTop = top + v.tabs.place(0, top, w)
	v.statusTop = h - dy(32)
	move(v.status.Hwnd(), dx(14), v.statusTop+dy(8), w-dx(28), dy(18))
	if v.tab == tabIncoming {
		v.layoutIncoming(dx(14), v.pageTop+dy(14), w-dx(28), v.statusTop-dy(14))
	} else {
		v.layoutOutgoing(dx(14), v.pageTop+dy(14), w-dx(28), v.statusTop-dy(14))
	}
}

// erase draws what is behind the controls: the window around the tabs,
// the page of the chosen tab and the line at the bottom.
func (v *view) erase(hdc uintptr) {
	rc, err := v.a.wnd.Hwnd().GetClientRect()
	if err != nil {
		return
	}
	fillRect(hdc, rc, colors.dialog)
	if v.statusTop > v.pageTop {
		top := int32(v.statusTop)
		fillRect(hdc, win.RECT{Top: top, Right: rc.Right, Bottom: top + 1}, colors.line)
	}
}

// spread sizes the columns of a list. A width above zero is a part of
// the list in hundredths, one below zero is in pixels, and the column
// with zero takes what the others leave: there is no horizontal scrollbar
// until the window gets really narrow.
func (v *view) spread(list *ui.ListView, listW int, widths ...int) {
	room := listW - ui.DpiX(26) // for the vertical scrollbar
	rest, flex := room, -1
	for i, w := range widths {
		switch {
		case w > 0:
			w = room * w / 100
		case w < 0:
			w = ui.DpiX(-w)
		default:
			flex = i
			continue
		}
		list.Col(i).SetWidth(w)
		rest -= w
	}
	if flex >= 0 {
		list.Col(flex).SetWidth(max(rest, ui.DpiX(90)))
	}
}

// textWidth is the width of the text of a line, with a little to spare.
func (v *view) textWidth(s *ui.Static, font uintptr) int {
	text, _ := s.Hwnd().GetWindowText()
	return measure(font, text) + ui.DpiX(4)
}

// enter is Enter in the window: in a list it does what a double click
// does, elsewhere nothing.
func (v *view) enter() {
	switch win.GetFocus() {
	case v.waiting.Hwnd():
		v.details()
	case v.rules.Hwnd():
		v.ruleDetails()
	case v.inRules.Hwnd():
		v.editIncoming()
	case v.listening.Hwnd():
		v.allowListener()
	}
}

func (v *view) events() {
	on := v.a.wnd.On()
	on.WmNotify(tabsID, co.NM(co.TCN_SELCHANGE), func(_ unsafe.Pointer) uintptr {
		v.showTab(v.tabs.selected())
		return 0
	})
	v.eventsOutgoing()
	v.eventsIncoming()
}

// show puts the state of the firewall and of the monitor in the controls.
func (v *view) show() {
	v.fillOutgoing()
	v.fillIncoming()
	setText(v.status.Hwnd(), v.statusText())
	v.selectionChanged()
}

// statusText is the line at the bottom of the window.
func (v *view) statusText() string {
	a := v.a
	text := ""
	switch {
	case a.fwErr != nil:
		text = "The firewall of Windows cannot be read"
	case v.tab == tabIncoming:
		text = statusIncoming(a.settings)
	default:
		text = statusOutgoing(a.settings, a.tracker.Today(), a.blocking() && (a.session != nil || a.opts.Demo))
	}
	if a.opts.Demo {
		text = "Demo, nothing here is real" + dotSep + text
	}
	return text
}

// fill shows rows in a list. The keys tell the rows apart: while they
// stay the same only the texts that changed are written, so that the list
// does not flicker and keeps its selection. With icon, a row gets the
// picture with that number before it. A row that skip tells of cannot be
// selected.
func (v *view) fill(list *ui.ListView, shown *[]string, keys []string, rows [][]string, icon func(row int) int, skip func(row int) bool) {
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
	if at >= 0 && skip != nil && skip(at) {
		if at++; at >= len(keys) {
			at = -1
		}
	}
	list.SetRedraw(false)
	list.DeleteAllItems()
	for i, row := range rows {
		item := list.AddItem(row...)
		if icon != nil {
			lvi := win.LVITEM{Mask: co.LVIF_IMAGE, IItem: int32(i), IImage: int32(icon(i))}
			list.Hwnd().SendMessage(co.LVM_SETITEM, 0, win.LPARAM(unsafe.Pointer(&lvi)))
		}
		if i == at {
			item.Select(true).Focus()
		}
	}
	list.SetRedraw(true)
	*shown = slices.Clone(keys)
}

// tint colours the texts of a list: color tells the colour of a cell.
func tint(list *ui.ListView, color func(row, col int) uint32) {
	list.On().NmCustomDraw(func(p *win.NMLVCUSTOMDRAW) co.CDRF {
		switch p.Nmcd.DwDrawStage {
		case co.CDDS_PREPAINT:
			return co.CDRF_NOTIFYITEMDRAW
		case co.CDDS_ITEMPREPAINT:
			return co.CDRF_NOTIFYSUBITEMDRAW
		case co.CDDS_ITEMPREPAINT | co.CDDS_SUBITEM:
			p.ClrText = win.COLORREF(color(int(p.Nmcd.DwItemSpec), int(p.ISubItem)))
			return co.CDRF_NEWFONT
		}
		return co.CDRF_DODEFAULT
	})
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

// rowHeight is how high a row of a list is.
func rowHeight(list *ui.ListView) int {
	if list.ItemCount() > 0 {
		if rc := list.Item(0).ItemRect(co.LVIR_BOUNDS); rc.Bottom > rc.Top {
			return int(rc.Bottom - rc.Top)
		}
	}
	return ui.DpiY(19)
}

// headerHeight is how high the names of the columns of a list are.
func headerHeight(list *ui.ListView) int {
	if header := listHeader(list.Hwnd()); header != 0 {
		if rc, err := header.GetWindowRect(); err == nil && rc.Bottom > rc.Top {
			return int(rc.Bottom - rc.Top)
		}
	}
	return ui.DpiY(24)
}

// selectionChanged enables the buttons that have something to work on.
func (v *view) selectionChanged() {
	if v.filling {
		return
	}
	v.selectedOutgoing()
	v.selectedIncoming()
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
