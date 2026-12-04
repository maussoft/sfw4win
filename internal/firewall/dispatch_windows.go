//go:build windows

package firewall

// The firewall of Windows is reached through COM objects that are made for
// scripts: every property and method is called by its name (IDispatch).
// This file is the little that is needed for that: making an object,
// reading and writing a property, calling a method and walking a
// collection. Calling by name is slower than by position in the object,
// but a wrong name is an error and not a crash.

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ole32    = windows.NewLazySystemDLL("ole32.dll")
	oleaut32 = windows.NewLazySystemDLL("oleaut32.dll")

	procCLSIDFromProgID   = ole32.NewProc("CLSIDFromProgID")
	procCoCreateInstance  = ole32.NewProc("CoCreateInstance")
	procSysAllocStringLen = oleaut32.NewProc("SysAllocStringLen")
	procSysFreeString     = oleaut32.NewProc("SysFreeString")
	procSysStringLen      = oleaut32.NewProc("SysStringLen")
	procVariantClear      = oleaut32.NewProc("VariantClear")

	procSafeArrayCreateVector = oleaut32.NewProc("SafeArrayCreateVector")
	procSafeArrayPutElement   = oleaut32.NewProc("SafeArrayPutElement")
	procSafeArrayGetElement   = oleaut32.NewProc("SafeArrayGetElement")
	procSafeArrayGetLBound    = oleaut32.NewProc("SafeArrayGetLBound")
	procSafeArrayGetUBound    = oleaut32.NewProc("SafeArrayGetUBound")
	procSafeArrayGetDim       = oleaut32.NewProc("SafeArrayGetDim")
	procSafeArrayDestroy      = oleaut32.NewProc("SafeArrayDestroy")

	iidDispatch    = windows.GUID{Data1: 0x00020400, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	iidEnumVariant = windows.GUID{Data1: 0x00020404, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	iidNull        windows.GUID
)

// The positions of the methods in the objects.
const (
	vtQueryInterface = 0
	vtRelease        = 2
	vtGetIDsOfNames  = 5 // IDispatch
	vtInvoke         = 6
	vtEnumNext       = 3 // IEnumVARIANT
)

const (
	clsctxServer = 0x1 | 0x4 // CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER

	dispatchMethod = 0x1
	dispatchGet    = 0x2
	dispatchPut    = 0x4

	dispidPropertyPut = -3
	dispidNewEnum     = -4

	localeUserDefault = 0x0400

	vtEmpty    = 0
	vtNull     = 1
	vtI2       = 2
	vtI4       = 3
	vtBstr     = 8
	vtDispatch = 9
	vtBool     = 11
	vtVariant  = 12
	vtUnknown  = 13
	vtI1       = 16
	vtUI1      = 17
	vtUI2      = 18
	vtUI4      = 19
	vtI8       = 20
	vtUI8      = 21
	vtInt      = 22
	vtUint     = 23
	vtArray    = 0x2000 // a list of the kind that it is combined with

	hrDispException = 0x80020009
	hrAccessDenied  = 0x80070005
)

// comError is a failed call of a COM object.
type comError struct {
	what string
	hr   uint32
	text string // what the object said about it
}

func (e *comError) Error() string {
	text := e.text
	if text == "" {
		text = syscall.Errno(e.hr).Error()
	}
	return fmt.Sprintf("%s: %s (0x%08X)", e.what, text, e.hr)
}

func failed(hr uintptr) bool { return int32(hr) < 0 }

// isDenied reports whether a call of Windows failed because the program
// does not run as an administrator.
func isDenied(err error) bool {
	var ce *comError
	if errors.As(err, &ce) {
		return ce.hr == hrAccessDenied
	}
	return errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

// variant is VARIANT on 64-bit Windows.
type variant struct {
	vt  uint16
	_   [3]uint16
	val uint64
	_   uint64
}

// unknown is an object in a variant that is not known to be callable by
// name.
type unknown uintptr

// dispatch is a COM object whose members are called by name.
type dispatch struct{ p uintptr }

// method returns the address of a method of an object.
func method(obj uintptr, index int) uintptr {
	// The object starts with a pointer to its table of methods. The casts
	// go through the address of a variable to keep go vet quiet.
	table := **(***[16]uintptr)(unsafe.Pointer(&obj))
	return table[index]
}

func release(obj uintptr) {
	if obj != 0 {
		syscall.SyscallN(method(obj, vtRelease), obj)
	}
}

func queryInterface(obj uintptr, iid *windows.GUID) (uintptr, error) {
	var out uintptr
	hr, _, _ := syscall.SyscallN(method(obj, vtQueryInterface), obj, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&out)))
	if failed(hr) || out == 0 {
		return 0, &comError{what: "QueryInterface", hr: uint32(hr)}
	}
	return out, nil
}

// createObject makes the object with a name such as "HNetCfg.FwPolicy2".
// COM must have been started on this thread.
func createObject(progID string) (*dispatch, error) {
	name, err := windows.UTF16PtrFromString(progID)
	if err != nil {
		return nil, err
	}
	var clsid windows.GUID
	if hr, _, _ := procCLSIDFromProgID.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&clsid))); failed(hr) {
		return nil, &comError{what: progID, hr: uint32(hr)}
	}
	var obj uintptr
	hr, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsid)), 0, clsctxServer,
		uintptr(unsafe.Pointer(&iidDispatch)), uintptr(unsafe.Pointer(&obj)))
	if failed(hr) || obj == 0 {
		return nil, &comError{what: progID, hr: uint32(hr)}
	}
	return &dispatch{obj}, nil
}

func (d *dispatch) release() {
	if d != nil {
		release(d.p)
		d.p = 0
	}
}

// id finds the number of a member.
func (d *dispatch) id(name string) (int32, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var id int32
	hr, _, _ := syscall.SyscallN(method(d.p, vtGetIDsOfNames), d.p, uintptr(unsafe.Pointer(&iidNull)),
		uintptr(unsafe.Pointer(&p)), 1, localeUserDefault, uintptr(unsafe.Pointer(&id)))
	if failed(hr) {
		return 0, &comError{what: name, hr: uint32(hr)}
	}
	return id, nil
}

// excepInfo is EXCEPINFO: what an object tells about its error.
type excepInfo struct {
	code, reserved                uint16
	source, description, helpFile uintptr // BSTR
	helpContext                   uint32
	pvReserved, deferredFillIn    uintptr
	scode                         int32
}

type dispParams struct {
	args      *variant
	namedArgs *int32
	nArgs     uint32
	nNamed    uint32
}

// invoke calls a member. The arguments can be a bool, an int, a string, a
// list of strings and a *dispatch; the result is one of those, an unknown
// or nil. An object in the result is the caller's to release.
func (d *dispatch) invoke(what string, id int32, flags uintptr, args []any) (any, error) {
	if d == nil || d.p == 0 {
		return nil, fmt.Errorf("%s: no object", what)
	}
	vars := make([]variant, len(args))
	var strs, lists []uintptr
	defer func() {
		for _, s := range strs {
			procSysFreeString.Call(s)
		}
		for _, l := range lists {
			procSafeArrayDestroy.Call(l)
		}
	}()
	for i, arg := range args {
		v := &vars[len(args)-1-i] // the last argument comes first
		switch a := arg.(type) {
		case bool:
			v.vt = vtBool
			if a {
				v.val = 0xFFFF // VARIANT_TRUE
			}
		case int:
			v.vt, v.val = vtI4, uint64(uint32(int32(a)))
		case string:
			u := windows.StringToUTF16(a)
			s, _, _ := procSysAllocStringLen.Call(uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1))
			if s == 0 {
				return nil, fmt.Errorf("%s: out of memory", what)
			}
			strs = append(strs, s)
			v.vt, v.val = vtBstr, uint64(s)
		case []string:
			list, err := stringList(a)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", what, err)
			}
			lists = append(lists, list)
			v.vt, v.val = vtArray|vtVariant, uint64(list)
		case *dispatch:
			v.vt, v.val = vtDispatch, uint64(a.p)
		default:
			return nil, fmt.Errorf("%s: cannot pass a %T", what, arg)
		}
	}
	var params dispParams
	if len(vars) > 0 {
		params.args, params.nArgs = &vars[0], uint32(len(vars))
	}
	put := int32(dispidPropertyPut)
	if flags == dispatchPut {
		params.namedArgs, params.nNamed = &put, 1
	}
	var result variant
	var excep excepInfo
	hr, _, _ := syscall.SyscallN(method(d.p, vtInvoke), d.p, uintptr(id), uintptr(unsafe.Pointer(&iidNull)),
		localeUserDefault, flags, uintptr(unsafe.Pointer(&params)), uintptr(unsafe.Pointer(&result)),
		uintptr(unsafe.Pointer(&excep)), 0)
	if failed(hr) {
		err := &comError{what: what, hr: uint32(hr)}
		if uint32(hr) == hrDispException {
			if excep.scode != 0 {
				err.hr = uint32(excep.scode)
			}
			err.text = bstrString(excep.description)
			for _, s := range []uintptr{excep.source, excep.description, excep.helpFile} {
				procSysFreeString.Call(s)
			}
		}
		return nil, err
	}
	return result.take()
}

// bstrString copies a BSTR.
func bstrString(s uintptr) string {
	if s == 0 {
		return ""
	}
	n, _, _ := procSysStringLen.Call(s)
	if n == 0 {
		return ""
	}
	p := *(**uint16)(unsafe.Pointer(&s))
	return windows.UTF16ToString(unsafe.Slice(p, n))
}

// stringList makes the list of texts that a script would make with
// Array("a", "b"): a SAFEARRAY of variants. The caller destroys it.
func stringList(texts []string) (uintptr, error) {
	list, _, _ := procSafeArrayCreateVector.Call(vtVariant, 0, uintptr(len(texts)))
	if list == 0 {
		return 0, errors.New("out of memory")
	}
	for i, text := range texts {
		u := windows.StringToUTF16(text)
		s, _, _ := procSysAllocStringLen.Call(uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1))
		if s == 0 {
			procSafeArrayDestroy.Call(list)
			return 0, errors.New("out of memory")
		}
		// The list keeps a copy of the text.
		item := variant{vt: vtBstr, val: uint64(s)}
		index := int32(i)
		hr, _, _ := procSafeArrayPutElement.Call(list, uintptr(unsafe.Pointer(&index)), uintptr(unsafe.Pointer(&item)))
		procSysFreeString.Call(s)
		if failed(hr) {
			procSafeArrayDestroy.Call(list)
			return 0, &comError{what: "a list of texts", hr: uint32(hr)}
		}
	}
	return list, nil
}

// readList copies the texts of a list of variants, or of texts. What is
// not a text in it is left out.
func readList(list uintptr, texts bool) []string {
	if dims, _, _ := procSafeArrayGetDim.Call(list); list == 0 || dims != 1 {
		return nil
	}
	var lo, hi int32
	if hr, _, _ := procSafeArrayGetLBound.Call(list, 1, uintptr(unsafe.Pointer(&lo))); failed(hr) {
		return nil
	}
	if hr, _, _ := procSafeArrayGetUBound.Call(list, 1, uintptr(unsafe.Pointer(&hi))); failed(hr) {
		return nil
	}
	var out []string
	for i := lo; i <= hi; i++ {
		index := i
		if texts {
			var s uintptr
			if hr, _, _ := procSafeArrayGetElement.Call(list, uintptr(unsafe.Pointer(&index)), uintptr(unsafe.Pointer(&s))); failed(hr) {
				continue
			}
			out = append(out, bstrString(s))
			procSysFreeString.Call(s)
			continue
		}
		var item variant
		if hr, _, _ := procSafeArrayGetElement.Call(list, uintptr(unsafe.Pointer(&index)), uintptr(unsafe.Pointer(&item))); failed(hr) {
			continue
		}
		value, _ := item.take()
		if s, ok := value.(string); ok {
			out = append(out, s)
		}
		discard(value)
	}
	return out
}

// take turns a result into a value of Go and frees the variant. An object
// is not freed: it goes to the caller.
func (v *variant) take() (any, error) {
	switch v.vt {
	case vtArray | vtVariant, vtArray | vtBstr:
		out := readList(uintptr(v.val), v.vt == vtArray|vtBstr)
		procVariantClear.Call(uintptr(unsafe.Pointer(v)))
		return out, nil
	case vtEmpty, vtNull:
		return nil, nil
	case vtBool:
		return int16(v.val) != 0, nil
	case vtI1:
		return int(int8(v.val)), nil
	case vtUI1:
		return int(uint8(v.val)), nil
	case vtI2:
		return int(int16(v.val)), nil
	case vtUI2:
		return int(uint16(v.val)), nil
	case vtI4, vtInt:
		return int(int32(v.val)), nil
	case vtUI4, vtUint:
		return int(uint32(v.val)), nil
	case vtI8, vtUI8:
		return int(v.val), nil
	case vtBstr:
		s := bstrString(uintptr(v.val))
		procVariantClear.Call(uintptr(unsafe.Pointer(v)))
		return s, nil
	case vtDispatch:
		if v.val == 0 {
			return nil, nil
		}
		return &dispatch{uintptr(v.val)}, nil
	case vtUnknown:
		if v.val == 0 {
			return nil, nil
		}
		return unknown(v.val), nil
	}
	vt := v.vt
	procVariantClear.Call(uintptr(unsafe.Pointer(v)))
	return nil, fmt.Errorf("a value of a kind that is not known here (%d)", vt)
}

// get reads a property. A property can have arguments: the kind of
// network of a setting of the firewall, for example.
func (d *dispatch) get(name string, args ...any) (any, error) {
	id, err := d.id(name)
	if err != nil {
		return nil, err
	}
	return d.invoke(name, id, dispatchGet|dispatchMethod, args)
}

// put writes a property. The value is the last argument.
func (d *dispatch) put(name string, args ...any) error {
	id, err := d.id(name)
	if err != nil {
		return err
	}
	_, err = d.invoke(name, id, dispatchPut, args)
	return err
}

// call calls a method.
func (d *dispatch) call(name string, args ...any) (any, error) {
	id, err := d.id(name)
	if err != nil {
		return nil, err
	}
	return d.invoke(name, id, dispatchMethod, args)
}

func (d *dispatch) getString(name string, args ...any) (string, error) {
	v, err := d.get(name, args...)
	if err != nil {
		return "", err
	}
	switch s := v.(type) {
	case nil:
		return "", nil
	case string:
		return s, nil
	}
	discard(v)
	return "", fmt.Errorf("%s is not a text", name)
}

// getStrings reads a property that is a list of texts. Without a value
// the list is empty.
func (d *dispatch) getStrings(name string, args ...any) ([]string, error) {
	v, err := d.get(name, args...)
	if err != nil {
		return nil, err
	}
	switch s := v.(type) {
	case nil:
		return nil, nil
	case []string:
		return s, nil
	case string:
		if s == "" {
			return nil, nil
		}
		return []string{s}, nil
	}
	discard(v)
	return nil, fmt.Errorf("%s is not a list of texts", name)
}

func (d *dispatch) getInt(name string, args ...any) (int, error) {
	v, err := d.get(name, args...)
	if err != nil {
		return 0, err
	}
	if n, ok := v.(int); ok {
		return n, nil
	}
	discard(v)
	return 0, fmt.Errorf("%s is not a number", name)
}

func (d *dispatch) getBool(name string, args ...any) (bool, error) {
	v, err := d.get(name, args...)
	if err != nil {
		return false, err
	}
	switch b := v.(type) {
	case bool:
		return b, nil
	case int:
		return b != 0, nil
	}
	discard(v)
	return false, fmt.Errorf("%s is not a yes or no", name)
}

func (d *dispatch) getObject(name string, args ...any) (*dispatch, error) {
	v, err := d.get(name, args...)
	if err != nil {
		return nil, err
	}
	return asDispatch(name, v)
}

// asDispatch makes a value that is an object one that can be called by
// name.
func asDispatch(what string, v any) (*dispatch, error) {
	switch o := v.(type) {
	case *dispatch:
		return o, nil
	case unknown:
		defer release(uintptr(o))
		p, err := queryInterface(uintptr(o), &iidDispatch)
		if err != nil {
			return nil, err
		}
		return &dispatch{p}, nil
	}
	return nil, fmt.Errorf("%s is not an object", what)
}

// discard releases a value that is not wanted.
func discard(v any) {
	switch o := v.(type) {
	case *dispatch:
		o.release()
	case unknown:
		release(uintptr(o))
	}
}

// each walks a collection. An object that fn gets is released after fn
// returns.
func (d *dispatch) each(fn func(item any) error) error {
	v, err := d.invoke("_NewEnum", dispidNewEnum, dispatchGet|dispatchMethod, nil)
	if err != nil {
		return err
	}
	var obj uintptr
	switch o := v.(type) {
	case *dispatch:
		obj = o.p
	case unknown:
		obj = uintptr(o)
	default:
		return errors.New("_NewEnum is not an object")
	}
	defer release(obj)
	enum, err := queryInterface(obj, &iidEnumVariant)
	if err != nil {
		return err
	}
	defer release(enum)
	for {
		var item variant
		var fetched uint32
		hr, _, _ := syscall.SyscallN(method(enum, vtEnumNext), enum, 1, uintptr(unsafe.Pointer(&item)), uintptr(unsafe.Pointer(&fetched)))
		if failed(hr) {
			return &comError{what: "the next of a list", hr: uint32(hr)}
		}
		if hr != 0 || fetched == 0 { // S_FALSE: the end
			return nil
		}
		value, err := item.take()
		if err != nil {
			return err
		}
		err = fn(value)
		discard(value)
		if err != nil {
			return err
		}
	}
}
