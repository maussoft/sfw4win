//go:build windows

package monitor

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wevtapi = windows.NewLazySystemDLL("wevtapi.dll")

	procEvtSubscribe = wevtapi.NewProc("EvtSubscribe")
	procEvtNext      = wevtapi.NewProc("EvtNext")
	procEvtRender    = wevtapi.NewProc("EvtRender")
	procEvtClose     = wevtapi.NewProc("EvtClose")
)

const (
	evtSubscribeToFutureEvents = 1
	evtRenderEventXML          = 1

	// pollTime is how long the watcher waits for Windows to tell that
	// there are events before it looks by itself, in milliseconds.
	pollTime = 1000
)

// Watcher reads the security log as it grows.
type Watcher struct {
	sub    uintptr        // the subscription
	signal windows.Handle // set by Windows when there are events
	stop   windows.Handle
	done   sync.WaitGroup
	lost   atomic.Int64 // events that could not be written as XML
}

// Lost is the number of events that could not be read.
func (w *Watcher) Lost() int {
	if w == nil {
		return 0
	}
	return int(w.lost.Load())
}

// Watch starts reading the events of Query that are written from now on.
// It calls fn with each event in XML, on a goroutine of its own. Reading
// the security log needs an administrator.
func Watch(fn func(xml string)) (*Watcher, error) {
	if err := wevtapi.Load(); err != nil {
		return nil, err
	}
	w := &Watcher{}
	var err error
	// Reset by hand, and set from the start as in the example of
	// Microsoft, so that the first read does not wait for Windows.
	if w.signal, err = windows.CreateEvent(nil, 1, 1, nil); err != nil {
		return nil, err
	}
	if w.stop, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		windows.CloseHandle(w.signal)
		return nil, err
	}
	channel, _ := windows.UTF16PtrFromString(Channel)
	query, _ := windows.UTF16PtrFromString(Query)
	sub, _, callErr := procEvtSubscribe.Call(0, uintptr(w.signal), uintptr(unsafe.Pointer(channel)),
		uintptr(unsafe.Pointer(query)), 0, 0, 0, evtSubscribeToFutureEvents)
	if sub == 0 {
		windows.CloseHandle(w.signal)
		windows.CloseHandle(w.stop)
		if errors.Is(callErr, windows.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("cannot read the security log of Windows: %w", callErr)
		}
		return nil, fmt.Errorf("cannot follow the security log of Windows: %w", callErr)
	}
	w.sub = sub
	w.done.Add(1)
	go w.run(fn)
	return w, nil
}

func (w *Watcher) run(fn func(xml string)) {
	defer w.done.Done()
	for {
		// Windows sets the signal when there are events. The watcher
		// does not count on it: it also looks every second, so that a
		// signal that does not come costs a second and not everything.
		which, err := windows.WaitForMultipleObjects([]windows.Handle{w.stop, w.signal}, false, pollTime)
		switch {
		case err != nil && which != uint32(windows.WAIT_TIMEOUT):
			return // the wait failed
		case which == uint32(windows.WAIT_TIMEOUT):
			w.drain(fn)
			continue
		case which != windows.WAIT_OBJECT_0+1:
			return // asked to stop
		}
		// An event that comes between the last read and the reset of the
		// signal would wait for the next one: read once more after it.
		for {
			w.drain(fn)
			windows.ResetEvent(w.signal)
			if w.drain(fn) == 0 || w.stopped() {
				break
			}
		}
	}
}

// stopped reports whether Close asked to stop.
func (w *Watcher) stopped() bool {
	r, _ := windows.WaitForSingleObject(w.stop, 0)
	return r == windows.WAIT_OBJECT_0
}

// drain reads the events that are there and returns how many.
func (w *Watcher) drain(fn func(xml string)) int {
	total := 0
	for {
		var events [16]uintptr
		var n uint32
		r, _, _ := procEvtNext.Call(w.sub, uintptr(len(events)), uintptr(unsafe.Pointer(&events[0])), 1000, 0, uintptr(unsafe.Pointer(&n)))
		if r == 0 || n == 0 {
			return total // no more items, or an error: wait for the signal
		}
		for _, ev := range events[:n] {
			if xml, err := render(ev); err == nil {
				fn(xml)
			} else {
				w.lost.Add(1)
			}
			procEvtClose.Call(ev)
		}
		total += int(n)
		if w.stopped() {
			return total
		}
	}
}

// render writes an event as XML.
func render(ev uintptr) (string, error) {
	buf := make([]uint16, 2048)
	for range 2 {
		var used, props uint32
		r, _, err := procEvtRender.Call(0, ev, evtRenderEventXML, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if r != 0 {
			return windows.UTF16ToString(buf[:min(int(used/2), len(buf))]), nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return "", err
		}
		buf = make([]uint16, used/2+1)
	}
	return "", windows.ERROR_INSUFFICIENT_BUFFER
}

// Close stops reading.
func (w *Watcher) Close() {
	if w == nil || w.sub == 0 {
		return
	}
	windows.SetEvent(w.stop)
	w.done.Wait()
	procEvtClose.Call(w.sub)
	windows.CloseHandle(w.signal)
	windows.CloseHandle(w.stop)
	w.sub = 0
}
