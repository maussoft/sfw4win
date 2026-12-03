//go:build windows

package firewall

import (
	"runtime"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// policyKey is where Windows keeps the settings and the rules of its
// firewall. Whatever changes them, sfw4win itself, its command line or the
// settings screen of Windows, changes this key.
const policyKey = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`

// Watch calls fn, on a goroutine of its own, each time something changes
// the settings or the rules of the firewall of Windows. The function that
// it returns stops that.
func Watch(fn func()) (stop func(), err error) {
	return watchKey(policyKey, fn)
}

func watchKey(path string, fn func()) (func(), error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.NOTIFY)
	if err != nil {
		return nil, err
	}
	changed, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		key.Close()
		return nil, err
	}
	quit, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.CloseHandle(changed)
		key.Close()
		return nil, err
	}
	const (
		changeName  = 0x1        // a key was added or removed
		changeValue = 0x4        // a value was added, changed or removed
		anyThread   = 0x10000000 // the wait is not of the thread that asked
	)
	done := make(chan struct{})
	go func() {
		// Windows before 8 ends the wait when the thread that asked for
		// it ends, so the thread stays with this goroutine.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(done)
		flags := uint32(changeName | changeValue | anyThread)
		for {
			err := windows.RegNotifyChangeKeyValue(windows.Handle(key), true, flags, changed, true)
			if err != nil && flags&anyThread != 0 {
				flags &^= anyThread
				err = windows.RegNotifyChangeKeyValue(windows.Handle(key), true, flags, changed, true)
			}
			if err != nil {
				return
			}
			which, err := windows.WaitForMultipleObjects([]windows.Handle{quit, changed}, false, windows.INFINITE)
			if err != nil || which != windows.WAIT_OBJECT_0+1 {
				return
			}
			fn()
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			windows.SetEvent(quit)
			<-done
			windows.CloseHandle(quit)
			windows.CloseHandle(changed)
			key.Close()
		})
	}, nil
}
