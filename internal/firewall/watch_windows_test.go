//go:build windows

package firewall

import (
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

func TestWatchKey(t *testing.T) {
	const path = `SOFTWARE\sfw4win-test-watch`
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE)
	if err != nil {
		t.Skip("not an administrator: ", err)
	}
	defer registry.DeleteKey(registry.LOCAL_MACHINE, path)
	defer key.Close()

	seen := make(chan struct{}, 16)
	stop, err := watchKey(path, func() { seen <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	wait := func(what string) {
		t.Helper()
		select {
		case <-seen:
		case <-time.After(5 * time.Second):
			t.Fatalf("no call after %s", what)
		}
	}
	time.Sleep(100 * time.Millisecond) // let it start to wait
	if err := key.SetStringValue("rule", "one"); err != nil {
		t.Fatal(err)
	}
	wait("a new value")
	time.Sleep(100 * time.Millisecond)
	// A key under it, as the profiles of the firewall are.
	sub, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path+`\Sub`, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	wait("a new key")
	time.Sleep(100 * time.Millisecond)
	for len(seen) > 0 {
		<-seen
	}
	sub.SetDWordValue("on", 1)
	wait("a value in a key under it")
	sub.Close()
	registry.DeleteKey(registry.LOCAL_MACHINE, path+`\Sub`)

	stop()
	stop() // twice does no harm
	for len(seen) > 0 {
		<-seen
	}
	key.SetStringValue("rule", "two")
	select {
	case <-seen:
		t.Error("a call after stop")
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := watchKey(`SOFTWARE\sfw4win-no-such-key`, func() {}); err == nil {
		t.Error("no error for a key that is not there")
	}
}
