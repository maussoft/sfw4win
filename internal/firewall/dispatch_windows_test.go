//go:build windows

package firewall

// These tests run on Windows and with Wine:
//
//	GOOS=windows go test -c -o firewall.test.exe ./internal/firewall
//	wine firewall.test.exe
//
// They call objects that every Windows has, to check the calls by name
// that the firewall is reached with. The firewall itself is not touched.

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"testing"

	"golang.org/x/sys/windows"
)

func startCOM(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err != nil && err != windows.Errno(1) { // S_FALSE: started already
		t.Fatalf("CoInitializeEx: %v", err)
	}
	t.Cleanup(func() {
		windows.CoUninitialize()
		runtime.UnlockOSThread()
	})
}

func TestDispatchDictionary(t *testing.T) {
	startCOM(t)
	d, err := createObject("Scripting.Dictionary")
	if err != nil {
		t.Fatal(err)
	}
	defer d.release()

	if _, err := d.call("Add", "one", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.call("Add", "two", "second"); err != nil {
		t.Fatal(err)
	}
	if n, err := d.getInt("Count"); err != nil || n != 2 {
		t.Errorf("Count = %d, %v", n, err)
	}
	// A property with an argument, read and written.
	if s, err := d.getString("Item", "two"); err != nil || s != "second" {
		t.Errorf("Item(two) = %q, %v", s, err)
	}
	if err := d.put("Item", "one", 11); err != nil {
		t.Fatal(err)
	}
	if n, err := d.getInt("Item", "one"); err != nil || n != 11 {
		t.Errorf("Item(one) = %d, %v", n, err)
	}
	// A yes or no as a result.
	for key, want := range map[string]bool{"one": true, "three": false} {
		v, err := d.call("Exists", key)
		if got, ok := v.(bool); err != nil || !ok || got != want {
			t.Errorf("Exists(%s) = %v, %v", key, v, err)
		}
	}
	// Walking a collection.
	var keys []string
	err = d.each(func(item any) error {
		keys = append(keys, item.(string))
		return nil
	})
	sort.Strings(keys)
	if err != nil || !reflect.DeepEqual(keys, []string{"one", "two"}) {
		t.Errorf("keys %q, %v", keys, err)
	}
	// A list of texts, as an argument and as a result. The names of the
	// network interfaces of a rule go to the firewall this way.
	if _, err := d.call("Add", "list", []string{"Ethernet", "vEthernet (WSL)", ""}); err != nil {
		t.Fatal(err)
	}
	if list, err := d.getStrings("Item", "list"); err != nil || !reflect.DeepEqual(list, []string{"Ethernet", "vEthernet (WSL)", ""}) {
		t.Errorf("Item(list) = %q, %v", list, err)
	}
	if _, err := d.call("Remove", "list"); err != nil {
		t.Fatal(err)
	}
	all, err := d.getStrings("Keys")
	sort.Strings(all)
	if err != nil || !reflect.DeepEqual(all, []string{"one", "two"}) {
		t.Errorf("Keys = %q, %v", all, err)
	}
	if none, err := d.getStrings("Item", "nothing"); err != nil || len(none) != 0 {
		t.Errorf("a list that is not there = %q, %v", none, err)
	}
	if _, err := d.call("Remove", "nothing"); err != nil {
		t.Fatal(err)
	}
	// An error of the object: the key is there already.
	if _, err := d.call("Add", "one", 1); err == nil {
		t.Error("adding a key twice gave no error")
	}
	// A name that the object does not have.
	if _, err := d.get("NoSuchThing"); err == nil {
		t.Error("an unknown name gave no error")
	}
}

func TestDispatchBoolAndObject(t *testing.T) {
	startCOM(t)
	fso, err := createObject("Scripting.FileSystemObject")
	if err != nil {
		t.Fatal(err)
	}
	defer fso.release()
	path := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := fso.call("FileExists", path); err != nil || ok != true {
		t.Errorf("FileExists = %v, %v", ok, err)
	}
	// CreateTextFile(name, overwrite): a false that arrives as true would
	// overwrite the file.
	if v, err := fso.call("CreateTextFile", path, false); err == nil {
		discard(v)
		t.Error("CreateTextFile without overwrite replaced the file")
	}
	v, err := fso.call("CreateTextFile", path, true)
	if err != nil {
		t.Fatalf("CreateTextFile with overwrite: %v", err)
	}
	// The result is an object, and an object can be an argument... of its
	// own methods at least.
	stream, err := asDispatch("CreateTextFile", v)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.call("Write", "hello"); err != nil {
		t.Error(err)
	}
	if _, err := stream.call("Close"); err != nil {
		t.Error(err)
	}
	stream.release()
	if data, _ := os.ReadFile(path); string(data) != "hello" {
		t.Errorf("the file has %q", data)
	}
	// An object as a property.
	drives, err := fso.getObject("Drives")
	if err != nil {
		t.Fatal(err)
	}
	defer drives.release()
	if n, err := drives.getInt("Count"); err != nil || n < 1 {
		t.Errorf("Drives.Count = %d, %v", n, err)
	}
	count := 0
	if err := drives.each(func(item any) error {
		drive, err := asDispatchKeep(item)
		if err != nil {
			return err
		}
		if _, err := drive.getString("DriveLetter"); err != nil {
			return err
		}
		count++
		return nil
	}); err != nil || count < 1 {
		t.Errorf("walked %d drives, %v", count, err)
	}
}

// asDispatchKeep is asDispatch for an item of each, which each releases.
func asDispatchKeep(item any) (*dispatch, error) {
	if d, ok := item.(*dispatch); ok {
		return d, nil
	}
	return nil, os.ErrInvalid
}

func TestComError(t *testing.T) {
	err := &comError{what: "Add", hr: hrAccessDenied}
	if !IsAccessDenied(err) || IsAccessDenied(&comError{hr: 0x80004005}) || !IsAccessDenied(ErrAccessDenied) {
		t.Error("IsAccessDenied")
	}
	if err.Error() == "" {
		t.Error("no text")
	}
}
