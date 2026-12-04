//go:build windows

package netif

// This test runs on Windows and with Wine:
//
//	GOOS=windows go test -c -o netif.test.exe ./internal/netif
//	wine netif.test.exe -test.run Windows

import "testing"

// TestWindowsList reads the network interfaces of this computer. Which
// ones there are is not known here, only what each of them must have.
func TestWindowsList(t *testing.T) {
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, i := range list {
		if i.Name == "" || i.Kind == "" {
			t.Errorf("an interface without a name or a kind: %+v", i)
		}
		if names[i.Name] {
			t.Errorf("%q is there twice", i.Name)
		}
		names[i.Name] = true
		for _, a := range i.Addrs {
			if !a.IsValid() || a.Addr().IsLoopback() {
				t.Errorf("%q has the address %v", i.Name, a)
			}
		}
		if _, ok := Named(list, i.Name); !ok {
			t.Errorf("%q is not found by its name", i.Name)
		}
		t.Logf("%s: %s, %s, connected %v", i.Name, i.Kind, i.Address(), i.Up)
	}
}
