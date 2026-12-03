//go:build windows

package firewall

import (
	"errors"
	"reflect"
	"testing"

	"github.com/mevdschee/sfw4win/internal/rule"
	"golang.org/x/sys/windows/registry"
)

// The store with a key of its own, so that a test on a real computer
// leaves the state of sfw4win alone. It needs an administrator.
func TestRegistryStore(t *testing.T) {
	const key = `SOFTWARE\sfw4win-test`
	s := registryStore{key: key}
	exists := func() bool {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE)
		if err == nil {
			k.Close()
		}
		return err == nil
	}
	if st, err := s.Load(); err != nil || st.Saved != nil || st.Audit != nil {
		t.Fatalf("nothing saved: %+v, %v", st, err)
	}
	if err := s.Save(State{}); err != nil {
		t.Fatalf("save nothing without a key: %v", err)
	}
	want := State{Saved: &Settings{}, Audit: map[string]uint32{"{x}": 3}}
	want.Saved.Profiles[1] = Profile{Enabled: true, In: rule.Deny, Out: rule.Allow}
	if err := s.Save(want); err != nil {
		if IsAccessDenied(err) || errors.Is(err, registry.ErrNotExist) {
			t.Skip("not an administrator")
		}
		t.Fatal(err)
	}
	defer registry.DeleteKey(registry.LOCAL_MACHINE, key)
	if got, err := s.Load(); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("loaded %+v, %v", got, err)
	}

	// With a key of the installer in it the key stays, without the state.
	sub, _, err := registry.CreateKey(registry.LOCAL_MACHINE, key+`\Installer`, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	sub.Close()
	if err := s.Save(State{}); err != nil {
		t.Fatalf("save nothing: %v", err)
	}
	if got, err := s.Load(); err != nil || got.Saved != nil || got.Audit != nil || !exists() {
		t.Fatalf("after saving nothing: %+v, %v, key exists %v", got, err, exists())
	}

	// Without it the key goes too.
	registry.DeleteKey(registry.LOCAL_MACHINE, key+`\Installer`)
	if err := s.Save(want); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(State{}); err != nil || exists() {
		t.Fatalf("save nothing: %v, key exists %v", err, exists())
	}
}
