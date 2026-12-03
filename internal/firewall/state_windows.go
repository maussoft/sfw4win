//go:build windows

package firewall

import (
	"encoding/json"
	"errors"

	"golang.org/x/sys/windows/registry"
)

// The state is one value in the registry of the computer. Everybody can
// read it and only an administrator can write it, which is who can change
// the firewall.
const (
	stateKey   = `SOFTWARE\sfw4win`
	stateValue = "State"
)

type registryStore struct{ key string }

// OpenStore returns the store of the state in the registry.
func OpenStore() Store { return registryStore{key: stateKey} }

func (s registryStore) Load() (State, error) {
	var st State
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, s.key, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	defer k.Close()
	text, _, err := k.GetStringValue(stateValue)
	if errors.Is(err, registry.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if json.Unmarshal([]byte(text), &st) != nil {
		return State{}, nil // not ours to understand: start anew
	}
	return st, nil
}

func (s registryStore) Save(st State) error {
	if st.Empty() {
		// Nothing to remember: leave nothing behind.
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, s.key, registry.SET_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		err = k.DeleteValue(stateValue)
		k.Close()
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
		// The key stays when the installer has a key of its own in it.
		registry.DeleteKey(registry.LOCAL_MACHINE, s.key)
		return nil
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, s.key, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(stateValue, string(data))
}
