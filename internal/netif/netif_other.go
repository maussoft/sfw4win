//go:build !windows

package netif

// List returns the network interfaces of the computer. sfw4win only runs
// on Windows: elsewhere there are none to make a rule for.
func List() ([]Interface, error) { return nil, nil }
