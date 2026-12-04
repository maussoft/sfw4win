//go:build !windows

package listen

// List returns the sockets that programs listen on. sfw4win only runs on
// Windows: elsewhere it does not look.
func List() ([]Socket, error) { return nil, nil }
