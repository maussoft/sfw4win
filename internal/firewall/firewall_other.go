//go:build !windows

package firewall

func isDenied(error) bool { return false }
