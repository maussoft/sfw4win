//go:build !windows

package sign

import "errors"

// verify checks the signature of a file, which only Windows can.
func verify(string) (string, error) { return "", errors.New("signatures are checked by Windows") }
