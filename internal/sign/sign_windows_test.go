//go:build windows

package sign

import (
	"os"
	"testing"
)

// The test itself is a program without a signature.
func TestVerifyUnsigned(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if name, err := verify(exe); err == nil || name != "" {
		t.Errorf("the test is signed by %q", name)
	}
	if got := Publisher(exe); got != "" {
		t.Errorf("Publisher: %q", got)
	}
}

// SFW4WIN_SIGNED is a signed program to try, and SFW4WIN_SIGNER who
// signed it.
func TestVerifySigned(t *testing.T) {
	file, want := os.Getenv("SFW4WIN_SIGNED"), os.Getenv("SFW4WIN_SIGNER")
	if file == "" {
		t.Skip("SFW4WIN_SIGNED is not set")
	}
	name, err := verify(file)
	t.Logf("%s: signed by %q (%v)", file, name, err)
	if err != nil || (want != "" && name != want) {
		t.Errorf("signed by %q (%v), want %q", name, err, want)
	}
}
