//go:build windows

package listen

// This test runs on Windows and with Wine:
//
//	GOOS=windows go test -c -o listen.test.exe ./internal/listen
//	wine listen.test.exe -test.run Windows

import (
	"net"
	"os"
	"strings"
	"testing"

	"github.com/mevdschee/sfw4win/internal/rule"
)

// TestWindowsList listens itself and looks for that in what Windows
// tells about the programs that listen.
func TestWindowsList(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip("cannot listen:", err)
	}
	defer tcp.Close()
	want := map[rule.Proto]int{rule.TCP: tcp.Addr().(*net.TCPAddr).Port}
	// Wine cannot make this one the way Go asks for it.
	if udp, err := net.ListenPacket("udp4", "127.0.0.1:0"); err == nil {
		defer udp.Close()
		want[rule.UDP] = udp.LocalAddr().(*net.UDPAddr).Port
	}

	sockets, err := List()
	if err != nil {
		t.Fatal(err)
	}
	found := map[rule.Proto]Socket{}
	for _, s := range sockets {
		if s.Port <= 0 || s.Port > 65535 || !s.Addr.IsValid() {
			t.Errorf("not a socket: %+v", s)
		}
		if s.Port == want[s.Proto] && s.Addr.IsLoopback() {
			found[s.Proto] = s
		}
	}
	exe, _ := os.Executable()
	for proto, port := range want {
		s, ok := found[proto]
		if !ok {
			t.Errorf("%d/%s is not among the %d sockets", port, proto, len(sockets))
			continue
		}
		// Wine does not always know whose socket it is.
		if s.PID != 0 && s.PID != os.Getpid() {
			t.Errorf("%d/%s is of process %d, want %d", port, proto, s.PID, os.Getpid())
		}
		if s.PID == os.Getpid() && !strings.EqualFold(s.Program, exe) {
			t.Errorf("%d/%s is of %q, want %q", port, proto, s.Program, exe)
		}
	}
	for _, l := range Group(sockets) {
		if len(l.Addrs) == 0 || l.Program == "" {
			t.Errorf("not a program that listens: %+v", l)
		}
	}
}
