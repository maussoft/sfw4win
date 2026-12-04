//go:build windows

package listen

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"github.com/mevdschee/sfw4win/internal/rule"
	"golang.org/x/sys/windows"
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	tcpTableOwnerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	udpTableOwnerModule      = 2 // UDP_TABLE_OWNER_MODULE

	errInsufficientBuffer = 122
)

// table asks Windows for one of its tables of sockets.
func table(proc *windows.LazyProc, family, class uintptr) []byte {
	if proc.Find() != nil {
		return nil
	}
	size := uint32(32 * 1024)
	for range 5 {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		switch r {
		case 0:
			return buf
		case errInsufficientBuffer:
			size += 8 * 1024 // more than was asked: sockets come and go
		default:
			return nil
		}
	}
	return nil
}

// rows cuts a table into its rows. The table starts with their number,
// and the rows start where a row of that kind can start.
func rows(buf []byte, first, size int) [][]byte {
	if len(buf) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(buf))
	var out [][]byte
	for i := 0; i < n && first+(i+1)*size <= len(buf); i++ {
		out = append(out, buf[first+i*size:first+(i+1)*size])
	}
	return out
}

// port reads a port, which Windows keeps as the network sends it.
func port(b []byte) int { return int(b[0])<<8 | int(b[1]) }

func addr4(b []byte) netip.Addr { return netip.AddrFrom4([4]byte(b[:4])) }

func addr6(b []byte) netip.Addr { return netip.AddrFrom16([16]byte(b[:16])) }

func pid(b []byte) int { return int(binary.LittleEndian.Uint32(b)) }

// List returns the sockets that programs listen on: of TCP the ones that
// wait for a connection, and of UDP the ones that a program gave a port
// itself. A program that only sends over UDP gets a port from Windows,
// and is not waiting for anybody.
func List() ([]Socket, error) {
	var out []Socket
	// MIB_TCPROW_OWNER_PID: state, local address, local port, remote
	// address, remote port, owner. Four bytes each.
	for _, row := range rows(table(procGetExtendedTCPTable, windows.AF_INET, tcpTableOwnerPIDListener), 4, 24) {
		out = append(out, Socket{PID: pid(row[20:]), Proto: rule.TCP, Port: port(row[8:]), Addr: addr4(row[4:])})
	}
	// MIB_TCP6ROW_OWNER_PID: local address (16), scope, local port,
	// remote address (16), scope, remote port, state, owner.
	for _, row := range rows(table(procGetExtendedTCPTable, windows.AF_INET6, tcpTableOwnerPIDListener), 4, 56) {
		out = append(out, Socket{PID: pid(row[52:]), Proto: rule.TCP, Port: port(row[20:]), Addr: addr6(row[0:])})
	}
	// MIB_UDPROW_OWNER_MODULE: local address, local port, owner, (4 to
	// spare), time of creation (8), flags, (4 to spare), module (128).
	// The first bit of the flags tells that the program chose the port.
	for _, row := range rows(table(procGetExtendedUDPTable, windows.AF_INET, udpTableOwnerModule), 8, 160) {
		if binary.LittleEndian.Uint32(row[24:])&1 != 0 {
			out = append(out, Socket{PID: pid(row[8:]), Proto: rule.UDP, Port: port(row[4:]), Addr: addr4(row[0:])})
		}
	}
	// MIB_UDP6ROW_OWNER_MODULE: local address (16), scope, local port,
	// owner, (4 to spare), time of creation (8), flags, (4 to spare),
	// module (128).
	for _, row := range rows(table(procGetExtendedUDPTable, windows.AF_INET6, udpTableOwnerModule), 8, 176) {
		if binary.LittleEndian.Uint32(row[40:])&1 != 0 {
			out = append(out, Socket{PID: pid(row[24:]), Proto: rule.UDP, Port: port(row[20:]), Addr: addr6(row[0:])})
		}
	}
	names := programs()
	paths := map[int]string{}
	for i := range out {
		p := out[i].PID
		path, ok := paths[p]
		if !ok {
			path = program(p, names[p])
			paths[p] = path
		}
		out[i].Program = path
	}
	return out, nil
}

// programs lists the names of the programs that run, by their number.
func programs() map[int]string {
	out := map[int]string{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err := windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		out[int(entry.ProcessID)] = windows.UTF16ToString(entry.ExeFile[:])
	}
	return out
}

// program is the full path of a program that runs, or else its name.
// Windows itself listens as number 4, and a rule knows it as "System".
func program(pid int, name string) string {
	if pid == 4 || pid == 0 {
		return "System"
	}
	if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid)); err == nil {
		defer windows.CloseHandle(h)
		buf := make([]uint16, windows.MAX_LONG_PATH)
		size := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) == nil && size > 0 {
			return windows.UTF16ToString(buf[:size])
		}
	}
	if name == "" {
		return "program " + itoa(pid)
	}
	return name
}
