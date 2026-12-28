//go:build windows

package monitor

import (
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Snapshot lists the programs that run now. The path and the start of a
// program that Windows protects are not known: it is listed by its name.
func Snapshot() []Proc {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var out []Proc
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err := windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		p := Proc{PID: int(entry.ProcessID), ParentPID: int(entry.ParentProcessID), Path: windows.UTF16ToString(entry.ExeFile[:])}
		if p.PID == 0 {
			continue // the idle process
		}
		if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID); err == nil {
			buf := make([]uint16, windows.MAX_LONG_PATH)
			size := uint32(len(buf))
			if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) == nil && size > 0 {
				p.Path = windows.UTF16ToString(buf[:size])
			}
			p.Started = startOf(h)
			p.CommandLine = commandLine(h)
			windows.CloseHandle(h)
		}
		out = append(out, p)
	}
	return out
}

// startOf tells when a program was started, or the zero time.
func startOf(h windows.Handle) time.Time {
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) != nil {
		return time.Time{}
	}
	return time.Unix(0, created.Nanoseconds()).UTC()
}

// commandLine reads how a program was started. It is empty when Windows
// does not tell.
func commandLine(h windows.Handle) string {
	buf := make([]byte, 1024)
	for range 2 {
		var used uint32
		err := windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)), &used)
		if err == nil {
			// The text is in the buffer too, after the string.
			return (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0])).String()
		}
		if int(used) <= len(buf) {
			return ""
		}
		buf = make([]byte, used)
	}
	return ""
}

// commandLineOf reads how the program with a number was started. It is
// empty when the program ended, also when another one has its number now.
func commandLineOf(pid int, started time.Time) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	if absDuration(startOf(h).Sub(started)) > slack {
		return ""
	}
	return commandLine(h)
}

// DriveMap finds which disk of the kernel each drive letter is.
func DriveMap() Drives {
	d := Drives{}
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return d
	}
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		letter := string(rune('A'+i)) + ":"
		name, _ := windows.UTF16PtrFromString(letter)
		buf := make([]uint16, 1024)
		n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			continue
		}
		device := strings.ToLower(windows.UTF16ToString(buf))
		if device != "" {
			d[device] = letter
		}
	}
	// A program on a network share.
	d[`\device\mup`] = `\`
	d[`\device\lanmanredirector`] = `\`
	return d
}

// ServiceNames names the services that run in a program, such as one of
// the many svchost.exe: "Windows Update, Delivery Optimization". It is
// empty when there are none or they cannot be read.
func ServiceNames(pid int) string {
	mgr, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return ""
	}
	defer windows.CloseServiceHandle(mgr)
	var needed, count, resume uint32
	buf := make([]byte, 64*1024)
	for range 3 {
		err = windows.EnumServicesStatusEx(mgr, windows.SC_ENUM_PROCESS_INFO, windows.SERVICE_WIN32, windows.SERVICE_ACTIVE,
			&buf[0], uint32(len(buf)), &needed, &count, &resume, nil)
		if err != windows.ERROR_MORE_DATA {
			break
		}
		buf = make([]byte, len(buf)+int(needed))
		resume = 0
	}
	if err != nil || count == 0 {
		return ""
	}
	var names []string
	for _, s := range unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), count) {
		if int(s.ServiceStatusProcess.ProcessId) != pid {
			continue
		}
		name := windows.UTF16PtrToString(s.DisplayName)
		if name == "" {
			name = windows.UTF16PtrToString(s.ServiceName)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}
