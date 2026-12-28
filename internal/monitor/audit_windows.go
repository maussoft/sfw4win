//go:build windows

package monitor

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	advapi32 = windows.NewLazySystemDLL("advapi32.dll")

	procAuditQuerySystemPolicy = advapi32.NewProc("AuditQuerySystemPolicy")
	procAuditSetSystemPolicy   = advapi32.NewProc("AuditSetSystemPolicy")
	procAuditFree              = advapi32.NewProc("AuditFree")
)

// auditPolicyInformation is AUDIT_POLICY_INFORMATION.
type auditPolicyInformation struct {
	subCategory windows.GUID
	info        uint32
	category    windows.GUID
}

// policyAuditEventNone switches a subcategory off. Zero means "leave it".
const policyAuditEventNone = 4

// windowsAuditor is the audit policy of Windows, which the command
// "auditpol" shows.
type windowsAuditor struct{}

// OpenAuditor returns the audit policy of Windows. Reading and writing it
// needs an administrator.
func OpenAuditor() Auditor {
	// The policy is behind the privilege to manage the security log,
	// which an administrator has but which is off until asked for.
	enablePrivilege("SeSecurityPrivilege")
	return windowsAuditor{}
}

func enablePrivilege(name string) error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, p, &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	return windows.AdjustTokenPrivileges(token, false, &tp, 0, nil, nil)
}

// The policy "Include command line in process creation events" is a value
// in the registry, which a group policy sets too.
const (
	cmdLineKey   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`
	cmdLineValue = "ProcessCreationIncludeCmdLine_Enabled"
)

func getCommandLine() (uint32, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, cmdLineKey, registry.QUERY_VALUE)
	if err == registry.ErrNotExist {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("cannot read the audit policy of Windows: %w", err)
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(cmdLineValue)
	if err == registry.ErrNotExist || err == nil && v == 0 {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("cannot read the audit policy of Windows: %w", err)
	}
	return AuditSuccess, nil
}

// setCommandLine switches the policy on, or off by taking the value away,
// as it is when nobody set it.
func setCommandLine(flags uint32) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, cmdLineKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("cannot change the audit policy of Windows: %w", err)
	}
	defer k.Close()
	if flags&AuditSuccess != 0 {
		err = k.SetDWordValue(cmdLineValue, 1)
	} else if err = k.DeleteValue(cmdLineValue); err == registry.ErrNotExist {
		err = nil
	}
	if err != nil {
		return fmt.Errorf("cannot change the audit policy of Windows: %w", err)
	}
	return nil
}

func (windowsAuditor) Get(sub string) (uint32, error) {
	if sub == SubCommandLine {
		return getCommandLine()
	}
	guid, err := windows.GUIDFromString(sub)
	if err != nil {
		return 0, err
	}
	var info *auditPolicyInformation
	r, _, callErr := procAuditQuerySystemPolicy.Call(uintptr(unsafe.Pointer(&guid)), 1, uintptr(unsafe.Pointer(&info)))
	if r&0xff == 0 || info == nil { // BOOLEAN is one byte
		return 0, fmt.Errorf("cannot read the audit policy of Windows: %w", callErr)
	}
	flags := info.info & (AuditSuccess | AuditFailure)
	procAuditFree.Call(uintptr(unsafe.Pointer(info)))
	return flags, nil
}

func (windowsAuditor) Set(sub string, flags uint32) error {
	if sub == SubCommandLine {
		return setCommandLine(flags)
	}
	guid, err := windows.GUIDFromString(sub)
	if err != nil {
		return err
	}
	info := auditPolicyInformation{subCategory: guid, info: flags & (AuditSuccess | AuditFailure)}
	if info.info == 0 {
		info.info = policyAuditEventNone
	}
	r, _, callErr := procAuditSetSystemPolicy.Call(uintptr(unsafe.Pointer(&info)), 1)
	if r&0xff == 0 {
		return fmt.Errorf("cannot change the audit policy of Windows: %w", callErr)
	}
	return nil
}
