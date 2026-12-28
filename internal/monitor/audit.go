package monitor

import (
	"github.com/maussoft/sfw4win/internal/firewall"
)

// The parts of the audit policy of Windows that the monitor needs, by the
// GUID of the subcategory. The names differ per language of Windows.
const (
	// SubConnection is "Filtering Platform Connection": a failure there
	// is a blocked connection.
	SubConnection = "{0CCE9226-69AE-11D9-BED3-505054503030}"
	// SubProcess is "Process Creation": a success there is the start of
	// a program.
	SubProcess = "{0CCE922B-69AE-11D9-BED3-505054503030}"
	// SubCommandLine is no subcategory but the policy "Include command
	// line in process creation events": when on (AuditSuccess), the start
	// of a program has its command line, also of one that ends at once.
	SubCommandLine = "CommandLine"

	AuditSuccess = 1
	AuditFailure = 2
)

// needed is what the monitor needs written to the security log.
var needed = []struct {
	sub string
	bit uint32
}{
	{SubConnection, AuditFailure},
	{SubProcess, AuditSuccess},
	{SubCommandLine, AuditSuccess},
}

// Auditor reads and writes the audit policy of Windows: for a subcategory
// whether successes, failures or both go to the security log, and for
// SubCommandLine whether it is on.
type Auditor interface {
	Get(sub string) (uint32, error)
	Set(sub string, flags uint32) error
}

// EnableAudit makes Windows write the blocked connections and the starts
// of programs to its security log. What it wrote before is saved first,
// so that RestoreAudit can undo this, also after a crash.
func EnableAudit(a Auditor, store firewall.Store) error {
	for _, n := range needed {
		cur, err := a.Get(n.sub)
		if err != nil {
			return err
		}
		if cur&n.bit != 0 {
			continue
		}
		st, err := store.Load()
		if err != nil {
			return err
		}
		if _, saved := st.Audit[n.sub]; !saved {
			if st.Audit == nil {
				st.Audit = map[string]uint32{}
			}
			st.Audit[n.sub] = cur
			if err := store.Save(st); err != nil {
				return err
			}
		}
		if err := a.Set(n.sub, cur|n.bit); err != nil {
			return err
		}
	}
	return nil
}

// RestoreAudit undoes EnableAudit: what sfw4win switched on is switched
// off again. What was on before, or was changed by somebody else since,
// stays as it is.
func RestoreAudit(a Auditor, store firewall.Store) error {
	st, err := store.Load()
	if err != nil || len(st.Audit) == 0 {
		return err
	}
	for _, n := range needed {
		before, saved := st.Audit[n.sub]
		if !saved {
			continue
		}
		cur, err := a.Get(n.sub)
		if err != nil {
			return err
		}
		if want := cur&^n.bit | before&n.bit; want != cur {
			if err := a.Set(n.sub, want); err != nil {
				return err
			}
		}
		delete(st.Audit, n.sub)
	}
	if len(st.Audit) == 0 {
		st.Audit = nil
	}
	return store.Save(st)
}
