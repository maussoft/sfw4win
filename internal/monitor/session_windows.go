//go:build windows

package monitor

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/maussoft/sfw4win/internal/firewall"
	"github.com/maussoft/sfw4win/internal/sign"
)

// Session is the monitor at work: Windows writes the blocked connections
// and the starts of programs to its security log, and the session reads
// them.
type Session struct {
	watcher *Watcher
	auditor Auditor
	store   firewall.Store

	mu       sync.Mutex
	lastSnap time.Time
	names    names

	blocked, started, unread atomic.Int64
}

// Stats tells what was read from the log of Windows so far.
func (s *Session) Stats() Stats {
	return Stats{
		Blocked: int(s.blocked.Load()),
		Started: int(s.started.Load()),
		Unread:  int(s.unread.Load()) + s.watcher.Lost(),
	}
}

// Start switches the logging on and starts reading. The starts of
// programs go to the table of the tracker; onBlocked gets each blocked
// connection, on another goroutine than the caller's. It needs an
// administrator.
func Start(tr *Tracker, store firewall.Store, onBlocked func(*Blocked)) (*Session, error) {
	s := &Session{auditor: OpenAuditor(), store: store}
	if err := EnableAudit(s.auditor, store); err != nil {
		return nil, err
	}
	tr.Drives = DriveMap()
	tr.Services = ServiceNames
	tr.Procs.Live = Snapshot
	s.snapshot(tr.Procs)
	w, err := Watch(func(xml string) {
		ev, err := ParseEvent(xml)
		if err != nil {
			s.unread.Add(1)
			return
		}
		switch e := ev.(type) {
		case *Started:
			s.started.Add(1)
			if e.CommandLine == "" {
				// Now, because it may end soon.
				e.CommandLine = commandLineOf(e.PID, e.Time)
			}
			tr.Procs.Start(Proc{PID: e.PID, ParentPID: e.ParentPID, Path: e.Path, ParentPath: e.ParentPath, Started: e.Time,
				CommandLine: e.CommandLine, Account: e.Account})
		case *Blocked:
			if !e.Outbound {
				return
			}
			s.blocked.Add(1)
			// A program from before the log was read is in the list of
			// Windows, if it still runs.
			if _, ok := tr.Procs.Lookup(e.PID, e.Time); !ok {
				s.snapshot(tr.Procs)
			}
			// Who signed the program. Checking reads the whole file, so
			// it is done here and not where the window waits for it.
			path := tr.Drives.Path(e.App)
			e.Signer = sign.Publisher(path)
			e.Created = created(path)
			e.RemoteName = s.names.lookup(e.RemoteAddr)
			onBlocked(e)
		}
	})
	if err != nil {
		RestoreAudit(s.auditor, store)
		return nil, err
	}
	s.watcher = w
	return s, nil
}

// snapshot puts the programs that run now in the table, at most once a
// second.
func (s *Session) snapshot(t *Table) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.lastSnap) < time.Second {
		return
	}
	for _, p := range Snapshot() {
		t.Add(p)
	}
	s.lastSnap = time.Now()
}

// Keep switches the logging on again when somebody switched it off.
func (s *Session) Keep() error { return EnableAudit(s.auditor, s.store) }

// Stop stops reading and switches off the logging that Start switched on.
func (s *Session) Stop() error {
	s.watcher.Close()
	return RestoreAudit(s.auditor, s.store)
}
