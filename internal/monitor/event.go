// Package monitor finds out which programs the firewall of Windows
// blocks. Windows does not ask or tell when it blocks an outgoing
// connection, but it can write each one to its security log (event 5157).
// The monitor switches that on, reads the log as it grows and keeps the
// list of the programs that were blocked and have no rule yet.
//
// It also reads the start of every program from the same log (event 4688),
// to know which program started which. That is how a blocked program is
// shown with the programs that led to it, and how a rule can count for
// everything that a program starts.
package monitor

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The events of the security log that the monitor reads.
const (
	EventBlocked = 5157 // the Windows Filtering Platform has blocked a connection
	EventStarted = 4688 // a new process has been created

	// Query selects them in the log.
	Query = "*[System[(EventID=5157 or EventID=4688)]]"
	// Channel is the log they are in.
	Channel = "Security"
)

// Blocked is a connection that the firewall blocked.
type Blocked struct {
	Time     time.Time
	PID      int
	App      string // as the log has it: "\device\harddiskvolume3\...\app.exe" or "System"
	Outbound bool
	// The other end, and the protocol by its number (6 is TCP, 17 UDP).
	RemoteAddr string
	RemotePort int
	Proto      int
	// Signer is the publisher that signed the program, or empty. The log
	// does not have it: who reads the log checks the file.
	Signer string
	// RemoteName is the name that the program looked up for the other
	// end, when Windows still remembers it, and Created is when the file
	// of the program was made. Who reads the log finds them as well.
	RemoteName string
	Created    time.Time
}

// Started is the start of a program.
type Started struct {
	Time       time.Time
	PID        int
	ParentPID  int
	Path       string
	ParentPath string // empty before Windows 10 1607
	// CommandLine is empty unless a policy of Windows puts it in the log.
	CommandLine string
	Account     string // the account that it runs as
}

type xmlEvent struct {
	System struct {
		EventID int `xml:"EventID"`
		Time    struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

// ParseEvent reads an event of the security log as Windows renders it in
// XML. It returns a *Blocked, a *Started, or nil for another event.
func ParseEvent(text string) (any, error) {
	var ev xmlEvent
	if err := xml.Unmarshal([]byte(text), &ev); err != nil {
		return nil, err
	}
	data := make(map[string]string, len(ev.Data))
	for _, d := range ev.Data {
		data[d.Name] = strings.TrimSpace(d.Value)
	}
	at, _ := time.Parse(time.RFC3339Nano, ev.System.Time.SystemTime)
	switch ev.System.EventID {
	case EventBlocked:
		pid, err := number(data["ProcessID"])
		if err != nil {
			return nil, fmt.Errorf("event %d: process %q", EventBlocked, data["ProcessID"])
		}
		b := &Blocked{Time: at, PID: pid, App: data["Application"], RemoteAddr: data["DestAddress"]}
		// %%14592 is inbound and %%14593 outbound.
		dir := data["Direction"]
		b.Outbound = strings.Contains(dir, "14593") || strings.EqualFold(dir, "Outbound")
		b.RemotePort, _ = number(data["DestPort"])
		b.Proto, _ = number(data["Protocol"])
		if b.App == "" {
			return nil, fmt.Errorf("event %d: no application", EventBlocked)
		}
		return b, nil
	case EventStarted:
		pid, err := number(data["NewProcessId"])
		if err != nil {
			return nil, fmt.Errorf("event %d: process %q", EventStarted, data["NewProcessId"])
		}
		s := &Started{Time: at, PID: pid, Path: data["NewProcessName"], ParentPath: data["ParentProcessName"],
			CommandLine: data["CommandLine"]}
		s.ParentPID, _ = number(data["ProcessId"])
		// The target is only there when it is not the account of the
		// program that started this one.
		if s.Account = account(data, "Target"); s.Account == "" {
			s.Account = account(data, "Subject")
		}
		return s, nil
	}
	return nil, nil
}

// account names an account of an event: "PC\name", or empty when the event
// does not have it.
func account(data map[string]string, which string) string {
	name, domain := data[which+"UserName"], data[which+"DomainName"]
	switch {
	case data[which+"UserSid"] == "S-1-5-18":
		return "SYSTEM" // the log has the name of the computer for it
	case name == "" || name == "-":
		return ""
	case domain == "" || domain == "-":
		return name
	}
	return domain + `\` + name
}

// number reads a number of the log, which is decimal or, with 0x, hex.
func number(s string) (int, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 0, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bad number %q", s)
	}
	return int(n), nil
}

// ProtoName names a protocol by its number.
func ProtoName(n int) string {
	switch n {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 58:
		return "ICMPv6"
	case 0:
		return ""
	}
	return "protocol " + strconv.Itoa(n)
}

// Drives maps the name of a disk in the kernel, in lower case
// (`\device\harddiskvolume3`), to its letter ("C:"). The log names a
// program by the first, and a rule needs the second.
type Drives map[string]string

// Path turns the path of a program in the log into one with a drive
// letter. What it does not know, such as "System", is returned as it is.
func (d Drives) Path(app string) string {
	lower := strings.ToLower(app)
	best := ""
	for device := range d {
		if len(device) > len(best) && strings.HasPrefix(lower, device) &&
			(len(lower) == len(device) || lower[len(device)] == '\\') {
			best = device
		}
	}
	if best == "" {
		return app
	}
	return d[best] + app[len(best):]
}
