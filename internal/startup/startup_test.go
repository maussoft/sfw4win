package startup

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestTaskXML(t *testing.T) {
	text := TaskXML(`C:\Program Files\R&D <tools>\sfw4win.exe`)
	var task struct {
		Principals struct {
			Principal struct {
				GroupID  string `xml:"GroupId"`
				RunLevel string
			}
		}
		Settings struct{ ExecutionTimeLimit string }
		Actions  struct {
			Exec struct{ Command, Arguments string }
		}
	}
	// The file is written as UTF-16; here it is a Go string.
	body := strings.Replace(text, ` encoding="UTF-16"`, "", 1)
	if err := xml.Unmarshal([]byte(body), &task); err != nil {
		t.Fatal(err)
	}
	if got := task.Actions.Exec.Command; got != `"C:\Program Files\R&D <tools>\sfw4win.exe"` {
		t.Errorf("command %q", got)
	}
	if task.Actions.Exec.Arguments != Flag || task.Principals.Principal.RunLevel != "HighestAvailable" ||
		task.Principals.Principal.GroupID != "S-1-5-32-545" || task.Settings.ExecutionTimeLimit != "PT0S" {
		t.Errorf("task: %+v", task)
	}
}
