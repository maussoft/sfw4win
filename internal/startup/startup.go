// Package startup starts sfw4win when a user signs in. The window of
// sfw4win needs the rights of an administrator, and Windows asks for those
// each time, except for a scheduled task that is set to run with the
// highest rights. So the start is such a task, and making it needs an
// administrator once.
package startup

import (
	"encoding/xml"
	"strings"
)

// TaskName is the name of the task in the Task Scheduler of Windows.
const TaskName = "sfw4win"

// Flag is the argument that tells sfw4win that the task started it: it
// then shows only its icon in the notification area.
const Flag = "--autostart"

// TaskXML is the task: when somebody signs in, start the program as that
// user, with the rights of an administrator when the user has them.
func TaskXML(exe string) string {
	var path strings.Builder
	xml.EscapeText(&path, []byte(`"`+exe+`"`))
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Shows the connections that the firewall of Windows blocked. Made by sfw4win; switch it off in the menu of sfw4win.</Description>
    <URI>\` + TaskName + `</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <GroupId>S-1-5-32-545</GroupId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + path.String() + `</Command>
      <Arguments>` + Flag + `</Arguments>
    </Exec>
  </Actions>
</Task>
`
}
