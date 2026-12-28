# sfw4win

A simple firewall for Windows, like Kerio or ufw. It filters nothing itself:
it is a front end for the Windows Defender Firewall, which is solid but has a
settings screen (`wf.msc`) that is hard to use. Written in Go with
[Windigo](https://github.com/rodrigocfd/windigo).

It has two sides. For outgoing connections there is a window: choose
"Block, unless a rule allows it, and ask about new programs" and every
program that is blocked shows up in a list and in a pop-up by the clock,
where one click allows or blocks it. Programs that are signed by a publisher
you trust get their rule without a question, so that the list stays short.
For incoming connections there is a command line that works like ufw, in a
program of its own: `sfw4win-cli allow 22/tcp`. The rules it makes are in
the window too, on a tab of their own, with the network interfaces and the
programs that listen.

The rules are rules of Windows. They keep working when sfw4win is closed,
and also when it is no longer there.

## Features

- One switch blocks every outgoing connection that no rule allows. Windows
  can do that, but it never tells what it blocked. sfw4win does.
- A list of the programs that wait for you: which program, why it is
  there (not signed, in Downloads, new today, runs scripts), where it wanted
  to connect to and when. The ones to check first are on top. Allow, Block
  or Later with one click.
- A pop-up by the clock for a program without a rule, with what there is to
  know about it and the same three buttons. After a choice it tells what
  was chosen, with Undo.
- A shield in the notification area: grey while outgoing connections are
  allowed, green while they need a rule, amber while blocked programs wait
  for a rule.
- Trusted publishers, to keep it quiet. Allowing a program of Mozilla
  Corporation allows every program with a valid signature of that
  publisher: the browser, its updater and its crash reporter, also after an
  update moved them. Windows itself is trusted from the start, so that its own parts do
  not fill the list. See "Trusted publishers" for what this can and cannot
  do.
- A command line in the style of ufw for the incoming side, `sfw4win-cli`:
  `allow`, `deny`,
  `delete`, `default`, `status numbered`, `enable`, `disable`, `reset`.
- The incoming side in the window as well: the rules with their numbers,
  the network interfaces, and the programs that listen with who can reach
  them. A form adds a rule for a known service, for a port, or with every
  part of a rule, and shows the command that does the same.
- A rule can be for one network interface: only the VPN, or only the cable.
- Only its own rules. Every rule that sfw4win makes is in the group
  "sfw4win" of the firewall of Windows. It never changes or removes another
  rule, and `sfw4win-cli reset` takes back everything it did.
- Follows the light and dark app mode of Windows.
- Checks for a newer release on request (Check for updates in the menu) and
  installs it, or opens the download page in a portable copy. Nothing is
  checked automatically.

## Using it

### The window: outgoing connections

![The Outgoing tab: the programs that wait for a rule, and the rules](screenshot2.png)

Start sfw4win. The window needs the rights of an administrator, to change
the firewall and to read which connections Windows blocked, so Windows asks
for them.

Choose "Block, unless a rule allows it, and ask about new programs" on the
tab Outgoing. From then on a program without a rule cannot connect. Then use
the computer as always. A program that is blocked appears under "Waiting for
you", with why it is there and where it wanted to connect to. The programs
that deserve a look first are on top, with a red dot: the ones that nobody
signed, that are in Downloads or a temporary folder, whose file is new, or
that run what others give them. For the selected program:

- Allow lets it connect. When the program has a valid signature, its
  publisher becomes trusted: the program, and every other program that the
  publisher signed, gets an allow rule when it is blocked, without waiting
  in the list. The text next to the buttons tells what Allow will do. The
  menu of the right mouse button has "Allow only" for the program alone.
- Block makes a rule that blocks the program. It no longer asks.
- Later takes it off the list without a rule. It stays blocked, and it is
  back when it tries again.

A double click, or Details in the menu of the right mouse button, shows
everything that sfw4win found out about the program, as text to select and
copy: its command line, which for `rundll32.exe` names the DLL that it runs,
the programs that led to it with their command lines and services, and every
address that it wanted to connect to. A command line can have a password in
it, so look before you share the text. Windows writes the command line with
the start of the program, so sfw4win also has it for a program that ends at
once.

The first connection of a program fails: Windows blocks first and tells
later. Allow the program and let it try again.

![The pop-up for a blocked program, with Allow, Block and Later](screenshot3.png)

The same question comes as a pop-up by the clock, so that the window can
stay closed: the program or its publisher, what it wanted, who signed it,
where the file is and what started it, with Allow, Block and Later. A
pop-up does not take the keyboard, and its buttons do nothing in their first
second, so that typing or clicking in another window cannot allow a program
by accident. After Allow or Block the pop-up tells what was chosen for a few
seconds, and Undo takes it back. Later only hides the pop-up: it returns
when the program tries again. A click next to the buttons opens the window
with the program selected. "Show a pop-up when a program is blocked" in the
menu switches the pop-ups off; the list still has everything.

The parts of Windows itself do not wait in the list. "Microsoft Windows" is
a trusted publisher from the moment you choose Block, so they get their
rules by themselves. Remove it from the rules if you want to decide about
each of them.

The list "Rules" has the trusted publishers, with the programs that got a
rule through them, and your own rules for outgoing connections. Allow and
Block turn a rule around and Remove deletes it. Removing a trusted publisher
also removes the rules that were added for it. One program of a trusted
publisher can be blocked from the menu of the right mouse button. A double
click, Enter or Details in that menu shows everything about a rule, as text
to copy: the program, who signs its file now and when it was made, what the
rule does, why it was added, the command that makes it and its name in
Windows. For a trusted publisher it lists the programs that got a rule
through it.

"Add program" allows a program before it is ever blocked. When the program
has a valid signature, its publisher becomes trusted and the program gets
its rule through the publisher. A program without a signature gets a rule of
its own, and so does a program that always asks (see "Trusted publishers").

While no program waits, the list tells how many blocked connections and
starts of programs Windows reported so far. Numbers that stay at zero while
a program cannot connect mean that the log of Windows does not reach
sfw4win.

The close button hides the window; the shield in the notification area
brings it back. Quit is in the menu of the shield and behind "More". After
you switched the blocking on, an installed sfw4win starts when you sign in
(only the shield shows), so that you see what is blocked. "Start when I sign
in" in the menu switches that on and off.

Without sfw4win running, the rules still do their work. You only do not see
what is blocked.

### The window: incoming connections

![The Incoming tab: the network interfaces, the rules and the programs that listen](screenshot1.png)

The tab Incoming is the command line in a window. "Firewall" switches the
firewall of Windows on and off, and "Incoming" sets what happens to a
connection that no rule allows: Deny, as a new Windows has it, or Allow.

"Interfaces" lists the network interfaces of the computer with their
address and whether they are connected. "Rules" has the incoming rules with
the numbers of `sfw4win-cli status numbered`. Add makes a rule, Edit or a double
click changes one and Remove deletes it. The form has three tabs:

- Preset: a known service, such as SSH, Remote Desktop, file sharing or a
  web server.
- Simple: a port and a protocol.
- Advanced: also the program, the address that the connections go to and
  the port that they come from.

On each of them you choose Allow or Deny, the interface that the rule is
for, and where the connections come from. The links under "From" fill in the
networks of the interfaces. The form shows the command that makes the same
rule, which you can copy.

"Listening now" has the programs that wait for incoming connections, the
port and the addresses they listen on, and who can reach them according to
the rules: nobody, only this computer, or a network, with the number of the
rule that lets it in. Allow opens the form with the program and the port
filled in. Only the rules of sfw4win have a number; when a rule of Windows
itself or of another program lets the connections in, the list says so, and
then the button is Block: in Windows a rule that blocks wins from one that
allows, so a block rule of sfw4win closes the port that the rule of Windows
opened. A double click or Enter does what the button does.

### The command line: incoming connections

The commands are in `sfw4win-cli`, a program next to the window. They change
the firewall of Windows, so run them in a terminal that was started as
administrator. `sfw4win-cli status` works in any terminal.

    sfw4win-cli status
    sfw4win-cli allow 22/tcp
    sfw4win-cli allow 80,443/tcp
    sfw4win-cli allow 6000:6007/udp
    sfw4win-cli allow from 192.168.1.0/24 to any port 3389 proto tcp
    sfw4win-cli allow in on Tailscale 22/tcp
    sfw4win-cli deny 23
    sfw4win-cli status numbered
    sfw4win-cli delete 2
    sfw4win-cli delete allow 22/tcp
    sfw4win-cli default deny incoming

A new Windows already blocks incoming connections without a rule, so most of
the time `allow` is all you need. The status looks like the one of ufw:

    Status: active

    To                         Action      From
    --                         ------      ----
    22/tcp on Tailscale        ALLOW IN    Anywhere
    3389/tcp                   ALLOW IN    192.168.1.0/24
    Anywhere                   DENY OUT    C:\tools\app.exe

After `in` or `out`, `on` with the name of a network interface makes the
rule count for that interface only. The name is the one that Windows gives
it, as the tab Incoming and `ipconfig` show it.

Rules for outgoing connections and for programs work too, which is what the
window uses:

    sfw4win-cli default deny outgoing
    sfw4win-cli allow out from firefox.exe
    sfw4win-cli deny out from C:\tools\app.exe
    sfw4win-cli allow out 443/tcp

A program is looked for in the current folder, in the PATH and among the
installed programs of Windows; the rule gets its full path.

The trusted publishers are there too. The name is the name of the signer as
the properties of a file show it, and capitals matter:

    sfw4win-cli trust
    sfw4win-cli trust Mozilla Corporation
    sfw4win-cli untrust Mozilla Corporation

`sfw4win-cli reset` removes the rules and the trusted publishers of sfw4win and
puts the settings of the firewall back as they were before sfw4win changed
them. `sfw4win-cli help` lists everything.

What differs from ufw:

- There is no `reject` and no `limit`: the firewall of Windows cannot do
  either. `deny` drops the connection.
- The order of the rules does not matter and they cannot be inserted at a
  place. In Windows a rule that blocks always wins from a rule that allows.
  Adding a rule for the same connections as an existing one replaces it.
- A port without a protocol (`allow 53`) is two rules in Windows, one for
  TCP and one for UDP. sfw4win shows and deletes them as one.
- `enable` and `disable` switch the firewall of Windows itself on and off,
  for the three kinds of network (domain, private and public) together.

## How it works

Windows does not ask, and does not tell, when its firewall blocks a program.
It can write each blocked connection to its Security log, though. While
outgoing connections are blocked and the window of sfw4win is running (also
when it is hidden), sfw4win switches three parts of the audit policy of
Windows on: failures of "Filtering Platform Connection", which are the
blocked connections (event 5157), successes of "Process Creation" (event
4688), which tell which program started which, and "Include command line in
process creation events", which puts the command line in event 4688. It reads those events as they are
written. When you quit sfw4win or switch the blocking off, it puts the audit
policy back as it was. `auditpol /get /category:*` shows the policy; the
command line is the value `ProcessCreationIncludeCmdLine_Enabled` under
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`.

The cost is a busier Security log: one entry for each blocked connection and
for each program that starts. Windows keeps that log at a fixed size and
drops the oldest entries.

### Trusted publishers

Most programs carry a signature that tells who made them, and Windows can
check that the file was not changed since. That is what the tab "Digital
Signatures" in the properties of a file shows. sfw4win uses it to ask less:

- When a program is blocked, sfw4win lets Windows check its signature. A
  program with a valid signature of a trusted publisher gets an allow rule
  right away, marked "signed by" that publisher. Its first connection has
  failed by then.
- A rule of the program itself comes first. A program that you blocked
  stays blocked, whoever signed it.
- The added rule is an ordinary rule for the path of the program. It stays
  until you remove it or the publisher, also when the file at that path is
  replaced later.
- Some programs run what others give them: PowerShell, the command prompt,
  script hosts, `curl`, `rundll32`, `msiexec`, Python, Node and the like.
  Who made such a program says little about what it connects for, so these
  always ask, also when their publisher is trusted, and Allow is for that
  program only. The list tells so ("Runs scripts").
- "Microsoft Windows" is the name on the parts of Windows itself, and it is
  trusted from the first time that outgoing connections need a rule. Other
  software of Microsoft (Edge, Office, VS Code) is signed "Microsoft
  Corporation", which is another publisher. A part of Windows that carries
  yet another name waits in the list like any program, where Allow trusts
  its publisher.
- sfw4win has to be running to add the rules.

What it cannot do:

- A program without a signature needs a decision of its own, as before.
- The name is all that sfw4win compares. Windows only accepts a signature
  when a certificate authority vouched for that name, but a stolen
  certificate gets through. Whether a certificate was withdrawn is not
  checked: that needs the network, which is what is being blocked.
- An app from the Microsoft Store is often signed as a package and not file
  by file. Such a program shows as not signed.

"Started by", in the list and in the pop-up, tells which program led to a
blocked program. It is there to help you decide and has no rule behind
it: the firewall of Windows knows a program by its path and not by who
started it. sfw4win only knows it for a program that started while it was
running, or whose parents still run.

### Good to know

- Many parts of Windows run as a service inside `svchost.exe`. A rule is
  for `svchost.exe` as a whole, and with "Microsoft Windows" trusted it
  gets one by itself. Without that trust the list tells which services are
  in a blocked one, and until you allow it Windows Update and the check of
  Windows for an internet connection are blocked: the network icon may say
  that there is no internet while there is.
- A rule of Windows itself, or of another program, that blocks a program
  wins from an allow rule of sfw4win.
- An app from the Microsoft Store has its version in its path, so a rule
  for it ends with its next update.
- On a computer where the firewall is set by group policy, the settings of
  the policy win and sfw4win cannot change them.
- sfw4win needs an account that is an administrator. When Windows asks for
  the password of another account, sfw4win runs as that account, with the
  settings of the window of that account.

## Install

Download `sfw4win-<version>-amd64.msi` from the
[releases](https://github.com/maussoft/sfw4win/releases) and run it. It
installs `sfw4win.exe` (the window) and `sfw4win-cli.exe` (the command line)
in `C:\Program Files\sfw4win`, adds a "sfw4win" shortcut to the Start menu
and adds that folder to the PATH, so that `sfw4win-cli` works in every
terminal that is opened afterwards. It installs for
all users and needs admin rights, because the program runs with those rights
and has to be where only administrators can change it. Newer versions
replace older ones. The installer is signed by Maussoft B.V., see "Code
signing" below.

Uninstalling takes back what sfw4win changed in Windows: its rules, the
settings of the firewall, the audit policy and its start when you sign in.

To use it without installing, download `sfw4win-<version>-amd64.exe` instead
and run it from anywhere. It is the same program the installer installs. The
command line is a download of its own, `sfw4win-cli-<version>-amd64.exe`:
the window does not need it, and it does not need the window. For Windows on
ARM there are `sfw4win-<version>-arm64.exe` and
`sfw4win-cli-<version>-arm64.exe`, native builds that are only available as
portable exes; the installer works there too, but runs the amd64 build
emulated. A portable copy is not in the PATH, Check for updates opens the
download page instead of installing, and nothing cleans up after it: run
`reset` of the command line before you delete it, or its rules stay in the
firewall of Windows.

Each release has a `SHA256SUMS` file. To check a download, compare its hash
with the one listed there, for example in PowerShell:

    Get-FileHash sfw4win-<version>-amd64.exe

### Code signing

The installer and the exes are signed with a Certum code signing certificate
issued to Maussoft B.V. To check, right-click the file in Explorer, choose
Properties and open the "Digital Signatures" tab. SmartScreen may still warn
about a new release until enough people have downloaded it ("More info", "Run
anyway"). Do not run a file that is not signed by Maussoft B.V. The source
and the build script are in this repository, so you can also build the exe
yourself.

It runs on 64-bit Windows 10 and 11. It is two programs, so that the window
never shows a console and the commands behave in a terminal like any other:
`sfw4win.exe` is the window and `sfw4win-cli.exe` the command line. Up to
version 0.0.2 the commands were in `sfw4win.exe` itself.

## Security

- sfw4win is not a firewall but a front end for one. What is blocked and
  allowed is decided by the Windows Defender Firewall, which keeps doing so
  when sfw4win is not running.
- There is no driver and no service. The window runs with the rights of an
  administrator while you use it; a program without those rights cannot
  send it keystrokes or messages, apart from the one that asks it to show
  its window.
- A rule is for the path of a program. A program that can replace the file
  at an allowed path, or that can make an allowed program connect for it
  (a script given to `powershell.exe`, a page opened in the browser), gets
  out. That is true for every firewall that works with programs.
- A trusted publisher is a convenience and not a wall. It allows every
  program that carries a valid signature with that name, including one that
  you did not know you had. The tools that run what others give them are
  left out for that reason, and the list of them in
  `internal/monitor/tracker.go` is not complete.
- The trusted publishers are kept where only an administrator can write. A
  program without those rights cannot add one.
- A program that runs as administrator can change the firewall of Windows,
  with or without sfw4win.
- The start at sign-in is a scheduled task that runs with the highest
  rights, so that Windows does not ask for them at every sign-in. It starts
  the exe at the path it had when the task was made. The installer puts the
  exe in Program Files for that reason. sfw4win warns before it makes the
  task for a copy somewhere else: who can replace that file gets the rights
  of an administrator.
- What sfw4win remembers to undo its changes is in the registry of the
  computer, which only an administrator can write.

## Data

The settings of the window (pop-ups, the tab, the place of the window) are in
`%APPDATA%\sfw4win\settings.json`. The rules are in the firewall of Windows,
in the group "sfw4win", where `wf.msc` shows them too. The settings of the
firewall and of the audit policy from before sfw4win changed them, and the
trusted publishers, are in the registry under
`HKEY_LOCAL_MACHINE\SOFTWARE\sfw4win`. The only network access is the update check you start yourself. With
the blocking on that check is blocked like anything else, until you allow
`sfw4win.exe`.

sfw4win keeps no log. When you record a problem in bugs4win, sfw4win sends to
it what you do and what it does, with pictures of its windows, until you stop the
recording. What you type in password boxes is left out.

## Build (on Linux)

Install the tools once:

    sudo apt install jq wixl msitools wine
    go install github.com/tc-hib/go-winres@latest

The icons, manifest (visual styles, DPI awareness) and version info are
compiled from `winres/` into `rsrc_windows_<arch>.syso` files in
`cmd/sfw4win` and `cmd/sfw4win-cli`, which are not committed. `run.sh` and
`release.sh` generate them. The window is built with
`-ldflags -H=windowsgui`, which is what keeps Windows from giving it a
console.

    go test ./...
    ./run.sh --demo

`run.sh` builds `sfw4win.exe` and `sfw4win-cli.exe` and runs one of them with
Wine: the window for `--demo`, the command line for a command such as
`./run.sh help`. Wine has no firewall of Windows, so the real thing cannot be
tried there: `--demo` shows the window with made-up rules and blocked
programs and touches nothing.
`SFW4WIN_THEME=dark ./run.sh --demo` shows the dark colours.

`./screenshot.sh` makes the pictures in this readme, with `--demo`
in Wine and the title bar of Windows 11 drawn around it.

`go test ./...` tests the rules, the command line, the list of blocked
programs and the reading of the events on Linux, against a firewall in
memory. The parts that only exist on Windows and that Wine does have are
tested with Wine:

    GOOS=windows go test -c -o firewall.test.exe ./internal/firewall
    wine firewall.test.exe

Wine can check the signature in a file, so that part of `internal/sign` can
be tried there on any signed program. It has no catalogs, which is how the
parts of Windows are signed: that part only runs on Windows.

    GOOS=windows go test -c -o sign.test.exe ./internal/sign
    SFW4WIN_SIGNED='Z:\path\to\signed.exe' wine sign.test.exe -test.v

The icon is `winres/icon.svg`. After changing it, run `go run ./tools/genicon`
(needs Inkscape) to render the PNG files next to it, also the grey and the
amber shield.

## Release

    ./release.sh          # 0.1.0 -> 0.1.1 (build, the default)
    ./release.sh minor    # 0.1.1 -> 0.2.0
    ./release.sh major    # 0.2.0 -> 1.0.0
    ./release.sh msi      # only build the MSI of the current version

`release.sh` needs a clean working tree. It raises the version in
`winres/winres.json` and `winres/cli.json` (`file_version`, as
`major.minor.build.revision`; the revision goes up on every release), runs
the tests, builds `dist/sfw4win-<version>-amd64.msi`, the portable
`dist/sfw4win-<version>-amd64.exe` and `dist/sfw4win-cli-<version>-amd64.exe`,
the same two for arm64 and `dist/SHA256SUMS`, commits and pushes the version
bump and creates the GitHub release with those six files. wixl cannot build
an arm64 MSI, so arm64 is only portable exes. Besides the build tools above it needs the GitHub CLI (`gh`).
The installer is defined in `installer/sfw4win.wxs`; `release.sh` adds the
PATH entry to the MSI, which wixl has no element for. `release.sh` signs the
exes and the MSI with [ssctl](https://github.com/mevdschee/simplysign-go) and
the Certum certificate in SimplySign; run `ssctl login` first and log in with a
token from the SimplySign mobile app. SimplySign Desktop is not needed.

## Layout

- `internal/rule`: a rule, how the command line writes it and how the status
  shows it. No Windows in it.
- `internal/firewall`: the firewall of Windows. `firewall.go` is what
  sfw4win does with it (add, replace, delete, reset, the trusted publishers
  and remembering what to undo), tested with the firewall in memory of
  `fake.go`.
  `firewall_windows.go` is the Windows Defender Firewall through its COM
  objects (`HNetCfg.FwPolicy2`), `dispatch_windows.go` the calls to them,
  `state_windows.go` the registry and `watch_windows.go` tells when
  something else changes the firewall.
- `internal/monitor`: what was blocked. `event.go` reads the events of the
  Security log, `proc.go` keeps which program started which, `tracker.go` is
  the list of blocked programs and what the rules and the trusted publishers
  say about them, `audit.go` switches the logging on and off. The `_windows.go` files are the event
  log, the audit policy and the list of programs of Windows. `demo.go` is
  what `--demo` shows.
- `internal/sign`: who signed a program, as Windows checks it: the signature
  in the file itself, or the catalog that lists a part of Windows.
- `internal/netif`: the network interfaces of the computer.
- `internal/listen`: the programs that listen, and who can reach them
  according to the rules.
- `internal/cli`: the command line.
- `internal/ui`: the window. `app.go` is the program with its tray icon and
  menu, `view.go` the window with its tabs, `outgoing.go` and `incoming.go`
  the two tabs, `ruledialog.go` the form of an incoming rule, `popup.go`
  the pop-ups by the clock, `details.go` the window with the details of a
  blocked program, `rows.go` the texts, `shapes.go` the shield and
  the dots, `tabs.go` the row of tabs, `tray.go` the icon, `about.go` the
  About window and the update, `theme.go` light and dark.
- `internal/startup`: the scheduled task that starts sfw4win at sign-in.
- `internal/config`, `internal/update`: settings and the update check.
- `cmd/sfw4win`: the window, which starts itself as administrator.
- `cmd/sfw4win-cli`: the command line.
- `tools/genicon`, `tools/mkico`: render the icon and pack the `.ico` of the
  installer.
