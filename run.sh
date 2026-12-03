#!/bin/bash
#
# go install github.com/tc-hib/go-winres@latest
# sudo apt install wine
#
# Cross compiles sfw4win.exe for Windows and runs it with Wine:
#
#   ./run.sh --demo       # the window, with made-up rules and blocked programs
#   ./run.sh help         # the command line
#
# Wine has no firewall of Windows: its rules and settings cannot be read or
# changed there, and nothing is ever blocked. So the window only shows
# something with --demo, which touches nothing, and of the command line
# only "help" and "version" work. SFW4WIN_THEME=dark shows the dark colours.
set -e
cd "$(dirname "$0")"

# Check the dependencies.
missing=
command -v go >/dev/null || missing="$missing go"
command -v wine >/dev/null || missing="$missing wine"
winres=$(command -v go-winres || echo ~/go/bin/go-winres)
[ -x "$winres" ] || missing="$missing go-winres"
if [ -n "$missing" ]; then
	echo "missing:$missing" >&2
	echo "install with: sudo apt install golang wine" >&2
	echo "              go install github.com/tc-hib/go-winres@latest" >&2
	exit 1
fi

# Build the exe with icons, manifest and version info. It is a console
# program (no -H windowsgui), so that its commands work in a terminal.
"$winres" make --arch amd64 --out cmd/sfw4win/rsrc
GOOS=windows GOARCH=amd64 go build -o sfw4win.exe ./cmd/sfw4win

# Run it.
exec wine sfw4win.exe "$@"
