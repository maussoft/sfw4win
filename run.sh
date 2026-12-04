#!/bin/bash
#
# go install github.com/tc-hib/go-winres@latest
# sudo apt install wine
#
# Cross compiles sfw4win.exe (the window) and sfw4win-cli.exe (the command
# line) for Windows and runs one of them with Wine:
#
#   ./run.sh --demo       # the window, with made-up rules and blocked programs
#   ./run.sh help         # the command line: anything that is no option of the window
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

# Build the exes with icons, manifest and version info. The window is built
# with -H windowsgui, so that Windows gives it no console; the command line
# is a console program.
"$winres" make --in winres/winres.json --arch amd64 --out cmd/sfw4win/rsrc
"$winres" make --in winres/cli.json --arch amd64 --out cmd/sfw4win-cli/rsrc
GOOS=windows GOARCH=amd64 go build -ldflags=-H=windowsgui -o sfw4win.exe ./cmd/sfw4win
GOOS=windows GOARCH=amd64 go build -o sfw4win-cli.exe ./cmd/sfw4win-cli

# Run the one that the arguments are for.
exe=sfw4win-cli.exe
case "${1:-}" in "" | gui | --demo | --autostart) exe=sfw4win.exe ;; esac
exec wine $exe "$@"
