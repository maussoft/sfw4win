// Package config keeps the settings of the window of sfw4win in
// %APPDATA%\sfw4win\settings.json. The rules are not in it: they are in the
// firewall of Windows.
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Settings is everything that is remembered between runs.
type Settings struct {
	// Notify shows a pop-up when a program without a rule is blocked.
	Notify bool `json:"notify"`
	// Tab is the tab that the window showed last: 0 is the one of
	// outgoing connections, 1 the one of incoming connections.
	Tab int `json:"tab,omitempty"`
	// TrayHint tells that the user was told once that closing the window
	// leaves sfw4win running in the notification area.
	TrayHint bool `json:"trayHint,omitempty"`

	// The place of the window.
	WindowX int `json:"windowX,omitempty"`
	WindowY int `json:"windowY,omitempty"`
	WindowW int `json:"windowW,omitempty"`
	WindowH int `json:"windowH,omitempty"`
}

// Default returns the settings of a first run.
func Default() *Settings { return &Settings{Notify: true} }

// Dir returns the folder of the settings file.
func Dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "sfw4win"), nil
}

// Load reads the settings; without a readable file it returns the defaults.
// First reports that there is no settings file yet.
func Load(dir string) (s *Settings, first bool) {
	s = Default()
	data, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if err != nil {
		return s, os.IsNotExist(err)
	}
	if json.Unmarshal(data, s) != nil {
		return Default(), false
	}
	return s, false
}

// Save writes the settings. The file is written next to the old one first,
// so that a crash halfway leaves the old one.
func (s *Settings) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	file := filepath.Join(dir, "settings.json")
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, file); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
