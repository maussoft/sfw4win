package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestSaveAndLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sfw4win")
	s, first := Load(dir)
	if !first || !reflect.DeepEqual(s, Default()) || !s.Notify {
		t.Fatalf("first run: %+v, first %v", s, first)
	}
	s.Notify, s.TrayHint = false, true
	s.WindowX, s.WindowY, s.WindowW, s.WindowH = 10, 20, 800, 600
	if err := s.Save(dir); err != nil {
		t.Fatal(err)
	}
	got, first := Load(dir)
	if first || !reflect.DeepEqual(got, s) {
		t.Fatalf("loaded %+v, saved %+v, first %v", got, s, first)
	}
	if _, err := os.Stat(filepath.Join(dir, "settings.json.tmp")); !os.IsNotExist(err) {
		t.Errorf("the temporary file is still there: %v", err)
	}
}

func TestLoadBadFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "settings.json"), []byte("{not json"), 0o600)
	if s, first := Load(dir); first || !reflect.DeepEqual(s, Default()) {
		t.Fatalf("unreadable file: %+v, first %v", s, first)
	}
	// A file from before a setting existed keeps the default of it.
	os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"windowW": 640}`), 0o600)
	if s, _ := Load(dir); !s.Notify || s.WindowW != 640 {
		t.Fatalf("partial file: %+v", s)
	}
}
