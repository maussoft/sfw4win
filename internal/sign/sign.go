// Package sign tells who made a program: the publisher whose signature
// Windows finds valid on its file. A program without a signature, or with
// one that Windows does not accept, has no publisher.
package sign

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// checked is what was found for a file, and what the file was like then.
type checked struct {
	size      int64
	modified  time.Time
	publisher string
}

var (
	mu    sync.Mutex
	cache = map[string]checked{}
)

// maxCache is how many files are remembered.
const maxCache = 4096

// Publisher returns the name of the publisher that signed a program, as
// the properties of the file show it in Windows: "Mozilla Corporation".
// It is empty for a program without a valid signature. Checking reads the
// whole file, so the answer is kept until the file changes.
func Publisher(path string) string { return lookup(path, verify) }

func lookup(path string, verify func(path string) (string, error)) string {
	// A full path only: "System" is Windows itself and no file, and a
	// name without a folder would be looked for in the current one.
	if !filepath.IsAbs(path) {
		return ""
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return ""
	}
	key := strings.ToLower(path)
	mu.Lock()
	have, ok := cache[key]
	mu.Unlock()
	if ok && have.size == info.Size() && have.modified.Equal(info.ModTime()) {
		return have.publisher
	}
	name, err := verify(path)
	if err != nil {
		name = ""
	}
	name = clean(name)
	mu.Lock()
	if len(cache) >= maxCache {
		clear(cache)
	}
	cache[key] = checked{size: info.Size(), modified: info.ModTime(), publisher: name}
	mu.Unlock()
	return name
}

// clean makes a name safe to show and to keep: one line of a sane length.
func clean(name string) string {
	name = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, name)
	name = strings.Join(strings.Fields(name), " ")
	if r := []rune(name); len(r) > 120 {
		name = string(r[:120])
	}
	return name
}
