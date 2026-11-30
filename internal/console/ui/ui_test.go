package ui

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// sourceHash is web/console/scripts/source-hash.mjs in Go: SHA-256 over
// "relpath\n" + bytes + "\n" for each source file, sorted by path.
func sourceHash(t *testing.T, dir string) string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "node_modules" || rel == "dist" || (rel != "." && strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		switch {
		case rel == "index.html", rel == "package.json", rel == "package-lock.json", rel == "vite.config.ts",
			strings.HasPrefix(rel, "tsconfig") && strings.HasSuffix(rel, ".json") && !strings.Contains(rel, "/"),
			strings.HasPrefix(rel, "src/"), strings.HasPrefix(rel, "scripts/"):
			files = append(files, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	h := sha256.New()
	for _, rel := range files {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		h.Write([]byte(rel + "\n"))
		h.Write(b)
		h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// TestBuiltPageMatchesItsSources fails when web/console changed and
// internal/console/ui/dist was not rebuilt (make console-ui).
func TestBuiltPageMatchesItsSources(t *testing.T) {
	src := filepath.Join("..", "..", "..", "web", "console")
	if _, err := os.Stat(filepath.Join(src, "package.json")); err != nil {
		t.Fatalf("web/console is missing: %v", err)
	}
	recorded, err := os.ReadFile(filepath.Join("dist", "source-hash.txt"))
	if err != nil {
		t.Fatalf("dist/source-hash.txt is missing: run make console-ui (%v)", err)
	}
	if got, want := strings.TrimSpace(string(recorded)), sourceHash(t, src); got != want {
		t.Fatalf("the built console page is stale: dist records %s, web/console hashes to %s; run make console-ui and commit internal/console/ui/dist", got, want)
	}
	if _, err := fs.Stat(Files(), "index.html"); err != nil {
		t.Fatalf("the embedded page has no index.html: %v", err)
	}
}
