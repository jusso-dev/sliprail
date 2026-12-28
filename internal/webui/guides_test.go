package webui

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// elsewhere are the buttons and pages of other products that the guides name.
var elsewhere = map[string]bool{"Token configuration": true, "Client scopes": true, "Email verified": true, "Full group path": true}

var (
	instruction = regexp.MustCompile("(?i)\\b(?:select|open|choose|under|turn on|fill in|then|and|>) \\*\\*([^*]+)\\*\\*")
	spaces      = regexp.MustCompile(`\s+`)
)

// People follow the guides word for word, so a button, tab, or field that they name has to be in the console.
func TestTheGuidesNameWhatTheConsoleHas(t *testing.T) {
	plain := func(text string) string { return strings.ToLower(spaces.ReplaceAllString(text, " ")) }
	var source strings.Builder
	err := filepath.WalkDir("../../web/src", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.Contains(path, ".test.") || !strings.HasSuffix(path, ".ts") && !strings.HasSuffix(path, ".tsx") {
			return err
		}
		raw, err := os.ReadFile(path)
		source.Write(raw)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	console := plain(source.String())
	guides, err := filepath.Glob("../../docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	named := 0
	for _, guide := range append(guides, "../../README.md") {
		raw, err := os.ReadFile(guide)
		if err != nil {
			t.Fatal(err)
		}
		for _, found := range instruction.FindAllStringSubmatch(string(raw), -1) {
			if named++; !elsewhere[found[1]] && !strings.Contains(console, plain(found[1])) {
				t.Errorf("%s names %q, which is not in the console", filepath.Base(guide), found[1])
			}
		}
	}
	if named < 40 {
		t.Errorf("found only %d names, so this test no longer reads the guides", named)
	}
}
