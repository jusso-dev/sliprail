package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestCommandLineGuideMatchesTheCLI keeps docs/cli.md in step with the commands that exist.
func TestCommandLineGuideMatchesTheCLI(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "cli.md"))
	if err != nil {
		t.Fatalf("read docs/cli.md: %v", err)
	}
	var usage bytes.Buffer
	printCLIUsage(&usage)
	exists := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^  sliprail cli ([a-z-]+)`).FindAllStringSubmatch(usage.String(), -1) {
		exists[m[1]] = true
	}
	documented := map[string]bool{}
	for _, m := range regexp.MustCompile("sliprail cli ([a-z-]+)").FindAllStringSubmatch(string(raw), -1) {
		documented[m[1]] = true
		if !exists[m[1]] {
			t.Errorf("docs/cli.md describes `sliprail cli %s`, which does not exist", m[1])
		}
	}
	for name := range exists {
		if !documented[name] {
			t.Errorf("docs/cli.md does not mention `sliprail cli %s`", name)
		}
	}
}

// TestDocumentationLinksResolve checks relative links between the Markdown guides.
func TestDocumentationLinksResolve(t *testing.T) {
	root := filepath.Join("..", "..")
	guides, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil || len(guides) < 5 {
		t.Fatalf("find guides: %v (%d found)", err, len(guides))
	}
	link := regexp.MustCompile(`\]\(([^)\s]+)\)`)
	for _, guide := range append(guides, filepath.Join(root, "README.md")) {
		raw, err := os.ReadFile(guide)
		if err != nil {
			t.Fatalf("read %s: %v", guide, err)
		}
		for _, m := range link.FindAllStringSubmatch(string(raw), -1) {
			target, heading, _ := strings.Cut(m[1], "#")
			if strings.Contains(m[1], "://") {
				continue
			}
			page := guide
			if target != "" {
				page = filepath.Join(filepath.Dir(guide), target)
			}
			linked, err := os.ReadFile(page)
			if info, statErr := os.Stat(page); statErr != nil || err != nil && !info.IsDir() {
				t.Errorf("%s links to %s, which does not exist", filepath.Base(guide), m[1])
				continue
			}
			if heading != "" && !hasHeading(string(linked), heading) {
				t.Errorf("%s links to %s, which has no such heading", filepath.Base(guide), m[1])
			}
		}
	}
}

// hasHeading reports whether a guide has a heading that GitHub gives this anchor.
func hasHeading(markdown, anchor string) bool {
	unused := regexp.MustCompile(`[^a-z0-9 _-]`)
	for _, m := range regexp.MustCompile(`(?m)^#+ (.+)$`).FindAllStringSubmatch(markdown, -1) {
		if strings.ReplaceAll(unused.ReplaceAllString(strings.ToLower(m[1]), ""), " ", "-") == anchor {
			return true
		}
	}
	return false
}
