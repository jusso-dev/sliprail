package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestMain lets a test run the program itself, by starting this binary again.
func TestMain(m *testing.M) {
	if os.Getenv("SLIPRAIL_TEST_RUN_PROGRAM") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

var (
	codeInGuide = regexp.MustCompile("(?ms)^```[a-z]*\n(.*?)^```|`([^`\n]+)`")
	optionHelp  = regexp.MustCompile(`(?m)^  -([a-z0-9-]+)`)
	optionUsed  = regexp.MustCompile(`^--?([a-z0-9][a-z0-9-]*)`)
)

// optionsOf returns the options that a command describes with --help.
func optionsOf(t *testing.T, command []string) (options []string, ok bool) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append(slices.Clone(command), "--help")...)
	cmd.Env = append(os.Environ(), "SLIPRAIL_TEST_RUN_PROGRAM=1")
	help, _ := cmd.CombinedOutput()
	if !strings.Contains(string(help), "Usage of ") {
		return nil, false
	}
	for _, m := range optionHelp.FindAllStringSubmatch(string(help), -1) {
		options = append(options, m[1])
	}
	return options, true
}

// People copy the commands of the guides, so each must exist and know the options that it is shown with.
func TestCommandsInTheGuidesExist(t *testing.T) {
	root := filepath.Join("..", "..")
	var guides []string
	for _, pattern := range []string{"README.md", "docs/*.md", "deploy/*/*.md"} {
		found, _ := filepath.Glob(filepath.Join(root, pattern))
		guides = append(guides, found...)
	}
	noOptions := []string{"help", "version", "licences", "cli completion"}
	known, exists := map[string][]string{}, map[string]bool{}
	checked := 0
	for _, guide := range guides {
		raw, err := os.ReadFile(guide)
		if err != nil {
			t.Fatal(err)
		}
		for _, code := range codeInGuide.FindAllStringSubmatch(string(raw), -1) {
			for _, line := range strings.Split(strings.ReplaceAll(code[1]+code[2], "\\\n", " "), "\n") {
				line, _, _ = strings.Cut(line, " #")
				line = strings.ReplaceAll(line, "-u sliprail", "") // the account, not the program
				words := strings.Fields(line)
				at := slices.IndexFunc(words, func(w string) bool {
					return strings.HasSuffix(w, "bin/sliprail") || strings.TrimLeft(w, "<($") == "sliprail"
				})
				if at < 0 || strings.Contains(line, "docker compose exec") && !strings.Contains(line, "sliprail sliprail") {
					continue
				}
				words = words[at+1:]
				for len(words) > 0 && (words[0] == "sliprail" || words[0] == "--env-file") {
					words = words[min(len(words), map[string]int{"sliprail": 1, "--env-file": 2}[words[0]]):]
				}
				if len(words) == 0 || !regexp.MustCompile(`^[a-z][a-z-]+$`).MatchString(words[0]) {
					continue
				}
				size := 1
				if words[0] == "cli" {
					size = 2
				}
				if len(words) < size || words[size-1] == "..." {
					continue
				}
				if words[size-1] == "freeze" && len(words) > size {
					size++
				}
				command := words[:size]
				name := strings.Join(command, " ")
				if slices.Contains(noOptions, name) {
					continue
				}
				if _, seen := exists[name]; !seen {
					known[name], exists[name] = optionsOf(t, command)
				}
				if !exists[name] {
					t.Errorf("%s: there is no command %q", filepath.Base(guide), name)
					continue
				}
				checked++
				for _, word := range words[size:] {
					if m := optionUsed.FindStringSubmatch(word); m != nil && !slices.Contains(known[name], m[1]) {
						t.Errorf("%s: %q has no option %s", filepath.Base(guide), name, word)
					}
				}
			}
		}
	}
	if checked < 90 {
		t.Errorf("found only %d commands, so this test no longer reads the guides", checked)
	}
}
