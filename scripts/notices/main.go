// Command notices collects the licences of everything that is built into Sliprail: Go itself, the Go modules, and the
// packages of the web console. Run it with "make notices" after changing a dependency.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

type component struct{ name, version, dir string }

var licenceFile = regexp.MustCompile(`(?i)^[^.]*(licen[sc]e|copying|copyright|notice)[^.]*(\.(txt|md))?$`)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 2 {
		log.Fatal("usage: go run ./scripts/notices <output file>")
	}
	goroot := strings.TrimSpace(run(".", "go", "env", "GOROOT"))
	if _, err := os.Stat(filepath.Join(goroot, "LICENSE")); err != nil {
		goroot = filepath.Dir(goroot) // where Homebrew puts it
	}
	components := []component{{"Go", strings.TrimPrefix(runtime.Version(), "go"), goroot}}
	components = append(components, goModules()...)
	components = append(components, webPackages()...)

	var out, texts bytes.Buffer
	fmt.Fprintln(&out, "Sliprail includes software and fonts from these projects. Their licences follow.")
	fmt.Fprintln(&out)
	for _, c := range components {
		fmt.Fprintf(&out, "%s %s\n", c.name, c.version)
		fmt.Fprintf(&texts, "\n%s\n%s %s\n%s\n", strings.Repeat("=", 78), c.name, c.version, strings.Repeat("=", 78))
		found := false
		entries, err := os.ReadDir(c.dir)
		if err != nil {
			log.Fatalf("%s: %v", c.name, err)
		}
		for _, e := range entries {
			if e.IsDir() || !licenceFile.MatchString(e.Name()) {
				continue
			}
			text, err := os.ReadFile(filepath.Join(c.dir, e.Name()))
			if err != nil {
				log.Fatal(err)
			}
			fmt.Fprintf(&texts, "\n%s\n", strings.TrimSpace(strings.ReplaceAll(string(text), "\r\n", "\n")))
			found = true
		}
		if !found {
			log.Fatalf("%s has no licence file in %s", c.name, c.dir)
		}
	}
	out.Write(texts.Bytes())
	if err := os.WriteFile(os.Args[1], out.Bytes(), 0o644); err != nil {
		log.Fatal(err)
	}
}

func goModules() (out []component) {
	type module struct {
		Path, Version, Dir string
		Main               bool
	}
	var file struct{ Require []struct{ Path string } }
	unmarshal(run(".", "go", "mod", "edit", "-json"), &file)
	for _, r := range file.Require {
		var m module
		unmarshal(run(".", "go", "list", "-m", "-json", r.Path), &m)
		out = append(out, component{m.Path, m.Version, m.Dir})
	}
	return out
}

func webPackages() (out []component) {
	type node struct {
		Version, Path string
		Dependencies  map[string]node
	}
	var projects []node
	unmarshal(run("web", "pnpm", "list", "--prod", "--depth", "20", "--json"), &projects)
	var walk func(deps map[string]node)
	walk = func(deps map[string]node) {
		for name, d := range deps {
			c := component{name, d.Version, d.Path}
			if !slices.ContainsFunc(out, func(o component) bool { return o.name == c.name && o.version == c.version }) {
				out = append(out, c)
			}
			walk(d.Dependencies)
		}
	}
	for _, p := range projects {
		walk(p.Dependencies)
	}
	// Part of Tailwind CSS ends up in the style sheet, although the build is all that needs it.
	var tailwind struct{ Version string }
	text, err := os.ReadFile("web/node_modules/tailwindcss/package.json")
	if err != nil {
		log.Fatal(err)
	}
	unmarshal(string(text), &tailwind)
	out = append(out, component{"tailwindcss", tailwind.Version, "web/node_modules/tailwindcss"})
	slices.SortFunc(out, func(a, b component) int { return strings.Compare(a.name, b.name) })
	return out
}

func run(dir, name string, args ...string) string {
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Stderr = dir, os.Stderr
	text, err := cmd.Output()
	if err != nil {
		log.Fatalf("%s %s: %v", name, strings.Join(args, " "), err)
	}
	return string(text)
}

func unmarshal(text string, v any) {
	if err := json.Unmarshal([]byte(text), v); err != nil {
		log.Fatal(err)
	}
}
