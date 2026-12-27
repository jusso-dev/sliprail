package notices

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// A dependency that is added or updated needs its licence in the program.
func TestEveryDependencyHasItsLicence(t *testing.T) {
	list, _, _ := strings.Cut(Text, "\n====")
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	modules := regexp.MustCompile(`(?m)^\t(\S+ v\S+)`).FindAllStringSubmatch(string(mod), -1)
	if len(modules) < 10 {
		t.Fatalf("found only %d modules in go.mod", len(modules))
	}
	for _, m := range modules {
		if !strings.Contains(list, "\n"+m[1]+"\n") {
			t.Errorf("%s is missing. Run: make notices", m[1])
		}
	}
	text, err := os.ReadFile("../../web/package.json")
	if err != nil {
		t.Fatal(err)
	}
	var web struct{ Dependencies map[string]string }
	if err := json.Unmarshal(text, &web); err != nil || len(web.Dependencies) == 0 {
		t.Fatalf("read package.json: %v", err)
	}
	for name := range web.Dependencies {
		if !strings.Contains(list, "\n"+name+" ") {
			t.Errorf("%s is missing. Run: make notices", name)
		}
	}
	for _, want := range []string{"SIL OPEN FONT LICENSE", "Copyright 2009 The Go Authors", "Permission is hereby granted, free of charge"} {
		if !strings.Contains(Text, want) {
			t.Errorf("%q is missing", want)
		}
	}
}
