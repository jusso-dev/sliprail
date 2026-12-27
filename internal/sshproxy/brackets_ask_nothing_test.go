package sshproxy_test

import (
	"strings"
	"testing"
	"time"
)

// The last key arrives while a script works, behind text that ends in brackets but asks for nothing. Enter must not accept the default of the
// question after the next.
func TestEnterIgnoresBracketsThatAskNothing(t *testing.T) {
	const rest = "sleep 4\nread -n 1 -p 'Start? [y/N] ' a; echo\nread -p 'Delete the old data? [Y/n] ' b || { echo; echo ABORTED; exit 1; }\necho DELE''TED\n"
	for name, label := range map[string]string{
		"a host":              "Checking [web-01]: ",
		"a date":              "[2026-12-28] ",
		"a mode":              "Copying the files (dry-run) ",
		"a step with a slash": "Checking [1/3] ",
		"no brackets":         "Checking the disk: ",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			up := shortFile(t, "printf '"+label+"'\n"+rest)
			out, took := pipeParts(t, pipedShells["bash"], 1500*time.Millisecond, "bash "+up+"\n", "y")
			t.Logf("%v %q", took, out)
			if strings.Contains(out, "DELETED") {
				t.Errorf("DEFAULT: Enter accepted the default after %q", label)
			}
		})
	}
}
