package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestKubeconfigCommandNeedsGrantAndOutput(t *testing.T) {
	for _, args := range [][]string{{}, {"--grant", "g1"}, {"--out", "web.yaml"}} {
		var out, errOut bytes.Buffer
		if code := runCLIKubeconfig(args, cliIO{Out: &out, Err: &errOut}); code != 2 || !strings.Contains(errOut.String(), "required") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut.String())
		}
	}
}

func TestShellQuoteArg(t *testing.T) {
	for in, want := range map[string]string{
		"./web.yaml":      "./web.yaml",
		"my cluster.yaml": "'my cluster.yaml'",
		"a'b; rm -rf ~":   `'a'\''b; rm -rf ~'`,
	} {
		if got := shellQuoteArg(in); got != want {
			t.Errorf("shellQuoteArg(%q) = %s, want %s", in, got, want)
		}
	}
}
