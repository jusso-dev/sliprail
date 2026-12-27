package main

import (
	"bytes"
	"strings"
	"testing"
)

// A script must not take a spelling mistake in a filter for an empty list.
func TestAFilterThatDoesNotExistEndsWithCode2(t *testing.T) {
	for command, says := range map[string]string{
		"targets --env dev":             "production, staging, development",
		"targets --protocol k8s":        "ssh, rdp, kubernetes, cloud_cli",
		"targets --status paused":       "active, maintenance",
		"requests --status open":        "pending, approved",
		"requests-export --status open": "pending, approved",
		"sessions-export --status open": "active, ended",
		"credentials --provider vault":  "local, keyring, azure_key_vault",
		"audit --severity hihg":         "info, low, medium, high, critical",
		"audit --outcome error":         "success, denied, refused, failed",
		"audit-export --severity hihg":  "info, low, medium, high, critical",
	} {
		var out, errOut bytes.Buffer
		if code := runCLIWithIO(strings.Fields(command), cliIO{Out: &out, Err: &errOut}); code != 2 || !strings.Contains(errOut.String(), "use one of: "+says) {
			t.Errorf("%s: code %d, %s", command, code, errOut.String())
		}
	}
}
