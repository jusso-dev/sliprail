package pam

import (
	"strings"
	"testing"
)

func TestPrintableCommand(t *testing.T) {
	for in, want := range map[string]string{
		"ls -la /srv/déjà ✓":             "ls -la /srv/déjà ✓",
		"sh -c a\nb\tc\r":                `sh -c a\nb\tc\r`,
		"id\x1b[2K\x1b[1A\x07":           "id^[[2K^[[1A^G",
		"echo \x7f\x9b\xff":              `echo ^?\x9b\xff`,
		"cat \u202egpj.exe\u200b\u00a0x": `cat \u202egpj.exe\u200b\u00a0x`,
	} {
		if got := PrintableCommand(in); got != want {
			t.Errorf("PrintableCommand(%q) = %q, want %q", in, got, want)
		}
	}
	if got := PrintableCommand(strings.Repeat("é", maxLoggedCommand+5)); !strings.HasSuffix(got, "é... (5 more characters)") {
		t.Errorf("a very long command should be cut with a note, got the end %q", got[len(got)-40:])
	}
}
