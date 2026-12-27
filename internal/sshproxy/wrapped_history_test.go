package sshproxy

import (
	"strings"
	"testing"
)

// Someone goes back in the history, past a command that is longer than a row, to a short one. The shell clears the second
// row, and the output starts there. That output is not a part of the command.
func TestShortCommandAfterALongOneFromTheHistory(t *testing.T) {
	long := "echo " + strings.Repeat("0123456789", 11) + " > /dev/null"
	for _, shell := range []string{"linux", "bash", "zsh"} {
		for name, c := range map[string]struct {
			keys []string
			want []string
		}{
			"with output":    {[]string{"echo one\r", "PROMPT", long + "\r", "PROMPT", "\x1b[A", "WAIT 200ms", "\x1b[A", "WAIT 300ms", "\r", "PROMPT", "echo end\r", "PROMPT"}, []string{"echo one", long, "echo one", "echo end"}},
			"without output": {[]string{"cd .\r", "PROMPT", long + "\r", "PROMPT", "\x1b[A", "WAIT 200ms", "\x1b[A", "WAIT 300ms", "\r", "PROMPT", "echo end\r", "PROMPT"}, []string{"cd .", long, "cd .", "echo end"}},
			"three rows":     {[]string{"seq 3\r", "PROMPT", long + long + "\r", "PROMPT", "\x1b[A", "WAIT 200ms", "\x1b[A", "WAIT 300ms", "\r", "PROMPT", "echo end\r", "PROMPT"}, []string{"seq 3", long + long, "seq 3", "echo end"}},
			"typed instead":  {[]string{"echo hi\r", "PROMPT", long + "\r", "PROMPT", "\x1b[A", "WAIT 300ms", "\x15", "WAIT 200ms", "echo two\r", "PROMPT", "echo end\r", "PROMPT"}, []string{"echo hi", long, "echo two", "echo end"}},
			// The first row ends with a space. The cursor goes to its start and back, and the line goes on in the second row.
			"a space at the end of a row": {[]string{"echo " + strings.Repeat("0123456789", 6) + "12345678" + " ", "WAIT 200ms", "\x01", "WAIT 200ms", "\x05", "WAIT 200ms", "abc\r", "PROMPT", "echo end\r", "PROMPT"}, []string{"echo " + strings.Repeat("0123456789", 6) + "12345678 abc", "echo end"}},
			// The line shrinks to exactly one row and grows again, so the second row is still a part of it.
			"exactly one row": {[]string{"echo " + strings.Repeat("0123456789", 6) + "12345678\x7f\x7f\x7f\x01\x05abcdef\r", "PROMPT", "echo end\r", "PROMPT"}, []string{"echo " + strings.Repeat("0123456789", 6) + "12345abcdef", "echo end"}},
		} {
			t.Run(shell+", "+name, func(t *testing.T) {
				t.Parallel()
				var r *realShell
				if shell == "linux" {
					r = inContainer(t, linuxBash, "", newBash)
				} else {
					r = shellWithFiles(t, shell, nil)
				}
				log := earlyShell(t, r, append([]string{"echo first\r", "PROMPT"}, c.keys...)...)
				got := []string{}
				for _, row := range log.rows[1:] {
					got = append(got, row.Command)
				}
				if strings.Join(got, "|") != strings.Join(c.want, "|") || log.alerts() > 0 {
					t.Errorf("LOST: with %d alerts\n got %q\nwant %q", log.alerts(), got, c.want)
				}
			})
		}
	}
}
