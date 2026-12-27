package sshproxy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Several lines are pasted into an older bash in tmux while the prompt is at the bottom of the window, so that each line scrolls it.
// Every line runs at once, so each has to be in the log, and the rules have to see it.
func TestPasteWhereTheWindowScrolls(t *testing.T) {
	for rows := 16; rows <= 26; rows++ {
		t.Run(fmt.Sprintf("log, after %d rows", rows), func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, "bash", nil)
			r.play(inTmuxOldBash)
			rowsPlay(r, fmt.Sprintf("seq %d\r", rows), "WAIT 400ms", "PROMPT", pasteOn+"touch m1\rtouch m2\rtouch m3\rtouch m4\r"+pasteOff, "WAIT 900ms", "PROMPT", "echo end\r", "PROMPT")
			log := earlyShell(t, r)
			for _, name := range []string{"m1", "m2", "m3", "m4"} {
				if _, err := os.Stat(filepath.Join(r.dir, name)); err != nil {
					t.Errorf("INVALID: %s did not run", name)
				} else if !log.has("touch "+name) && log.alerts() == 0 {
					t.Errorf("SILENT: touch %s is not in the log, and there is no alert", name)
				} else if !log.has("touch " + name) {
					t.Logf("NOTE: touch %s is not in the log, with %d alerts", name, log.alerts())
				}
			}
		})
		t.Run(fmt.Sprintf("rule, after %d rows", rows), func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, "bash", map[string]string{"payroll.csv": "SAL" + "ARY\n"})
			r.play(inTmuxOldBash)
			blocked := rowsPlay(r, fmt.Sprintf("seq %d\r", rows), "WAIT 400ms", "PROMPT", pasteOn+"true\rtrue\rcat payroll.csv\rtrue\r"+pasteOff, "WAIT 900ms")
			r.mu.Lock()
			ran := strings.Contains(r.output.String(), "SALARY")
			r.mu.Unlock()
			if log := earlyShell(t, r); ran {
				t.Errorf("PASSED: the command ran, blocked %v, with %d alerts", blocked, log.alerts())
			} else if !blocked {
				t.Error("INVALID: nothing was pasted")
			}
		})
	}
}
