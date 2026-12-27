package sshproxy

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A command of several rows is recalled from the history with Up or Ctrl-R, on links of different speed. The log must have it each time.
func TestRecalledRowsAreInTheLog(t *testing.T) {
	onlyLinux(t)
	commands := map[string]string{
		"loop":       "for i in 1 2; do\recho n$i\rdone\r",
		"heredoc":    "cat <<EOF\rrow one\rrow two\rEOF\r",
		"quotes":     "echo 'first\rsecond\rthird'\r",
		"continued":  "echo aaa \\\rbbb \\\rccc\r",
		"wide":       "echo " + strings.Repeat("0123456789", 14) + "\r",
		"loop, wide": "for i in 1 2; do\recho n$i " + strings.Repeat("0123456789", 9) + "\rdone\r",
	}
	setups := map[string]string{
		"bash":         `trap 'echo ran >> ran' DEBUG`,
		"bash lithist": `shopt -s lithist`,
		"zsh":          `true`,
	}
	for shell, setup := range setups {
		for name, command := range commands {
			for _, delay := range []int{0, 200} {
				for _, gap := range []int{30, 400} { // milliseconds between Up and Enter
					t.Run(fmt.Sprintf("%s/%s/%d/%d", shell, name, delay, gap), func(t *testing.T) {
						t.Parallel()
						r := localShell(t, strings.Fields(shell)[0], nil)
						rowsPlay(r, "echo hi\r", "PROMPT", setup+"\r", "WAIT 200ms", "PROMPT")
						for _, line := range strings.SplitAfter(command, "\r") {
							if line != "" {
								rowsPlay(r, line, "WAIT 120ms")
							}
						}
						rowsPlay(r, "WAIT 300ms")
						r.stdin = newFarHost(r.stdin, time.Duration(delay)*time.Millisecond)
						for range 3 {
							r.typeKeys("\x1b[A")
							time.Sleep(time.Duration(gap) * time.Millisecond)
							r.typeKeys("\r")
							time.Sleep(time.Duration(delay+500) * time.Millisecond)
						}
						rowsPlay(r, "WAIT 600ms")
						log := earlyShell(t, r)
						unclear := 0
						for _, row := range log.rows {
							if row.Command == unclearInput || row.Command == unreadInput {
								unclear++
							}
						}
						if unclear > 0 || log.alerts() > 0 {
							t.Errorf("LEFT OUT: %d lines, with %d alerts: %s", unclear, log.alerts(), entries(log))
						}
					})
				}
			}
		}
	}
}
