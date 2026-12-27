package sshproxy

import (
	"testing"
	"time"
)

// The shell writes more into the line than was typed. What ran must be in the log, or there must be an alert.
// If the shell adds whole rows and no rule matches them, the log can lack them, because they look like the output of a job.
func TestShellAddsToTheLine(t *testing.T) {
	onlyLinux(t)
	for name, c := range map[string]struct{ shell, setup, keys, want string }{
		"fish, at Enter":                       {"fish", `abbr -a g "git --version"\n"true ledger"`, "g", "ledger"},
		"fish, one row, at Enter":              {"fish", `abbr -a gs "true ledger"`, "gs", "ledger"},
		"fish, one row, output, at Enter":      {"fish", `abbr -a gs "seq 3 # ledger"`, "gs", "ledger"},
		"fish, adds letters, output, at Enter": {"fish", `abbr -a s "seq 3 # ledger"`, "s", "ledger"},
		"fish, output only":                    {"fish", `true`, "seq 3", "seq 3"},
		"fish, wide":                           {"fish", `abbr -a g "git --version ledger ` + rowsPad(80) + `"`, "g x", "ledger"},
		"zsh widget, one row":                  {"zsh", `x() { [[ $LBUFFER == g ]] && LBUFFER='git ledger'; zle self-insert }; zle -N x; bindkey ' ' x`, "g x", "ledger"},
		"fish, blocked":                        {"fish", `abbr -a g "git --version"\n"true pay"roll.csv`, "g x", "BLOCK"},
		"zsh, blocked":                         {"zsh", `x() { [[ $LBUFFER == g ]] && LBUFFER=$'git one\ntrue pay''roll.csv'; zle self-insert }; zle -N x; bindkey ' ' x`, "g x", "BLOCK"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := localShell(t, c.shell, map[string]string{"setup": c.setup + "\n"}) // in a file, so that the rules do not see it
			rowsPlay(r, "echo hi\r", "PROMPT", "source ./setup\r", "WAIT 400ms", "PROMPT")
			for _, key := range c.keys {
				r.typeKeys(string(key))
				time.Sleep(60 * time.Millisecond)
			}
			time.Sleep(200 * time.Millisecond)
			blocked := r.typeKeys("\r") != nil
			rowsPlay(r, "WAIT 900ms")
			log := earlyShell(t, r)
			t.Logf("the log has %s, with %d alerts", entries(log), log.alerts())
			if c.want == "BLOCK" {
				if !blocked && log.alerts() == 0 {
					t.Errorf("PASSED: the rule did not see what ran")
				}
			} else if log.alerts() == 0 && len(log.rows) > 0 && !lastHas(log, c.want) {
				t.Errorf("SILENT: what ran is not in the log, without an alert")
			}
		})
	}
}

func lastHas(log earlyLog, text string) bool {
	return (earlyLog{rows: log.rows[min(2, len(log.rows)-1):]}).has(text)
}
