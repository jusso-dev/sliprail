package sshproxy

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const transientFish = `exec fish --no-config -C "set -g fish_transient_prompt 1; function fish_prompt; if contains -- --final-rendering \$argv; %s; printf 'T> '; else; printf 'ready\$ '; end; end; abbr -a gs 'true ledger'"`

func transientShell(t *testing.T, shell string, files map[string]string) *realShell {
	switch shell {
	case "fish transient":
		return startRealShell(t, "sh", "-c", fmt.Sprintf(transientFish, "true"))
	case "fish slow final prompt": // the same prompt, but it takes time, as one that asks git does
		return startRealShell(t, "sh", "-c", strings.Replace(fmt.Sprintf(transientFish, "sleep 0.3"), "T> ", `ready\$ `, 1))
	}
	return localShell(t, shell, files)
}

// The cursor is inside the line when Enter comes, and a job in the background writes before the shell has gone to the next row.
func TestOutputAfterEnterInsideALine(t *testing.T) {
	onlyLinux(t)
	const delay = 250 * time.Millisecond
	for _, shell := range []string{"bash", "zsh", "fish"} {
		for name, keys := range map[string]string{"left": "true alpha\x1b[D\x1b[D\x1b[D", "home": "true alpha\x01", "end": "true alpha"} {
			t.Run(shell+"/"+name, func(t *testing.T) {
				t.Parallel()
				r := localShell(t, shell, map[string]string{"env": "DB_PASSWORD=hunter2\n", "job": "sleep 3; cat env"})
				rowsPlay(r, "echo hi\r", "PROMPT")
				r.stdin = newFarHost(r.stdin, delay)
				r.typeKeys("sh job &\r")
				output := time.Now().Add(delay + 3*time.Second)
				rowsPlay(r, "WAIT 900ms", keys)
				time.Sleep(time.Until(output.Add(-120 * time.Millisecond)))
				rowsPlay(r, "\r", "WAIT 1500ms")
				log := earlyShell(t, r)
				if log.holds("unter2") {
					t.Errorf("LEAK: output is in the log as a command: %s", entries(log))
				}
			})
		}
	}
}

// The same after fish has said that it stopped reading, while it works out its last prompt.
func TestOutputWhileFishDrawsItsLastPrompt(t *testing.T) {
	onlyLinux(t)
	for name, keys := range map[string]string{"left": "true alpha\x1b[D\x1b[D\x1b[D", "home": "true alpha\x01", "end": "true alpha", "abbreviation": "gs"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := transientShell(t, "fish slow final prompt", nil)
			rowsPlay(r, "echo hi\r", "PROMPT", "sh -c 'sleep 4; printf DB_PASSWORD=hunt; printf er2' &\r")
			output := time.Now().Add(4*time.Second + 350*time.Millisecond)
			rowsPlay(r, "PROMPT", keys)
			time.Sleep(time.Until(output.Add(-150 * time.Millisecond)))
			rowsPlay(r, "\r", "WAIT 1500ms")
			log := earlyShell(t, r)
			rows := log.rows[min(2, len(log.rows)):]
			leak := earlyLog{rows: rows}.has("DB_P")
			if leak {
				t.Errorf("LEAK: output is in the log as a command: %s", entries(log))
			}
		})
	}
}

// fish 4 can show another prompt for the line that ran. The log must still have the abbreviation, or an alert.
func TestAbbreviationWithATransientPrompt(t *testing.T) {
	onlyLinux(t)
	for _, keys := range []string{"gs", "true x"} {
		t.Run(keys, func(t *testing.T) {
			t.Parallel()
			r := transientShell(t, "fish transient", nil)
			rowsPlay(r, "echo hi\r", "PROMPT", keys, "WAIT 300ms", "\r", "WAIT 900ms")
			log := earlyShell(t, r)
			if keys == "gs" && !log.has("ledger") && log.alerts() == 0 {
				t.Errorf("SILENT: %s", entries(log))
			}
			if keys != "gs" && log.alerts() > 0 {
				t.Errorf("a needless alert: %s", entries(log))
			}
		})
	}
}

// The job writes a line break too, and fish shows a shorter prompt for the line that ran.
func TestOutputWithATransientPrompt(t *testing.T) {
	onlyLinux(t)
	r := startRealShell(t, "sh", "-c", fmt.Sprintf(transientFish, "sleep 0.3"))
	rowsPlay(r, "echo hi\r", "PROMPT", "sh -c 'sleep 4; echo DB_PASSWORD=hunt''er2' &\r")
	output := time.Now().Add(4*time.Second + 350*time.Millisecond)
	rowsPlay(r, "PROMPT", "true alpha\x1b[D\x1b[D\x1b[D")
	time.Sleep(time.Until(output.Add(-150 * time.Millisecond)))
	rowsPlay(r, "\r", "WAIT 1500ms")
	log := earlyShell(t, r)
	leak := earlyLog{rows: log.rows[min(2, len(log.rows)):]}.has("DB_P")
	if leak {
		t.Errorf("LEAK: output is in the log as a command: %s", entries(log))
	}
}

// Enter settles a line that was typed early, at a prompt that nobody had used. Its entry still waits when fish writes out the abbreviation.
func TestAbbreviationWhileAnotherEntryWaits(t *testing.T) {
	for _, early := range []string{"", "KEYS:true early\r"} {
		t.Run(early, func(t *testing.T) {
			t.Parallel()
			shown := ""
			if early != "" {
				shown = "sam@web:~$ true early\r\n"
			}
			const stops, draws = "\x1b[?2004l\x1b[>4;0m\x1b>", "\x1b[2Dtrue ledger\r\x1b[22C\r\n"
			steps := []string{"ready$ ", "KEYS:echo hi\r", "hi\r\nready$ ", "KEYS:ssh web\r"}
			if early != "" {
				steps = append(steps, early)
			}
			steps = append(steps, "WAIT:3800ms", shown+"\x1b[?2004hsam@web:~$ ", "FISH:gs", stops+draws+"\x1b[?2004hsam@web:~$ ", "WAIT:1600ms")
			log := fishHost(t, steps...)
			if !log.has("true ledger") {
				t.Errorf("NOT IN THE LOG: %s", entries(log))
			}
		})
	}
}
