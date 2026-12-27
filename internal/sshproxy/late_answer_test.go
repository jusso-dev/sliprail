package sshproxy

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// lateSeeds is how many random timings each key gets. Raise it for a longer search.
const lateSeeds = 3

// keysThatMayRun run the line in one shell and only edit it in another. The line comes after the steps.
var keysThatMayRun = map[string]struct {
	shell  string
	before string
	after  []string
	keys   string
}{
	"zsh vi, Ctrl-V Enter":  {"zsh", "bindkey -v\r", []string{"\x1b", "@200"}, "\x16\r"},
	"zsh vi, Escape Enter":  {"zsh", "bindkey -v\r", nil, "\x1b\r"},
	"zsh, Escape a":         {"zsh", "", nil, "\x1ba"},
	"bash vi, Escape Enter": {"bash", "set -o vi\r", nil, "\x1b\r"},
	"bash, Ctrl-X Ctrl-E":   {"bash", "export EDITOR=true\r", nil, "\x18\x05"},
}

// runLate enters a line with such a key on a busy host. Its answer comes late, and in pieces with random pauses.
func runLate(t *testing.T, name, line string, files map[string]string, seed uint64) (r *realShell, rng *rand.Rand) {
	c := keysThatMayRun[name]
	r = shellWithFiles(t, c.shell, files)
	if c.before != "" {
		r.play(c.before)
	}
	r.playSteps(append([]string{line}, c.after...))
	rng = rand.New(rand.NewPCG(seed, 1))
	pause := time.Duration(rng.IntN(500)) * time.Millisecond
	r.mu.Lock()
	r.held, r.pieces = time.Now().Add(time.Duration(rng.IntN(1200))*time.Millisecond), rand.New(rand.NewPCG(seed, 2))
	r.mu.Unlock()
	r.typeKeys(c.keys)
	time.Sleep(pause)
	return r, rng
}

func forLateHosts(t *testing.T, run func(t *testing.T, name string, seed uint64)) {
	for name := range keysThatMayRun {
		for seed := range uint64(lateSeeds) {
			t.Run(fmt.Sprintf("%s, %d", name, seed), func(t *testing.T) {
				t.Parallel()
				run(t, name, seed)
			})
		}
	}
}

// If the host has not answered such a key yet, nobody knows whether it ran the line when the next one comes. Both must be
// in the log, or there must be an alert.
func TestLateAnswerDoesNotHideACommand(t *testing.T) {
	forLateHosts(t, func(t *testing.T, name string, seed uint64) {
		r, _ := runLate(t, name, "touch made", nil, seed)
		r.playSteps([]string{"echo bye\r", "@2000", "echo end\r", "@1000"})
		waitForMade(t, r)
		r.guard.Finish()
		rows := loggedRows(t, r)
		t.Logf("log: %+v", rows)
		for _, ran := range []string{"touch made", "echo bye", "echo end"} {
			if !inLog(rows, ran) && !slices.ContainsFunc(rows, func(r loggedRow) bool { return r.flagged }) {
				t.Errorf("%q is not in the log, and there is no alert", ran)
			}
		}
	})
}

// What is typed after such a key can also be the password that the command asks for.
func TestLateAnswerDoesNotShowAPassword(t *testing.T) {
	forLateHosts(t, func(t *testing.T, name string, seed uint64) {
		question := []string{"Password: ", "Unseal the vault: ", "PIN> "}[seed%3]
		files := map[string]string{"ask": "sleep 0.4; read -s -p '" + question + "' x; echo; echo ok; sleep 0.3"}
		r, rng := runLate(t, name, "bash ask", files, seed)
		if rng.IntN(2) == 0 {
			time.Sleep(time.Duration(rng.IntN(1500)) * time.Millisecond) // the question may be there by now
		}
		r.playSteps([]string{"hunter2\r", "@2500", "echo end\r", "@1000"})
		r.guard.Finish()
		rows := loggedRows(t, r)
		t.Logf("log: %+v", rows)
		if slices.ContainsFunc(rows, func(row loggedRow) bool { return strings.Contains(row.command, "hunter") }) {
			t.Errorf("the password is in the log")
		}
		if !inLog(rows, "bash ask") && !slices.ContainsFunc(rows, func(r loggedRow) bool { return r.flagged }) {
			t.Errorf("the command is not in the log, and there is no alert")
		}
	})
}
