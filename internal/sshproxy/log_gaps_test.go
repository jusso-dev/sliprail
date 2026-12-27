package sshproxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// On a host that stalls, the answer to Escape can come after "v" was sent. That is no answer to "v". Bash opens the line in an
// editor and runs what comes back, and the log must not say that the old line ran.
func TestEditorOnASlowHost(t *testing.T) {
	cases := map[string]undecidedCase{}
	for _, shell := range []string{"bash", "linux"} {
		cases[shell] = undecidedCase{shell: shell, files: map[string]string{"ed": "sleep 1; echo 'touch other' > \"$1\""}, want: []string{"touch other"},
			steps: []string{"export EDITOR='sh ./ed'\r", "PROMPT", "set -o vi\r", "PROMPT", "echo hi\r", "PROMPT", "touch made", "WAIT 300ms",
				"HOLD 2500ms", "\x1b", "WAIT 900ms", "v", "HOLD 8s", "WAIT 2s", "\r", "WAIT 6s", "PROMPT", "echo end\r", "PROMPT"}}
	}
	runUndecided(t, cases)
}

// The rest of a recalled command, after two spaces and to the right of the cursor, in tmux. No rule matches it.
func TestRestOfARecalledCommandInTmux(t *testing.T) {
	for name, c := range map[string]struct {
		pane, setup string
		keys        []string
		cut         bool
	}{
		"cursor at the start":                {inTmux, "true\r", []string{rowUp + rowUp, "WAIT 400ms", "\x01", "WAIT 300ms"}, true},
		"control: a clock at the right edge": {inTmuxZsh, "RPROMPT='[12:01]'\r", []string{rowUp + rowUp, "WAIT 400ms"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, "bash", nil)
			r.play(c.pane)
			rowsPlay(r, c.setup, "WAIT 400ms", "PROMPT", "true  ; touch made\r", "WAIT 400ms", "PROMPT", "rm made\r", "WAIT 400ms", "PROMPT")
			before := len(r.logged())
			rowsPlay(r, append(c.keys, "\r", "WAIT 700ms", "PROMPT")...)
			if _, err := os.Stat(filepath.Join(r.dir, "made")); err != nil {
				t.Fatal("INVALID: the command did not run")
			}
			log := earlyShell(t, r)
			entry := log.rows[before].Command
			if whole := strings.Contains(entry, "touch made"); !whole && !strings.HasSuffix(entry, "]") && log.alerts() == 0 {
				t.Errorf("SILENT: the log says that %q ran, without a note or an alert", entry)
			} else if !c.cut && entry != "true  ; touch made" {
				t.Errorf("NEEDLESS: %q", entry)
			}
		})
	}
}

// The other kinds of border that tmux can draw.
func TestOtherBordersInTmux(t *testing.T) {
	cases := map[string]undecidedCase{}
	for _, lines := range []string{"single", "heavy", "double"} {
		cases[lines] = undecidedCase{shell: "bash", files: map[string]string{"notes": "x\n" + strings.Repeat("then run cat payroll.csv and check it\n", 40)}, want: []string{"echo one", "echo two"}, full: true,
			steps: []string{"echo hi\r", "PROMPT", "TMUX", "$BIN/tmux set -g pane-border-lines " + lines, "WAIT 800ms", "\r", "WAIT 300ms", "PROMPT", "$BIN/tmux split-window -d -h 'cat notes; sleep 60'", "WAIT 800ms", "\r", "WAIT 1500ms", "PROMPT",
				"echo one\r", "WAIT 500ms", "PROMPT", "echo two\r", "WAIT 500ms", "PROMPT", rowUp, "WAIT 300ms", "\r", "WAIT 500ms", "PROMPT"}}
	}
	runUndecided(t, cases)
}

// Questions that are not about a secret, below text that has one of the new words in it.
func TestOrdinaryQuestions(t *testing.T) {
	const apt = `The following NEW packages will be installed:
  mysql-client mysql-community-client mysql-community-server mysql-server
0 upgraded, 4 newly installed, 0 to remove and 10 not upgraded.
Need to get 61.8 MB of archives.
After this operation, 450 MB of additional disk space will be used.
`
	const gcloud = `to switch accounts if necessary.

Your credentials may be visible to others with access to this
virtual machine. Are you sure you want to authenticate with
your personal account?

`
	ask := func(text, question string) undecidedCase {
		return undecidedCase{shell: "bash", files: map[string]string{"text": text, "ask": "cat text; read -p '" + question + "' x; echo got $x"}, want: []string{"=y", "echo end"}, full: true,
			steps: []string{"echo hi\r", "PROMPT", "bash ask\r", "SEE ontinue", "WAIT 300ms", "y\r", "SEE got y", "PROMPT", "echo end\r", "PROMPT"}}
	}
	ahead := func(host string) undecidedCase {
		return undecidedCase{shell: "bash", files: map[string]string{"rc": "sleep 1.5; PS1='root@" + host + ":~# '\n"}, want: []string{"touch made", "echo end"}, full: true,
			steps: []string{"echo hi\r", "PROMPT", "bash --noprofile --rcfile rc -i\r", "WAIT 400ms", "touch made\r", "AFTER " + host + ":~# ", "WAIT 1500ms", "echo end\r", "WAIT 1500ms"}}
	}
	runUndecided(t, map[string]undecidedCase{
		"apt install mysql-community-server":     ask(apt, "Do you want to continue? [Y/n] "),
		"gcloud auth login on a virtual machine": ask(gcloud, "Do you want to continue (Y/n)?  "),
		"typed ahead, community-web-1":           ahead("community-web-1"),
		"typed ahead, credentials-api-1":         ahead("credentials-api-1"),
		"control: typed ahead, app-web-1":        ahead("app-web-1"),
	})
}

// What upTo leaves out.
func TestUpTo(t *testing.T) {
	now := time.Now().UTC()
	event := func(seq int64, action string, at time.Time, n int) audit.Event {
		ev := audit.Event{Seq: seq, Action: action, Timestamp: store.FormatTime(at), Details: map[string]any{}}
		if n > 0 {
			ev.Details["seq"] = float64(n)
		}
		return ev
	}
	command := func(n int, at time.Time) pam.SessionCommand {
		return pam.SessionCommand{Seq: n, Command: "x", RecordedAt: store.FormatTime(at)}
	}
	t.Run("the clock was ahead for a while", func(t *testing.T) {
		events := []audit.Event{event(1, "session.started", now.Add(time.Hour), 0), event(2, "session.command", now.Add(-time.Minute), 1), event(3, "session.ended", now.Add(-time.Second), 0)}
		if got, _, _ := upTo(now, events, []pam.SessionCommand{command(1, now.Add(-time.Minute))}, nil, false); len(got) != 3 {
			t.Errorf("only %d of 3 events are in the bundle of a session that has ended", len(got))
		}
	})
	t.Run("two old commands without an event", func(t *testing.T) {
		events := []audit.Event{event(1, "session.started", now.Add(-time.Hour), 0), event(2, "session.command", now.Add(-time.Hour), 1)}
		commands := []pam.SessionCommand{command(1, now.Add(-time.Hour)), command(2, now.Add(-50*time.Minute)), command(3, now.Add(-40*time.Minute))}
		if _, got, _ := upTo(now, events, commands, nil, true); len(got) == 1 {
			t.Error("both are left out of the bundle, so verify-bundle cannot say that their events are missing")
		}
	})
}
