package sshproxy

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type loggedRow struct {
	command           string
	redacted, flagged bool
}

func loggedRows(t *testing.T, r *realShell) (rows []loggedRow) {
	t.Helper()
	r.guard.Count()
	commands, err := r.pam.ListSessionCommands(context.Background(), "s")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range commands {
		rows = append(rows, loggedRow{c.Command, c.Redacted, c.Flagged})
	}
	return rows
}

func inLog(rows []loggedRow, text string) bool {
	return slices.ContainsFunc(rows, func(r loggedRow) bool { return strings.Contains(r.command, text) })
}

// A password is typed before the program asks for it. It must not be in the log, whatever the program shows next.
func TestEarlySecretStaysOutOfTheLog(t *testing.T) {
	for name, c := range map[string]struct{ script, secret, next string }{
		"control: a new line follows":      {"sleep 1; read -s -p 'Password: ' x; echo; sleep 0.3", "hunter2", ""},
		"text follows on the same row":     {"sleep 1; read -s -p 'Password: ' x; echo checking; sleep 0.3", "hunter2", ""},
		"the answer is shown as stars":     {"sleep 1; read -s -p 'Password: ' x; echo '*******'; sleep 0.3", "hunter2", ""},
		"the question is wiped":            {"sleep 1; read -s -p 'Password: ' x; sleep 0.3; printf '\\r\\033[K'", "hunter2", ""},
		"the question comes after 3 s":     {"sleep 3; read -s -p 'Password: ' x; echo; sleep 0.3", "hunter2", ""},
		"the screen is cleared first":      {"sleep 1; clear; read -s -p 'Password: ' x; echo; sleep 0.3", "hunter2", ""},
		"cleared, and the session goes on": {"sleep 1; clear; read -s -p 'Password: ' x; echo; sleep 0.3", "hunter2", ""},
		"a message is on the row already":  {"printf 'Connecting... '; sleep 1; echo; read -s -p 'Password: ' x; echo; sleep 0.3", "hunter2", ""},
		"same first letter as a command":   {"sleep 1; read -s -p 'Password: ' x; echo; sleep 0.3", "tiger99", "touch made\r"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, "bash", map[string]string{"ask": c.script})
			if strings.Contains(c.script, "clear") {
				r.play("echo 1\r", "echo 2\r", "echo 3\r")
			}
			r.typeKeys("bash ask\r")
			time.Sleep(300 * time.Millisecond)
			r.typeKeys(c.secret + "\r")
			if c.next != "" {
				r.typeKeys(c.next)
				waitForMade(t, r)
			}
			r.settle(700 * time.Millisecond)
			r.waitForPrompt()
			if strings.Contains(name, "goes on") {
				time.Sleep(2 * promptQuiet)
			}
			r.play("echo end\r")
			r.guard.Finish()
			rows := loggedRows(t, r)
			t.Logf("%s: log: %+v", name, rows)
			if inLog(rows, c.secret) {
				t.Errorf("the password is in the log")
			}
		})
	}
}

// With the keys of vi, Escape and Enter run the line. While it runs, someone types a key and then presses Ctrl-C, or
// the session ends.
func TestViLineIsNeverLogged(t *testing.T) {
	for name, after := range map[string][]string{
		"control: another command":   {"echo next\r"},
		"Ctrl-C, then a command":     {"x", "WAIT", "\x03", "echo next\r"},
		"the session ends":           {"x", "WAIT"},
		"Escape and Enter once more": {"echo next", "\x1b", "\r", "WAIT"},
	} {
		for _, shell := range []string{"bash", "zsh"} {
			t.Run(shell+", "+name, func(t *testing.T) {
				t.Parallel()
				r := shellWithFiles(t, shell, nil)
				r.play(map[string]string{"bash": "set -o vi\r", "zsh": "bindkey -v\r"}[shell], "echo hi\r")
				r.typeKeys("touch made; sleep 1")
				time.Sleep(200 * time.Millisecond)
				r.typeKeys("\x1b")
				time.Sleep(200 * time.Millisecond)
				r.typeKeys("\r")
				time.Sleep(200 * time.Millisecond)
				for _, keys := range after {
					if keys == "WAIT" {
						time.Sleep(1500 * time.Millisecond)
						r.settle(300 * time.Millisecond)
						continue
					}
					r.typeKeys(keys)
					time.Sleep(200 * time.Millisecond)
				}
				r.settle(1500 * time.Millisecond)
				r.guard.Finish()
				if _, err := os.Stat(filepath.Join(r.dir, "made")); err != nil {
					t.Skip("the command did not run, so this shows nothing")
				}
				rows := loggedRows(t, r)
				t.Logf("log: %+v", rows)
				if !inLog(rows, "touch made") && !slices.ContainsFunc(rows, func(r loggedRow) bool { return r.flagged }) {
					t.Errorf("the command ran, but it is not in the log and there is no alert")
				}
			})
		}
	}
}

// A prompt that looks like a question for a password, or a terminal that shows nothing, keeps commands out of the log.
// Someone has to be told.
func TestPromptThatLooksLikeAQuestion(t *testing.T) {
	for name, setup := range map[string]string{"a prompt like a question": "PS1='password: '; PROMPT='password: '\r", "echo turned off": "stty -echo\r"} {
		for _, shell := range []string{"bash", "zsh"} {
			t.Run(shell+", "+name, func(t *testing.T) {
				t.Parallel()
				r := shellWithFiles(t, shell, nil)
				r.play(setup, "touch made\r", "touch two\r", "touch three\r")
				r.guard.Finish()
				waitForMade(t, r)
				rows := loggedRows(t, r)
				t.Logf("log: %+v", rows)
				if !inLog(rows, "touch made") && !slices.ContainsFunc(rows, func(r loggedRow) bool { return r.flagged }) {
					t.Errorf("the command ran, but it is not in the log and there is no alert")
				}
			})
		}
	}
}

// playHost plays a host that sends its output in pieces, however the network cuts it.
func playHost(t *testing.T, output ...string) (rows []loggedRow, siem string) {
	t.Helper()
	db, svc, guard := guardWithDatabase(t)
	for _, step := range output {
		if keys, typed := strings.CutPrefix(step, "KEYS:"); typed {
			for _, key := range keys {
				if _, err := guard.Input([]byte(string(key)), func(b []byte) error {
					if b[0] == '\r' {
						guard.parser.ObserveOutput([]byte("\r\n")) // the terminal echoes what no program has read yet
					} else {
						guard.parser.ObserveOutput(b)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			continue
		}
		guard.ObserveOutput([]byte(step))
		time.Sleep(40 * time.Millisecond)
	}
	guard.Finish()
	commands, err := svc.ListSessionCommands(context.Background(), "s")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range commands {
		rows = append(rows, loggedRow{c.Command, c.Redacted, c.Flagged})
	}
	if err := db.QueryRow(`SELECT COALESCE(group_concat(details_json), '') FROM audit_events`).Scan(&siem); err != nil {
		t.Fatal(err)
	}
	return rows, siem // the audit log, which goes to the SIEM as it is
}

// The password and the command after it start with the same letter, and the host's next prompt arrives letter by letter.
func TestPasswordThatStartsLikeTheNextCommand(t *testing.T) {
	for name, prompt := range map[string]string{
		"plain":            "ready$ ",
		"colours":          "\x1b[1;32mjustin@syd-01\x1b[0m:\x1b[34m~\x1b[0m$ ",
		"two lines":        "\x1b[1mjustin@syd-01 ~/src\x1b[0m\r\n\x1b[35m❯\x1b[0m ",
		"control: letters": "ready$ ",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			secret := "tiger99"
			if strings.HasPrefix(name, "control") {
				secret = "hunter2"
			}
			rows, siem := playHost(t, prompt, "KEYS:echo hi\r", "hi\r\n"+prompt, "KEYS:./deploy\r", "KEYS:"+secret+"\r", "KEYS:touch made\r",
				"Password: ", "\r\n", prompt, "t", "ouch made", "\r\n", prompt)
			t.Logf("log: %+v", rows)
			if inLog(rows, secret) || strings.Contains(siem, secret) {
				t.Errorf("the password is in the log: %v, and in the events for the SIEM: %v", inLog(rows, secret), strings.Contains(siem, secret))
			}
			if !inLog(rows, "touch made") {
				t.Errorf("the command is not in the log")
			}
		})
	}
}

// dash has no line editor, so it does not show a line again that was typed early. Nothing tells such a line from a
// password then, so the log leaves it out, but not without an alert.
func TestDashLeavesOutWhatWasTypedEarly(t *testing.T) {
	r := startRealShell(t, "dash", "-i")
	r.play("echo hi\r")
	r.typeKeys("sleep 1\r")
	time.Sleep(200 * time.Millisecond)
	r.typeKeys("touch made; echo 'password: x'\r")
	r.typeKeys("echo two\r")
	waitForMade(t, r)
	r.settle(700 * time.Millisecond)
	r.play("echo end\r")
	r.guard.Finish()
	rows := loggedRows(t, r)
	t.Logf("log: %+v", rows)
	if len(rows) != 5 || !rows[2].redacted || !rows[2].flagged || !rows[3].redacted || !inLog(rows, "echo end") {
		t.Errorf("a line is missing, or left out without an alert")
	}
}
