package sshproxy

import (
	"strings"
	"testing"
)

// The first statement of two lines that someone pastes into a client whose prompt is a name and ">". Its line editor shows
// each line after the prompt.
func TestPastedStatementAtAName(t *testing.T) {
	hi := []string{"echo hi\r", "PROMPT"}
	client := map[string]string{"db": "p='orders> '; while read -e -p \"$p\" q; do case \"$q\" in quit) break;; *';') echo ok; p='orders> ';; *) p='    -> ';; esac; done"}
	client2 := map[string]string{"db": strings.ReplaceAll(strings.ReplaceAll(client["db"], "    -> ", "orders-> "), "orders> ", "orders=> ")}
	run := func(start string, end string) []string {
		return append(append([]string{}, hi...), start, "NEXT", "select 1,\r2 as two;\r", "NEXT", proofIdle, end, "PROMPT", "echo end\r", "PROMPT")
	}
	want := []string{"select 1,", "2 as two;"}
	runProof(t, map[string]proofCase{
		"psql with its line editor": {shell: "postgres", want: want,
			steps: append(append([]string{}, hi...), "psql -U postgres -h /tmp -c 'create role sam login'\r", "PROMPT", "PSQL_PAGER= psql -U sam -h /tmp postgres\r", proofNext, "select 1,\r2 as two;\r", proofNext, proofIdle, "\\q\r", "PROMPT")},
		"psql, one statement first": {shell: "postgres", want: want,
			steps: append(append([]string{}, hi...), "psql -U postgres -h /tmp -c 'create role sam login'\r", "PROMPT", "PSQL_PAGER= psql -U sam -h /tmp postgres\r", proofNext, "select 7;\r", proofNext, "select 1,\r2 as two;\r", proofNext, proofIdle, "\\q\r", "PROMPT")},
		"psql, four lines": {shell: "postgres", want: []string{"select 1,", "2 as two,", "3 as three,", "4 as four;"},
			steps: append(append([]string{}, hi...), "psql -U postgres -h /tmp -c 'create role sam login'\r", "PROMPT", "PSQL_PAGER= psql -U sam -h /tmp postgres\r", proofNext, "select 1,\r2 as two,\r3 as three,\r4 as four;\r", proofNext, proofIdle, "\\q\r", "PROMPT")},
		"bash 5.2, as in mysql": {shell: "linux", files: client, want: want, steps: run("bash db\r", "quit\r")},
		"bash 5.2, as in psql":  {shell: "linux", files: client2, want: want, steps: run("bash db\r", "quit\r")},
	})
}

func TestMoreOrdinaryUse(t *testing.T) {
	up := "\x1b[A"
	const long = "echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb cccccccccccccccccccccccccccccccc ddd"
	later := func(prompt string) string {
		return "TMOUT=3; TRAPALRM() { PROMPT='" + prompt + "'; zle reset-prompt }\r"
	}
	runUndecided(t, map[string]undecidedCase{
		"zsh, the prompt gets longer later": {shell: "zsh", want: []string{"echo one; echo two"}, // an alert is enough
			steps: []string{"echo one\r", "PROMPT", later("ready (main)$ "), "WAIT 300ms", up, "WAIT 200ms", up, "WAIT 4s", "; echo two\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}},
		"zsh, the prompt has another sign later": {shell: "zsh", want: []string{"echo one; echo two"}, // an alert is enough
			steps: []string{"echo one\r", "PROMPT", later("main ready$ "), "WAIT 300ms", up, "WAIT 200ms", up, "WAIT 4s", "; echo two\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}},
		"zsh, control: the prompt stays": {shell: "zsh", want: []string{"echo one; echo two"}, full: true,
			steps: []string{"echo one\r", "PROMPT", later("ready$ "), "WAIT 300ms", up, "WAIT 200ms", up, "WAIT 4s", "; echo two\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}},
		"linux, a long line, and a wider terminal": {shell: "linux", want: []string{"cccc ddd"}, full: true,
			steps: []string{long + "\r", "PROMPT", "(trap '' TTOU; sleep 3; stty cols 120 < /dev/tty) &\r", "WAIT 500ms", up, "WAIT 200ms", up, "WAIT 4s", "\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}},
		"tmux, a slow line and its clock": {shell: "bash", want: []string{"echo one; echo two"}, full: true,
			steps: []string{"echo hi\r", "PROMPT", "TMUX", "/opt/homebrew/bin/tmux set -g status-interval 1 ';' set -g status-right '%S'\r", "PROMPT", "echo one\r", "PROMPT", up, "WAIT 4s", "; echo two\r", "WAIT 700ms", "PROMPT", "echo end\r", "PROMPT"}},
	})
}

func TestMoreSilentMixes(t *testing.T) {
	up := "\x1b[A"
	cases := map[string]undecidedCase{}
	for _, shell := range []string{"bash", "zsh"} {
		cases[shell+", dots and Tab"] = undecidedCase{shell: shell, want: []string{"=echo one..."},
			steps: []string{"echo hi\r", "PROMPT", "(sleep 5; printf ' half way') &\r", "WAIT 500ms", "echo one...", "WAIT 200ms", "\t", "WAIT 6s", "\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}}
		cases[shell+", before the first key, then Up"] = undecidedCase{shell: shell, want: []string{"=echo one"},
			steps: []string{"echo one\r", "PROMPT", "(sleep 1; printf ' half way') &\r", "WAIT 2s", up, "WAIT 200ms", up, "WAIT 500ms", "\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}}
		cases[shell+", letters that were typed, two jobs"] = undecidedCase{shell: shell, want: []string{"=echo one; ls"},
			steps: []string{"echo one\r", "PROMPT", "(sleep 4; printf ls) &\r", "WAIT 500ms", up, "WAIT 200ms", up, "WAIT 200ms", "; ls", "WAIT 5s", "\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}}
	}
	runUndecided(t, cases)
}
