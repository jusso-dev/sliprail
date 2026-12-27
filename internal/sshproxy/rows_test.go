package sshproxy

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

const rowUp = "\x1b[A"

func rowsPlay(r *realShell, steps ...string) (blocked bool) {
	for _, step := range steps {
		if step == "PROMPT" {
			r.waitForPrompt()
		} else if text, ok := strings.CutPrefix(step, "WAIT "); ok {
			d, _ := time.ParseDuration(text)
			time.Sleep(d)
		} else if r.typeKeys(step) != nil {
			return true
		} else {
			time.Sleep(80 * time.Millisecond)
		}
	}
	return false
}

// A row of the terminal has 80 columns, and the prompt takes 7.
func rowsPad(columns int) string { return strings.Repeat("a", columns-7-len("echo ")) }

// The output of a command must not become a part of it, and a command must not fall apart at the end of a row.
func TestRows(t *testing.T) {
	long := "echo " + strings.Repeat("0123456789", 11) + " > /dev/null"
	back := func(shorter string) []string { // past the long command to a shorter one
		return []string{shorter + "\r", "PROMPT", long + "\r", "PROMPT", rowUp, "WAIT 200ms", rowUp, "WAIT 300ms", "\r", "PROMPT", "echo end\r", "PROMPT"}
	}
	over := func(wide string) []string { // past a long and a short command to one of two rows
		return []string{wide + "\r", "PROMPT", "echo b\r", "PROMPT", long + "\r", "PROMPT", rowUp, "WAIT 200ms", rowUp, "WAIT 200ms", rowUp, "WAIT 300ms", "\r", "PROMPT", "echo end\r", "PROMPT"}
	}
	for _, shell := range []string{"zsh", "bash", "linux"} {
		cases := map[string]struct{ steps, want []string }{}
		for _, columns := range []int{77, 78, 79, 80} {
			line := "echo " + rowsPad(columns)
			cases[fmt.Sprintf("output after %d columns", columns)] = struct{ steps, want []string }{back(line), []string{line, long, line, "echo end"}}
		}
		for name, line := range map[string]string{
			"one space at the edge":            "echo " + rowsPad(79) + " bbb",
			"two spaces at the edge":           "echo " + rowsPad(78) + "  bbb",
			"four spaces at the edge":          "echo " + rowsPad(77) + "    bbb",
			"a wide character at the edge":     "echo " + rowsPad(79) + "日本",
			"a space and a wide one":           "echo " + rowsPad(78) + " 日本",
			"two spaces at the start of row 2": "echo " + rowsPad(80) + "  bbb",
		} {
			cases[name] = struct{ steps, want []string }{over(line), []string{line, "echo b", long, line, "echo end"}}
		}
		if shell == "zsh" {
			cases["a prompt at the right edge"] = struct{ steps, want []string }{append([]string{"RPROMPT='[main]'\r", "PROMPT"}, back("echo one")...), []string{"RPROMPT='[main]'", "echo one", long, "echo one", "echo end"}}
		}
		for name, c := range cases {
			t.Run(shell+", "+name, func(t *testing.T) {
				t.Parallel()
				var r *realShell
				if shell == "linux" {
					r = inContainer(t, linuxBash, "", newBash)
				} else {
					r = shellWithFiles(t, shell, nil)
				}
				rowsPlay(r, c.steps...)
				log := earlyShell(t, r)
				got := []string{}
				for _, row := range log.rows {
					got = append(got, row.Command)
				}
				if squeeze(strings.Join(got, "|")) != squeeze(strings.Join(c.want, "|")) || log.alerts() > 0 { // zsh marks a free column with a space
					t.Errorf("WRONG: with %d alerts\n got %q\nwant %q", log.alerts(), got, c.want)
				}
			})
		}
	}
}

// A rule that blocks a command with spaces in it, where the spaces are at the end of the row.
func TestRowsAndARule(t *testing.T) {
	long := "echo " + strings.Repeat("0123456789", 11) + " > /dev/null"
	for _, shell := range []string{"zsh", "bash"} {
		for name, pattern := range map[string]string{"a literal space": `show  *ledger`, "any space": `show\s+ledger`} {
			t.Run(shell+", "+name, func(t *testing.T) {
				t.Parallel()
				r := shellWithFiles(t, shell, nil)
				line := "show() { echo ran $#; }; : " + strings.Repeat("a", 78-7-len("show() { echo ran $#; }; : ")-len("; show")) + "; show  ledger"
				rowsPlay(r, "true\r", "PROMPT", line+"\r", "PROMPT", "echo b\r", "PROMPT", long+"\r", "PROMPT")
				if _, err := r.db.Exec(`UPDATE command_policies SET pattern = ? WHERE name = 'no-payroll'`, pattern); err != nil {
					t.Fatal(err)
				}
				if !rowsPlay(r, rowUp, "WAIT 200ms", rowUp, "WAIT 200ms", rowUp, "WAIT 300ms", "\r", "WAIT 500ms") {
					t.Errorf("PASSED: the rule did not block the command, logged %q", r.logged())
				}
			})
		}
	}
}

// Random lines with a run of spaces across the edge of a row. They are recalled past shorter and longer ones, and edited near the
// start, so that the spaces move over the edge. What the shell keeps in its history is the truth.
func TestRowsRandom(t *testing.T) {
	for shell, seeds := range map[string]int{"zsh": 10, "bash": 5, "linux": 5} {
		for seed := range seeds {
			for _, resize := range []int{0, 60, 100} {
				if resize != 0 && seed >= 3 {
					continue
				}
				t.Run(fmt.Sprintf("%s, %d, %d columns", shell, seed, resize), func(t *testing.T) {
					t.Parallel()
					var r *realShell
					if shell == "linux" {
						r = inContainer(t, linuxBash, "", newBash)
					} else {
						r = shellWithFiles(t, shell, nil)
					}
					// Bash changes its history when someone edits an old line and moves on, so the shell writes down what it runs.
					note := map[bool]string{true: "preexec() { print -r -- $1 >> ran }\r", false: "trap 'echo \"$BASH_COMMAND\" >> ran' DEBUG\r"}[shell == "zsh"]
					rowsPlay(r, note, "PROMPT")
					random := rand.New(rand.NewPCG(uint64(seed), 11))
					line := func(rows int, cols int) string {
						var b strings.Builder
						b.WriteString(": ")
						for row := 1; row < rows; row++ {
							for b.Len() < row*cols-7-random.IntN(6) {
								b.WriteByte(byte('a' + random.IntN(26)))
							}
							b.WriteString(strings.Repeat(" ", 1+random.IntN(6)))
						}
						return b.String() + fmt.Sprintf("end%d", random.IntN(1000))
					}
					cols := 80
					play := func(count int) {
						for i := range count {
							rowsPlay(r, line([]int{2, 1, 3, 2, 1, 3}[(i+seed)%6], cols)+"\r", "PROMPT")
						}
						for range count {
							for range 1 + random.IntN(count) {
								rowsPlay(r, rowUp)
							}
							for range random.IntN(4) {
								rowsPlay(r, []string{"\x01\x1b[C\x1b[Cqq", "\x01\x1b[C\x1b[C\x1b[C\x7f", "\x05\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f", "\x05  xy", "\x1b[B", "\x1b[A"}[random.IntN(6)])
							}
							rowsPlay(r, "\x05", "\r", "PROMPT")
						}
					}
					play(4)
					if resize != 0 {
						rowsPlay(r, fmt.Sprintf("stty cols %d; kill -WINCH $$\r", resize), "PROMPT") // a window that gets another size tells the shell too
						r.guard.Resize(resize, 24)
						cols = resize
						play(3)
					}
					rowsPlay(r, "cat ran\r", "WAIT 500ms", "PROMPT")
					r.mu.Lock()
					screen := StripANSI(r.output.String())
					r.mu.Unlock()
					log := earlyShell(t, r)
					ran := map[string]bool{}
					for _, line := range strings.Split(screen[strings.Index(screen, "cat ran"):], "\n") {
						if strings.HasPrefix(line, ": ") {
							ran[squeeze(line)] = true
						}
					}
					logged := map[string]bool{}
					for _, row := range log.rows {
						entry, note, _ := strings.Cut(row.Command, " [")
						entry = strings.ReplaceAll(entry, `\n`, " ") // zsh leaves out spaces at the edge, so the log can show a line break there
						logged[squeeze(entry)] = true
						if strings.HasPrefix(entry, ": ") && !ran[squeeze(entry)] {
							t.Errorf("WRONG: %q did not run", row.Command)
						} else if note != "" {
							t.Logf("NOTE: %q", row.Command)
						}
					}
					for line := range ran {
						if !logged[line] {
							t.Errorf("SILENT: %q is not in the log", line)
						}
					}
					if log.alerts() > 1 { // one is for a recalled line that was deleted again before Enter
						t.Errorf("ALERTS: %d", log.alerts())
					}
				})
			}
		}
	}
}

// A shell without a line editor, and tmux. The line shrinks to one row or to nothing, and grows again.
func TestRowsSimple(t *testing.T) {
	wide := "echo " + rowsPad(78) + "  bbbb"
	back := strings.Repeat("\x7f", 9)
	for name, c := range map[string]struct {
		dash, tmux bool
		steps      []string
		want       string
	}{
		"dash, over the edge and back":   {dash: true, steps: []string{wide, "WAIT 200ms", back, "WAIT 200ms", "x  yyyyyyyy\r"}, want: "echo " + rowsPad(75) + "x  yyyyyyyy"},
		"dash, Ctrl-U on the second row": {dash: true, steps: []string{wide, "WAIT 200ms", "\x15", "WAIT 200ms", "echo again\r"}, want: "echo again"},
		"tmux, over the edge and back":   {tmux: true, steps: []string{wide, "WAIT 300ms", back, "WAIT 300ms", "x  yyyyyyyy", "WAIT 300ms", "\r"}, want: "echo " + rowsPad(75) + "x  yyyyyyyy"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, "bash", nil)
			rowsPlay(r, "echo hi\r", "PROMPT")
			if c.dash {
				rowsPlay(r, "PS1='ready$ ' dash -i\r", "WAIT 500ms", "echo in\r", "PROMPT")
			}
			if c.tmux {
				r.play(inTmux)
			}
			rowsPlay(r, append(c.steps, "WAIT 400ms", "PROMPT", "echo end\r", "PROMPT")...)
			log := earlyShell(t, r)
			// Without a line editor, the terminal does not go back to the row above. What it shows is then not what ran, and the log says so.
			if c.dash && log.has(mismatchedNote) && log.alerts() == 0 {
				return
			}
			if !log.has(c.want) || log.alerts() > 0 {
				t.Errorf("WRONG: %d alerts, want %q", log.alerts(), c.want)
			}
		})
	}
}

// Output that did not end its line is still to the right of the command when someone presses Enter.
func TestOutputLeftToTheRightOfACommand(t *testing.T) {
	cases := map[string]undecidedCase{}
	for _, shell := range []string{"linux", "bash", "zsh"} {
		start := []string{"unsetopt promptcr promptsp\r", "PROMPT"}
		if shell != "zsh" {
			start = []string{"echo hi\r", "PROMPT"}
		}
		cases[shell] = undecidedCase{shell: shell, never: "loging files", want: []string{"=rm -f old.log", "echo end"}, full: true,
			steps: append(start, "printf 'working         copying files to /\\r'\r", "WAIT 500ms", "rm -f old.log", "WAIT 200ms", "\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")}
	}
	runUndecided(t, cases)
}

// The window gets another size while a recalled line is open, and then someone goes on typing.
func TestRowsResizeOpenLine(t *testing.T) {
	for _, cols := range []int{60, 100} {
		for _, end := range []string{"xyz", "\x7f\x7f\x7f\x7f\x7f\x7fxyz", rowUp + rowUp} {
			t.Run(fmt.Sprintf("%d %q", cols, end), func(t *testing.T) {
				t.Parallel()
				r := inContainer(t, linuxBash, "", newBash)
				rowsPlay(r, "echo hi\r", "PROMPT", "echo "+rowsPad(78)+"  cc\r", "PROMPT", fmt.Sprintf("(trap '' TTOU; sleep 3; stty cols %d < /dev/tty) &\r", cols), "WAIT 400ms", rowUp, "WAIT 200ms", rowUp, "WAIT 1600ms")
				r.guard.Resize(cols, 24)
				rowsPlay(r, "WAIT 1500ms", end, "WAIT 300ms", "\r", "WAIT 600ms", "PROMPT")
				log := earlyShell(t, r)
				for _, row := range log.rows[3:] {
					t.Logf("ENTRY %d %q: %q flagged=%v", cols, end, row.Command, row.Flagged)
				}
			})
		}
	}
}
