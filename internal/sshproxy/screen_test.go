package sshproxy

import (
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/pam"
)

func TestScreen(t *testing.T) {
	for name, tc := range map[string]struct{ out, want string }{
		"plain":                                 {"$ ls -la", "$ ls -la"},
		"new line":                              {"done\r\n$ id", "$ id"},
		"backspace":                             {"$ lx\b \bs", "$ ls"},
		"rewritten":                             {"$ first\r\x1b[K$ second", "$ second"},
		"colours and title":                     {"\x1b]0;title\x07\x1b[1;32mme\x1b[0m$ id", "me$ id"},
		"title ended the other way":             {"\x1b]0;title\x1b\\$ id", "$ id"},
		"wraps":                                 {"$ " + strings.Repeat("a", 18) + " \rbcd", "$ " + strings.Repeat("a", 18) + "bcd"},
		"output after a line that got shorter":  {"$ " + strings.Repeat("a", 18) + " \rbcd\r\x1b[K\x1b[A\x1b[4C\x1b[K\r\ndone", "done"},
		"the same with a tab first":             {"$ " + strings.Repeat("a", 18) + " \rbcd\r\x1b[K\x1b[A\x1b[4C\x1b[K\r\n\tdone", "done"},
		"a full row and an empty one":           {"$ " + strings.Repeat("a", 18) + " \rbcd\r\x1b[Kx", "$ " + strings.Repeat("a", 18) + "x"},
		"a wide character at the end":           {"$ " + strings.Repeat("a", 17) + "日b\b\b\b\x1b[K日c", "$ " + strings.Repeat("a", 17) + "日c"},
		"output after a full row":               {"$ " + strings.Repeat("a", 18) + " \r\x1b[A\r\ndone", "done"},
		"down after a full row":                 {"$ " + strings.Repeat("a", 18) + " \r\x1b[A\r\n\rmore", "$ " + strings.Repeat("a", 18) + "more"},
		"marks off after a full row":            {"\x1b[?2004h$ " + strings.Repeat("a", 18) + " \r\x1b[A\r\n\x1b[?2004l\rdone", "done"},
		"output after 19 of 20 columns":         {"$ " + strings.Repeat("a", 18) + " \rb\r\x1b[K\x1b[A\x1b[19C\x1b[K\r\ndone", "done"},
		"zsh, the next row begins with a space": {"\x1b[?2004h$ " + strings.Repeat("a", 18) + "\r\r\n b", "$ " + strings.Repeat("a", 18) + " b"},
		"zsh, output after a full row":          {"\x1b[?2004h$ " + strings.Repeat("a", 18) + "\x1b[?2004l\r\r\ndone", "done"},
		"edit on the row above":                 {"$ " + strings.Repeat("a", 18) + " \rbcd\x1b[A\rX", "X " + strings.Repeat("a", 18) + "bcd"},
		"down within the command":               {"$ " + strings.Repeat("a", 18) + " \rbcd\x1b[A\r\nX", "$ " + strings.Repeat("a", 18) + "Xcd"},
		"a list below and back up":              {"$ ls f\r\nfile1 file2\r\nfile3\x1b[2A\r\x1b[6Cile", "$ ls file"},
		"scroll region":                         {"\x1b[2;4r\x1b[2;1Ha\r\nb\r\nc\r\nd\x1b[2;1H", "b"},
		"insert and delete rows":                {"\x1b[1;1Ha\r\nb\r\nc\x1b[2;1H\x1b[L\x1b[M", "b"},
		"reverse index at the top":              {"\x1b[1;1Ha\x1bM", ""},
		"full screen and back":                  {"$ ls\x1b[?1049hvim\x1b[5;5Htext\x1b[?1049l -la", "$ ls -la"},
		"insert mode":                           {"$ ac\b\x1b[4hb\x1b[4l", "$ abc"},
		"delete and insert":                     {"$ abcdef\r\x1b[2C\x1b[2P\x1b[1@X", "$ Xcdef"},
		"erase to the end":                      {"$ abcdef\x1b[3D\x1b[K", "$ abc"},
		"erase characters":                      {"$ abcdef\x1b[6D\x1b[2X", "$   cdef"},
		"clear and redraw":                      {"junk\r\n$ ls\x1b[H\x1b[2J$ ls", "$ ls"},
		"save and restore":                      {"$ ls\x1b7 hint\x1b8\x1b[K", "$ ls"},
		"the end mark of zsh":                   {"done%" + strings.Repeat(" ", 19) + "\r \r\r\x1b[0m\x1b[J$ id", "$ id"},
		"wide characters":                       {"$ 日本\b\b\x1b[K語", "$ 日語"},
		"accents":                               {"$ echo déjà", "$ echo déjà"},
		"tab":                                   {"a\tb", "a       b"},
		"unknown sequence":                      {"\x1b[>4;1m\x1b=$ id\x1b(B", "$ id"},
	} {
		s := newScreen()
		s.resize(20, 24)
		s.write([]byte(tc.out))
		if got := s.cursorLine(); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
		// The same output must give the same result however it is split up.
		s = newScreen()
		s.resize(20, 24)
		for _, b := range []byte(tc.out) {
			s.write([]byte{b})
		}
		if got := s.cursorLine(); got != tc.want {
			t.Errorf("%s, one byte at a time: got %q, want %q", name, got, tc.want)
		}
	}
}

func FuzzScreen(f *testing.F) {
	f.Add("$ ls\x1b[2P\x1b[5@\x1b[9A\x1b[3B\x1b7\x1b8\x1b[J\x1b[1K日本\t\b\r\n", 7, 4)
	f.Add("\x1b[?1049h\x1b[99;99H\x1b[1J\x1b[999999999C\x1b[X", 1, 1)
	f.Fuzz(func(t *testing.T, out string, cols, rows int) {
		s := newScreen()
		s.resize(cols, rows)
		s.write([]byte(out))
		here := s.cursor()
		read := func() {
			_, _ = s.typedAfter(here)
			for _, typed := range []string{"", "x"} {
				s.restFrom(s.row, s.cursorCol(), here, typed, true)
			}
			if row, ok := s.rowOf(here, s.cols); ok {
				s.restFrom(max(row, s.lineStart()), 0, here, "x", false)
			}
		}
		read()
		s.write([]byte("x"))
		read()
		for _, row := range s.rows {
			if len(row.cells) > s.cols+1 {
				t.Fatalf("a row grew to %d cells of %d", len(row.cells), s.cols)
			}
		}
		if len(s.rows) > 2*scrollbackRows+2*500 || len(s.partial) > 9<<10 {
			t.Fatalf("grew too large: %d rows, %d bytes", len(s.rows), len(s.partial))
		}
	})
}

func BenchmarkScreenShortLines(b *testing.B) {
	out := []byte(strings.Repeat("ok\r\n", 1024))
	b.SetBytes(int64(len(out)))
	s := newScreen()
	for b.Loop() {
		s.write(out)
	}
}

func BenchmarkRulesOnAFile(b *testing.B) {
	rules := []pam.CommandPolicy{{Name: "r", Pattern: `(?i)drop\s+database`, Action: pam.PolicyActionKill, Enabled: true, MaxEAMTier: 2}}
	line := "2026-12-26T14:00:00Z app-01 handled request 4711 in 12 ms for /srv/reports/june.csv"
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		(&CommandGuard{tier: 1}).judgeBlocking(line, rules)
	}
}

// A long command must read the same after the terminal changes, or a rule could miss it.
func TestScreenKeepsALineThatIsBeingEdited(t *testing.T) {
	line := "echo " + strings.Repeat("0123456789", 6) + " ; cat payroll.csv"
	for name, change := range map[string]func(s *screen){
		"narrower":       func(s *screen) { s.resize(50, 24) },
		"wider":          func(s *screen) { s.resize(120, 24) },
		"kitty keyboard": func(s *screen) { s.write([]byte("\x1b[>1u")) },
	} {
		s := newScreen()
		s.write([]byte("one\r\ntwo\r\nready$ "))
		prompt := s.cursor()
		s.write([]byte(line))
		change(s)
		if before, _ := s.typedAfter(prompt); before != line {
			t.Errorf("%s: read %q", name, before)
		}
	}
}

// Old rows are dropped at some point, also in the middle of a line, and the cursor can go up to the first one that is left.
func TestScreenDropsTheStartOfALine(t *testing.T) {
	s := newScreen()
	s.resize(20, 24)
	s.write([]byte(strings.Repeat("a", 20*(2*scrollbackRows+40))))
	s.write([]byte(strings.Repeat("\x1b[A", 30) + "\r\x1b[Kb"))
	s.row, s.col = 0, 0
	s.write([]byte("\x1b[Kc"))
	if got := s.rowText(0, 0, 1); got != "c" {
		t.Errorf("the first row has %q", got)
	}
}
