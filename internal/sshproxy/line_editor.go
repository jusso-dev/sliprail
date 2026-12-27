package sshproxy

import (
	"slices"
	"strings"
	"unicode"
)

// lineEditor works out what a line says from the keys alone, the way bash and zsh edit it by default. Some keys,
// such as Up and Tab, have an effect that only the shell knows. After one of those the line is not exact.
type lineEditor struct {
	text      []rune
	cursor    int
	killed    []rune // what Ctrl-Y puts back
	cut       bool   // something was cut from this line
	joins     bool   // the last key cut something, so the next cut is added to it
	exact     bool
	edited    bool   // something other than plain typing was used
	unsure    bool   // a key may have removed or replaced text, not only added some or moved the cursor
	asked     bool   // a key such as Tab or Up was used, which the shell answers with a change or a beep
	lists     bool   // the last of those keys was Tab or Ctrl-D, which can write something under the line
	swallowed bool   // some keys were taken for something that the terminal sent by itself, but a shell may see text
	trimmed   bool   // the start of a very long line has been logged and dropped
	keys      []rune // every key, with control keys spelled out
}

// reset starts a new line. What was cut stays, as it does in a shell.
func (e *lineEditor) reset() {
	clear(e.text)
	clear(e.keys)
	*e = lineEditor{text: e.text[:0], killed: e.killed, keys: e.keys[:0], exact: true}
}

// forget wipes what was cut, which can hold a password.
func (e *lineEditor) forget() {
	clear(e.killed)
	e.killed = e.killed[:0]
}

func (e *lineEditor) insert(runes ...rune) {
	e.joins = false
	e.text = slices.Insert(e.text, e.cursor, runes...)
	e.cursor += len(runes)
}

func (e *lineEditor) remove(from, to int) {
	e.text = slices.Delete(e.text, from, to) // also clears what is left at the end
	e.cursor = from
}

// kill cuts text for Ctrl-Y. Cuts that directly follow each other are joined.
func (e *lineEditor) kill(from, to int) {
	joins := e.joins
	switch {
	case !joins:
		e.killed = append(e.killed[:0], e.text[from:to]...)
	case from == e.cursor:
		e.killed = append(e.killed, e.text[from:to]...)
	default:
		e.killed = slices.Insert(e.killed, 0, e.text[from:to]...)
	}
	if from == to && !joins {
		e.exact, e.unsure = false, true // shells differ on whether this forgets an earlier cut
	}
	e.remove(from, to)
	e.cut, e.joins = true, true
}

// move puts the cursor somewhere else. Moving right at the end of a line can accept a suggestion.
func (e *lineEditor) move(to int) {
	e.exact = e.exact && to <= len(e.text) && !(to == len(e.text) && e.cursor == to)
	e.cursor = min(max(to, 0), len(e.text))
}

// control handles a control key other than Enter, Escape, and Tab.
func (e *lineEditor) control(c rune) {
	e.edited = true
	if slices.Contains(e.text, '\n') {
		e.exact = false // shells differ on whether a key works on one line of a paste, or on all of it
	}
	joins := e.joins
	defer func() { e.joins = e.joins && (c == 0x0b || c == 0x15 || c == 0x17) }()
	e.joins = joins
	switch c {
	case 0x01: // Ctrl-A
		e.cursor = 0
	case 0x05: // Ctrl-E
		e.move(len(e.text))
	case 0x02: // Ctrl-B
		e.cursor = max(0, e.cursor-1)
	case 0x06: // Ctrl-F
		e.move(e.cursor + 1)
	case 0x7f, 0x08: // Backspace
		e.remove(max(0, e.cursor-1), e.cursor)
	case 0x04: // Ctrl-D
		e.lists = true
		e.remove(e.cursor, min(len(e.text), e.cursor+1))
	case 0x0b: // Ctrl-K
		e.kill(e.cursor, len(e.text))
	case 0x15: // Ctrl-U clears the whole line in zsh, and up to the cursor in bash
		e.exact = e.exact && e.cursor == len(e.text)
		e.unsure = e.unsure || !e.exact
		e.kill(0, e.cursor)
	case 0x17: // Ctrl-W. Shells differ on where a word starts if it has unusual characters.
		start := e.cursor
		for start > 0 && unicode.IsSpace(e.text[start-1]) {
			start--
		}
		for start > 0 && !unicode.IsSpace(e.text[start-1]) {
			start--
			r := e.text[start]
			e.exact = e.exact && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("/._-", r))
		}
		e.kill(start, e.cursor)
	case 0x19: // Ctrl-Y. Shells remember what was cut from earlier lines.
		e.exact = e.exact && e.cut
		e.insert(e.killed...)
	case 0x0c: // Ctrl-L draws the screen again
	case 0x09, 0x0e, 0x10, 0x12, 0x13: // Tab, Ctrl-N, Ctrl-P, Ctrl-R, Ctrl-S
		e.exact, e.asked, e.lists = false, true, c == 0x09
		e.unsure = e.unsure || c != 0x09
	default:
		e.exact, e.unsure = false, true
	}
}

// sequence handles a key that the terminal sends as an escape sequence.
func (e *lineEditor) sequence(params string, final rune) {
	e.edited, e.joins = true, false
	if final != 'C' && final != 'D' {
		e.exact = false // not every shell is set up to understand Home, End, and Delete
	}
	switch {
	case params == "" && final == 'C':
		e.move(e.cursor + 1)
	case params == "" && final == 'D':
		e.cursor = max(0, e.cursor-1)
	case params == "" && final == 'H', final == '~' && (params == "1" || params == "7"):
		e.cursor = 0
	case params == "" && final == 'F', final == '~' && (params == "4" || params == "8"):
		e.cursor = len(e.text)
	case final == '~' && params == "3": // Delete
		e.remove(e.cursor, min(len(e.text), e.cursor+1))
	case params == "" && (final == 'A' || final == 'B'), final == '~' && (params == "5" || params == "6"): // Up, Down, Page Up, Page Down
		e.asked, e.lists, e.unsure = true, false, true
	case final != 'C' && final != 'D' && final != 'H' && final != 'F':
		e.unsure = true
	}
}

func (e *lineEditor) String() string { return strings.TrimSpace(string(e.text)) }
