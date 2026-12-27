package sshproxy

import (
	"bytes"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// screen follows what a terminal shows. It lets Sliprail see the command that a shell is about to run after keys
// such as Up, Tab, or Ctrl-R, whose effect only the shell knows, and tell whether what someone types is shown.
// It handles text, cursor movement, and scrolling. It ignores colours.
type screen struct {
	beforeNewRow func() // called when the cursor leaves the last row of a line for a new one
	stopsReading func() // called when the shell says that it has stopped reading a line
	beforeChange func() // called before the cursor goes somewhere else, or part of the screen is wiped
	cols, height int
	rows         []screenRow // the last height rows are on the screen, and earlier ones have scrolled away
	first        int         // the number of the oldest row kept; rows are never renumbered
	row, col     int         // the cursor, as an index into rows and a column
	wrapNext     bool        // the last column was just filled, so the next character starts a new row
	insert       bool
	dim, grey    bool // the next characters are shown faintly
	colour       rune // and in this colour, already in its place in a cell
	top, bottom  int  // the part of the screen that scrolls, counted from its first row

	fullScreen         bool // a program such as vim or tmux has its own screen
	mainRows           []screenRow
	mainRow, mainCol   int
	savedRow, savedCol int // counted from the first row of the screen

	scrolls int  // how many rows have left the part that scrolls
	mouse   bool // a program wants to know about mouse clicks
	pastes  bool // the shell wants pasted text to be marked, and does not run it line by line
	clears  int  // how often the whole screen has been cleared
	// pasteModes counts how often that has changed. A shell switches it on to read a command, and off to run it.
	pasteModes int
	markRow    int // the row on which it was last switched on
	readRow    int // and off

	over    lineOver // whether the shell has finished with the line that the cursor was on
	marks   bool     // the shell reads a line, as far as it has said
	reverse int      // how often the terminal has been asked for reverse video, in which zsh shows what is selected
	filled  bool     // the last character went to the last column, and the cursor has not left the row since
	bells   int      // how often the terminal has been asked to beep
	partial []byte   // an unfinished character or control sequence
}

type screenRow struct {
	cells   []rune // each a character and its style; 0 is blank, and wideTail follows one that is two cells wide
	wrapped bool   // continues the row above
	width   int    // how wide the screen was when the row above filled up, if this one continues it
}

const (
	wideTail       = -1
	faint          = 1 << 30 // added to a character that is shown faintly
	charMask       = 1<<21 - 1
	colourMask     = 0xff << 21 // tells most colours apart; 0 is the usual one
	scrollbackRows = 256
)

func newScreen() *screen {
	s := &screen{cols: 80, height: 24, rows: make([]screenRow, 1), readRow: -1}
	s.bottom = s.height - 1
	return s
}

func (s *screen) resize(cols, height int) {
	if cols > 0 {
		s.cols = min(cols, 1000)
	}
	if height > 0 {
		s.height = min(height, 500)
	}
	s.top, s.bottom = 0, s.height-1
	s.col, s.wrapNext = min(s.col, s.cols-1), false
	s.row = max(s.row, s.origin())
}

// origin returns the index of the first row on the screen.
func (s *screen) origin() int { return max(0, len(s.rows)-s.height) }

// reads reports whether a shell says that it reads a line here. If a connection breaks off, that is left on, but then the
// cursor is on another row.
func (s *screen) reads() bool {
	return s.pastes && !s.fullScreen && s.first+s.lineStart() <= s.markRow && s.markRow <= s.cursorRow()
}

// marked reports the same, but also after Enter, until the shell says that it has stopped.
func (s *screen) marked() bool {
	return s.marks && !s.fullScreen && s.first+s.lineStart() <= s.markRow && s.markRow <= s.cursorRow()
}

// cursorRow returns the number of the row that the cursor is on.
func (s *screen) cursorRow() int { return s.first + s.row }

// screenPos is a place on the screen, with what was to the left of it.
type screenPos struct {
	row, col int
	left     int    // where the pane starts, if the screen is split
	before   string // from there up to the column
	known    bool
	bells    int    // how often the terminal had been asked to beep by then
	isShell  bool   // it looks like a shell's prompt, with nothing after it
	reads    bool   // a shell says that it reads a line
	onText   bool   // something was already there, to the right
	early    bool   // typing started before the shell showed its prompt, which can still come
	late     bool   // the prompt came only after that
	right    []rune // what that was, or what follows after a gap
	clear    bool   // there is nothing below it on the whole screen
	clears   int

	severalRows bool // pasted text in a pane of tmux, which can go on in the rows below
}

func (s *screen) cursor() screenPos {
	col, left := s.cursorCol(), s.paneLeft()
	before, after := s.rowText(s.row, left, col), s.rowText(s.row, col, max(col, len(s.rows[s.row].cells)))
	// Text in a file can end like a prompt too, but then more of the file usually follows.
	onText := strings.TrimSpace(after) != "" && !strings.HasPrefix(after, "  ")
	prompt := before
	if strings.TrimSpace(prompt) == "" && s.rows[s.row].wrapped && !s.fullScreen { // only the space at the end of it did not fit
		prompt = s.span(s.lineStart(), 0, s.row, col)
	}
	return screenPos{row: s.cursorRow(), col: col, left: left, before: before, known: true, isShell: looksLikePrompt(prompt) && !onText, onText: onText, right: slices.Clone(s.rows[s.row].cells[min(col, len(s.rows[s.row].cells)):]), clear: s.fullScreen && s.blankBelow(true), clears: s.clears}
}

// after returns the place after a prompt that a row starts with.
func (s *screen) after(row, left int, prompt string) screenPos {
	col := left
	for col < s.cols && len(s.rowText(row, left, col)) < len(prompt) {
		col++
	}
	return screenPos{row: s.first + row, col: col, left: left, before: prompt, known: true, isShell: true, clear: true, clears: s.clears}
}

// paneLeft returns the column where the cursor's pane starts, if a program such as tmux has split the screen.
func (s *screen) paneLeft() int {
	if !s.fullScreen {
		return 0
	}
	cells := s.rows[s.row].cells
	for col := min(s.cursorCol(), len(cells)) - 1; col >= 0; col-- {
		if char(cells[col]) == '│' {
			return col + 1
		}
	}
	return 0
}

// blankBelow reports whether there is nothing under the cursor in its pane, as in a shell. An editor has more of
// the file there, or its own marks. The last row can be left out, because tmux keeps its status there.
func (s *screen) blankBelow(all bool) bool {
	left, end := s.paneLeft(), len(s.rows)
	if !all {
		end--
	}
	for row := s.lineEnd() + 1; row < end; row++ {
		text := s.rowText(row, left, max(left, len(s.rows[row].cells)))
		if left < len(s.rows[row].cells) && strings.ContainsRune("─┴┬├┤┼└", char(s.rows[row].cells[left])) {
			return true // the edge of the pane
		}
		text, _, _ = strings.Cut(text, "│")
		if strings.TrimSpace(text) != "" {
			return false
		}
	}
	return true
}

var paneStatus = regexp.MustCompile(`^\[[^\]]+\]\s*\d+:`)

// hasPaneStatus reports whether the last row is the status line of tmux, such as "[0] 0:bash*".
func (s *screen) hasPaneStatus() bool {
	return s.fullScreen && s.showsPaneStatus()
}

func (s *screen) showsPaneStatus() bool {
	return paneStatus.MatchString(s.rowText(len(s.rows)-1, 0, len(s.rows[len(s.rows)-1].cells)))
}

// rowText returns part of a row, with blanks as spaces.
func (s *screen) rowText(row, from, to int) string {
	var b strings.Builder
	cells := s.rows[row].cells
	for i := from; i < to; i++ {
		switch {
		case i >= len(cells) || cells[i] == 0:
			b.WriteByte(' ')
		case cells[i] != wideTail:
			b.WriteRune(char(cells[i]))
		}
	}
	return b.String()
}

// lineStart returns the row where the cursor's line starts, if the line is long enough to wrap.
func (s *screen) lineStart() int {
	row := s.row
	for row > 0 && s.rows[row].wrapped {
		row--
	}
	return row
}

// lineEnd returns the last row of the cursor's line.
func (s *screen) lineEnd() int {
	row := s.row
	for row+1 < len(s.rows) && s.rows[row+1].wrapped {
		row++
	}
	return row
}

// span returns the text between two places. Rows that are not wrapped, as in a recalled command of several
// lines, are separated by line breaks.
func (s *screen) span(row, col, lastRow, lastCol int) string {
	var b strings.Builder
	for ; row <= lastRow; row, col = row+1, 0 {
		to := len(s.rows[row].cells)
		wraps := row+1 < len(s.rows) && s.rows[row+1].wrapped
		if wraps {
			to = max(s.rows[row+1].width, len(s.rows[row].cells)) // the terminal may have been resized since
		}
		if row == lastRow && lastCol >= 0 {
			to = lastCol
		}
		text := s.rowText(row, col, max(col, to))
		if wraps || row == lastRow {
			b.WriteString(text)
		} else {
			b.WriteString(strings.TrimRight(text, " ") + "\n")
		}
	}
	return b.String()
}

// cursorLine returns the whole line that the cursor is on.
func (s *screen) cursorLine() string {
	return strings.TrimSpace(s.span(s.lineStart(), 0, s.lineEnd(), -1))
}

// upToCursor returns the cursor's line up to the cursor, also if it takes several rows.
func (s *screen) upToCursor() string {
	return s.span(s.lineStart(), 0, s.row, s.cursorCol())
}

// cursorCol returns the column that the next character goes to, which can be one past the last.
func (s *screen) cursorCol() int {
	if s.wrapNext {
		return s.col + 1
	}
	return s.col
}

// typedAfter returns what is on the screen from where typing began up to the cursor. Shells print the prompt
// again after a list of completions, so it looks for the nearest prompt above the cursor, but never at the start
// of a row that only continues another. Only a shell's prompt may be on an earlier line than the cursor, because
// otherwise the rows between them belong to something else, such as a file that is being edited.
func (s *screen) typedAfter(prompt screenPos) (before string, ok bool) {
	row, ok := s.rowOf(prompt, s.cursorCol())
	if !ok {
		return "", false
	}
	if s.fullScreen && prompt.severalRows {
		return s.paneSpan(row, prompt), true
	}
	return s.span(row, prompt.col, s.row, s.cursorCol()), true
}

// paneSpan returns the text from a prompt to the cursor, if a line takes several rows in a pane of tmux.
func (s *screen) paneSpan(row int, prompt screenPos) string {
	var b strings.Builder
	for from := prompt.col; row <= s.row; row, from = row+1, prompt.left {
		cells := s.rows[row].cells
		to, end := len(cells), s.cols
		if at := slices.IndexFunc(cells[min(from, to):], func(cell rune) bool { return char(cell) == '│' }); at >= 0 {
			to = from + at // another pane starts there
			end = to
		}
		if row == s.row {
			to = s.cursorCol()
		}
		text := strings.TrimRight(s.rowText(row, from, max(from, to)), " ")
		if b.WriteString(text); row < s.row && (to < end || isBlank(cells[to-1])) { // a full row goes on in the next one
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// rowOf finds the row of a prompt, looking up from the cursor. The text after it must reach col on the cursor's row.
func (s *screen) rowOf(prompt screenPos, col int) (found int, ok bool) {
	if !prompt.known {
		return 0, false
	}
	start := s.lineStart()
	oldest := max(0, prompt.row-s.first)
	if s.fullScreen {
		oldest = 0 // it draws rows wherever it likes
	} else if prompt.clears != s.clears {
		oldest = s.origin() // Ctrl-L moves the prompt to the top
	}
	shape := ""
	if prompt.isShell {
		shape = promptShape(prompt.before)
	}
	for row := s.row; row >= oldest; row-- {
		if row < start && (s.fullScreen && !prompt.severalRows || !prompt.isShell) {
			break
		}
		if s.rows[row].wrapped && row != prompt.row-s.first {
			continue
		}
		if row == s.row && col < prompt.col {
			continue
		}
		// A prompt can show the time, and be drawn again with another.
		if text := s.rowText(row, prompt.left, prompt.col); text != prompt.before && (shape == "" || promptShape(text) != shape) {
			continue
		}
		if strings.TrimSpace(prompt.before) == "" && !s.fullScreen && row != prompt.row-s.first {
			continue // nothing to recognise it by, so it must be the same row
		}
		return row, true
	}
	return 0, false
}

// below returns the rows under the cursor's line up to the first blank one, such as the rest of a recalled command.
func (s *screen) below() string {
	var b strings.Builder
	for row := s.lineEnd() + 1; row < len(s.rows); row++ {
		text := strings.TrimRight(s.rowText(row, 0, len(s.rows[row].cells)), " ")
		if text == "" || strings.Contains(text, "-i-search:") { // zsh shows what it is looking for there
			break
		}
		b.WriteString("\n" + text)
	}
	return b.String()
}

// lineRest is what a line shows from some place on, usually the cursor.
type lineRest struct {
	text      string // as far as it belongs to the line that is being typed
	suggested string // the rest of a command that the shell only offers, which is not part of the line until someone accepts it
	old       string // it was on the row before typing began, such as a prompt at the right edge or a progress report
	unsure    bool   // in a pane of tmux, old was not there before typing began, so it can be the rest of the command
	follows   bool   // the line does go on with the text that was given
}

// restFrom reads the cursor's line from a place on. If the keys say what must follow there, only what comes after
// that can be something else.
func (s *screen) restFrom(row, col int, prompt screenPos, typed string, exact bool) (rest lineRest) {
	var cells []rune
	last := s.lineEnd()
	for last > row && isEmpty(s.rows[last]) {
		last-- // left over from a longer line
	}
	for r, from := row, col; r <= last; r, from = r+1, 0 {
		to := len(s.rows[r].cells)
		if r < last {
			to = max(s.rows[r+1].width, to) // the terminal may have been resized since
		}
		for c := from; c < to; c++ {
			if c < len(s.rows[r].cells) {
				cells = append(cells, s.rows[r].cells[c])
			} else {
				cells = append(cells, 0)
			}
		}
	}
	least, follows := 0, true
	if exact {
		if least, follows = startsWith(cells, typed); !follows {
			least, exact = 0, false
		}
	}
	rest.follows = follows
	end := trimmed(cells, least)
	cut := func(at int) (removed string) {
		removed, end = cellText(cells[at:end]), trimmed(cells[:at], least)
		return removed
	}
	if s.fullScreen {
		if border := slices.IndexFunc(cells[least:end], func(cell rune) bool { return strings.ContainsRune("│┃║", char(cell)) }); border >= 0 {
			cut(least + border) // another pane is on the same row
		}
		for i := least; i < end; i++ {
			if isBlank(cells[i]) && i+1 < end && isBlank(cells[i+1]) {
				rest.old = cut(i) // or it is the rest of the command, so the rules have to see it
				rest.unsure = strings.TrimSpace(rest.old) != "" && !sameButDigits(squeeze(rest.old), squeeze(cellText(prompt.right)))
				break
			}
		}
	} else if row == last {
		if at := oldFrom(cells[:end], least, col-prompt.col, prompt); at < end && !s.rows[row].wrapped {
			rest.old = cut(at)
		} else if len(s.rows[row].cells) >= s.cols-1 {
			// What a shell such as zsh shows at the right edge starts after a gap.
			for i := least; i+4 <= end; i++ {
				if isBlank(cells[i]) && isBlank(cells[i+1]) && isBlank(cells[i+2]) && isBlank(cells[i+3]) {
					rest.old = cut(i)
					break
				}
			}
		}
	}
	faintFrom := end
	for faintFrom > least && (isBlank(cells[faintFrom-1]) || cells[faintFrom-1] == wideTail || cells[faintFrom-1]&faint != 0) {
		faintFrom--
	}
	if faintFrom == end && exact && end > least { // some themes use another colour
		before := rune(0)
		if least > 0 {
			before = cells[least-1]
		} else if at := min(col, len(s.rows[row].cells)); at > 0 {
			before = s.rows[row].cells[at-1]
		}
		if hasOwnColour(cells[least:end], before) {
			faintFrom = least
		}
	}
	if faintFrom < end {
		rest.suggested = cut(faintFrom)
	}
	rest.text = cellText(cells[:end])
	return rest
}

// oldFrom returns where some cells of the prompt's row start to be what was there before typing began. The first of
// them is offset cells from the end of the prompt. Only digits may have changed, because the text can be a clock.
func oldFrom(cells []rune, least, offset int, prompt screenPos) int {
	end := len(cells)
	if !prompt.known || offset < 0 || offset+end != len(prompt.right) {
		return end
	}
	at := end
	for at > least {
		was, is := char(prompt.right[offset+at-1]), char(cells[at-1])
		if was != is && !(unicode.IsDigit(was) && unicode.IsDigit(is)) {
			break
		}
		at--
	}
	for at < end && (isBlank(cells[at]) || at > least && !isBlank(cells[at-1])) {
		at++
	}
	return at
}

// sameButDigits compares some text with what was there before. It can have a clock in it.
func sameButDigits(is, was string) bool {
	digit := func(r rune) rune {
		if unicode.IsDigit(r) {
			return '0'
		}
		return r
	}
	was, _, _ = strings.Cut(was, "│")
	return strings.Map(digit, is) == strings.Map(digit, was)
}

// hasOwnColour reports whether some cells all have one colour, other than the usual one and that of the cell before.
func hasOwnColour(cells []rune, before rune) bool {
	colour := cells[0] & colourMask
	if colour == 0 || !isBlank(before) && before&colourMask == colour {
		return false
	}
	return !slices.ContainsFunc(cells, func(cell rune) bool {
		return !isBlank(cell) && cell != wideTail && cell&colourMask != colour
	})
}

// startsWith reports whether some cells start with a text, whatever the spaces, and how many cells that takes.
func startsWith(cells []rune, text string) (n int, ok bool) {
	for _, r := range squeeze(text) {
		for n < len(cells) && (isBlank(cells[n]) || cells[n] == wideTail) {
			n++
		}
		if n >= len(cells) || char(cells[n]) != r {
			return 0, false
		}
		n++
	}
	return n, true
}

// trimmed returns the length of some cells without the blank ones at the end, but at least the given number.
func trimmed(cells []rune, least int) int {
	n := len(cells)
	for n > least && isBlank(cells[n-1]) {
		n--
	}
	return n
}

// char returns the character in a cell, without its style.
func char(cell rune) rune {
	if cell == wideTail {
		return cell
	}
	return cell & charMask
}

func isBlank(cell rune) bool { return cell == 0 || char(cell) == ' ' }

func isEmpty(row screenRow) bool {
	return !slices.ContainsFunc(row.cells, func(cell rune) bool { return !isBlank(cell) })
}

func cellText(cells []rune) string {
	var b strings.Builder
	for _, cell := range cells {
		switch {
		case cell == 0:
			b.WriteByte(' ')
		case cell != wideTail:
			b.WriteRune(char(cell))
		}
	}
	return b.String()
}

// squeeze removes spaces, so that text can be compared however the terminal laid it out.
// Accents that a terminal draws onto the letter before them are left out too.
func squeeze(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r > 0x7f && runeCells(r) == 0 {
			return -1
		}
		return r
	}, text)
}

func (s *screen) write(data []byte) {
	data = append(s.partial, data...)
	s.partial = nil
	for len(data) > 0 {
		n := s.next(data)
		if n == 0 { // wait for the rest
			s.partial = bytes.Clone(data)
			return
		}
		data = data[n:]
	}
}

// next handles one character or control sequence and returns its length, or 0 if it is incomplete.
func (s *screen) next(data []byte) int {
	c := data[0]
	switch {
	case c == 0x1b:
		return s.escape(data)
	case c < 0x20 || c == 0x7f:
		s.control(c)
		return 1
	case c < utf8.RuneSelf:
		s.put(rune(c))
		return 1
	}
	if !utf8.FullRune(data) {
		return 0
	}
	r, n := utf8.DecodeRune(data)
	s.put(r)
	return n
}

func (s *screen) put(r rune) {
	width := runeCells(r)
	if width == 0 {
		return
	}
	if s.wrapNext || s.col+width > s.cols {
		full := s.cols
		if !s.wrapNext { // a wide character leaves the last column free
			full = s.col
		}
		s.down()
		s.rows[s.row].wrapped, s.rows[s.row].width = true, full
		s.col, s.wrapNext = 0, false
	}
	if s.row > 0 && s.rows[s.row].wrapped && !s.fullScreen {
		s.endOldLine()
	}
	s.over = 0
	if s.insert {
		s.insertCells(width)
	}
	cells := s.cells(s.col + width)
	r |= s.colour
	if s.dim || s.grey {
		r |= faint
	}
	cells[s.col] = r
	if width == 2 && s.col+1 < len(cells) {
		cells[s.col+1] = wideTail
	}
	s.col += width
	if s.col >= s.cols {
		s.col = s.cols - 1
		s.wrapNext = true
	}
	s.filled = s.wrapNext
}

// cells returns the cursor's row, made at least n cells long.
func (s *screen) cells(n int) []rune {
	row := &s.rows[s.row]
	if n > len(row.cells) {
		row.cells = append(row.cells, make([]rune, n-len(row.cells))...)
	}
	return row.cells
}

func (s *screen) insertCells(n int) {
	cells := slices.Insert(s.cells(s.col), s.col, make([]rune, min(n, s.cols))...)
	s.rows[s.row].cells = cells[:min(len(cells), s.cols)]
}

// down moves the cursor to the next row, and scrolls at the bottom.
func (s *screen) down() {
	line := s.row - s.origin()
	switch {
	case line == s.bottom && (s.top > 0 || s.bottom < s.height-1 || s.fullScreen):
		s.scroll(s.top, 1)
	case s.row+1 < len(s.rows):
		if line < s.height-1 {
			s.row++
		}
	default:
		s.rows = append(s.rows, screenRow{})
		s.row++
		if len(s.rows) > 2*scrollbackRows+s.height {
			extra := len(s.rows) - scrollbackRows - s.height
			s.rows = slices.Clone(s.rows[extra:])
			s.first += extra
			s.row -= extra
		}
	}
}

// scroll removes n rows from a place in the scrolling part and adds blank ones at its end. A negative n does
// the opposite.
func (s *screen) scroll(from, n int) {
	if from < s.top || from > s.bottom {
		return
	}
	s.fill(s.bottom)
	part := s.rows[s.origin()+from : s.origin()+s.bottom+1]
	n = min(max(n, -len(part)), len(part))
	if n > 0 {
		s.scrolls += n
		copy(part, part[n:])
		clear(part[len(part)-n:])
	} else {
		copy(part[-n:], part)
		clear(part[:-n])
	}
}

// fill makes sure that the screen has a row at the given height.
func (s *screen) fill(line int) {
	for len(s.rows) < s.height && len(s.rows) <= line {
		s.rows = append(s.rows, screenRow{})
	}
}

// moveTo puts the cursor on a line and column of the screen, both counted from zero.
func (s *screen) moveTo(line, col int) {
	line = min(max(line, 0), s.height-1)
	s.fill(line)
	s.row, s.col, s.wrapNext = min(s.origin()+line, len(s.rows)-1), min(max(col, 0), s.cols-1), false
}

func (s *screen) control(c byte) {
	switch c {
	case 0x07:
		s.bells++
		return
	case '\r':
		s.changes()
		s.col = 0
		if s.over &= marksOff; s.over == 0 {
			s.over = returnLast
		}
	case '\n', '\v', '\f':
		if s.beforeNewRow != nil && !s.fullScreen && s.row == s.lineEnd() {
			s.beforeNewRow()
		}
		marked := s.marked()
		s.down()
		if marked && s.filled { // zsh goes on in this way if the next row begins with a space
			s.rows[s.row].wrapped, s.rows[s.row].width = true, s.cols
		}
		s.filled = false
		if s.over == returnLast && !marked {
			s.over = enterLast
		}
	case '\b':
		s.col, s.filled = max(0, s.col-1), false
	case '\t':
		s.col = min(s.col+8-s.col%8, s.cols-1)
	default:
		return
	}
	s.wrapNext = false
}

func (s *screen) changes() {
	if s.beforeChange != nil && !s.fullScreen {
		s.beforeChange()
	}
}

func (s *screen) escape(data []byte) int {
	if len(data) < 2 {
		return 0
	}
	switch data[1] {
	case '[':
		end := bytes.IndexFunc(data[2:], func(r rune) bool { return r < 0x20 || r > 0x3f })
		if end < 0 {
			return incomplete(data, 128)
		}
		if final := data[2+end]; final >= 0x40 && final <= 0x7e {
			s.csi(string(data[2:2+end]), final)
			return 3 + end
		}
		return 2 + end // interrupted by a control character, which still counts
	case ']', 'P', '^', '_', 'X', 'k': // a title, a color query, and other text that is not shown
		for i := 2; i < len(data); i++ {
			switch {
			case data[i] == 0x07:
				return i + 1
			case data[i] == 0x1b && i+1 < len(data):
				if data[i+1] == '\\' {
					return i + 2
				}
				return i
			case data[i] == 0x18 || data[i] == 0x1a:
				return i + 1
			}
		}
		return incomplete(data, 8<<10)
	case '(', ')', '*', '+', '#', '%', ' ':
		if len(data) < 3 {
			return 0
		}
		return 3
	case '7':
		s.savedRow, s.savedCol = s.row-s.origin(), s.col
	case '8':
		s.moveTo(s.savedRow, s.savedCol)
	case 'M':
		if s.row-s.origin() == s.top {
			s.scroll(s.top, -1)
		} else if s.row > s.origin() {
			s.row--
		}
		s.wrapNext = false
	case 'D', 'E':
		s.down()
		if data[1] == 'E' {
			s.col = 0
		}
		s.wrapNext = false
	case 'c':
		s.moveTo(0, 0)
		s.eraseBelow()
	}
	return 2
}

// incomplete waits for the rest of a sequence, unless it is already longer than any real one.
func incomplete(data []byte, limit int) int {
	if len(data) > limit {
		return len(data)
	}
	return 0
}

func (s *screen) csi(params string, final byte) {
	if strings.HasPrefix(params, "?") {
		if final == 'h' || final == 'l' {
			for _, mode := range strings.Split(params[1:], ";") {
				if mode == "1049" || mode == "1047" || mode == "47" {
					s.useFullScreen(final == 'h')
				}
				if mode == "1000" || mode == "1002" || mode == "1003" {
					s.mouse = final == 'h'
				}
				if mode == "2004" {
					if s.pastes = final == 'h'; s.pastes {
						s.markRow = s.cursorRow()
					} else {
						s.readRow, s.over = s.cursorRow(), marksOff
					}
					if s.marks = s.pastes; !s.marks && s.stopsReading != nil {
						s.stopsReading()
					}
					s.pasteModes++
				}
			}
		}
		return
	}
	if strings.HasPrefix(params, ">") || strings.HasPrefix(params, "<") || strings.HasPrefix(params, "=") {
		return // keyboard modes and questions to the terminal, which reuse the letters below
	}
	first, second, _ := strings.Cut(params, ";")
	number := func(text string) int {
		n, _ := strconv.Atoi(text)
		return min(max(n, 0), 1000)
	}
	given := number(first)
	n := max(given, 1)
	line := s.row - s.origin()
	s.filled = s.filled && final == 'm'
	if strings.IndexByte("ABEFGHJKLMPSTX`adefr", final) >= 0 {
		s.changes()
	}
	switch final {
	case 'A', 'F':
		s.moveTo(line-n, s.col)
	case 'B', 'e', 'E':
		s.moveTo(line+n, s.col)
	case 'C', 'a':
		s.col = min(s.col+n, s.cols-1)
	case 'D':
		s.col = max(s.col-n, 0)
	case 'G', '`':
		s.col = min(n, s.cols) - 1
	case 'd':
		s.moveTo(n-1, s.col)
	case 'H', 'f':
		s.moveTo(n-1, max(number(second), 1)-1)
	case 'J':
		switch given {
		case 0:
			s.eraseBelow()
		case 1:
			s.erase(0, s.col+1)
			clear(s.rows[s.origin():s.row])
		default:
			clear(s.rows[s.origin():])
			s.clears++
		}
	case 'K':
		switch given {
		case 0:
			s.erase(s.col, s.cols)
		case 1:
			s.erase(0, s.col+1)
		default:
			s.erase(0, s.cols)
		}
	case 'L':
		s.scroll(line, -n)
	case 'M':
		s.scroll(line, n)
	case 'S':
		s.scroll(s.top, n)
	case 'T':
		s.scroll(s.top, -n)
	case 'X':
		s.erase(s.col, s.col+n)
	case 'P':
		cells := s.cells(s.col)
		s.rows[s.row].cells = append(cells[:s.col], cells[min(s.col+n, len(cells)):]...)
	case '@':
		s.insertCells(n)
	case 'm':
		s.style(params)
		return
	case 'h', 'l':
		if given == 4 {
			s.insert = final == 'h'
		}
		return
	case 'r':
		s.top, s.bottom = n-1, s.height-1
		if last := number(second); last > 0 {
			s.bottom = min(last, s.height) - 1
		}
		if s.top >= s.bottom {
			s.top, s.bottom = 0, s.height-1
		}
		s.moveTo(0, 0)
	case 's':
		s.savedRow, s.savedCol = line, s.col
		return
	case 'u':
		s.moveTo(s.savedRow, s.savedCol)
	default:
		return // colours and settings do not move anything
	}
	if final == 'E' || final == 'F' {
		s.col = 0
	}
	s.wrapNext = false
}

// style follows the colour of the text, and whether it is faint: dim, or in one of the greys that shells use for
// suggestions.
func (s *screen) style(params string) {
	codes := strings.FieldsFunc(params, func(r rune) bool { return r == ';' || r == ':' })
	if len(codes) == 0 {
		s.dim, s.grey, s.colour = false, false, 0
	}
	colour := func(n int) rune { return rune(1+n%255) << 21 }
	number := func(i int) int {
		if i >= len(codes) {
			return 0
		}
		n, _ := strconv.Atoi(codes[i])
		return n
	}
	for i := 0; i < len(codes); i++ {
		switch n := number(i); {
		case n == 0:
			s.dim, s.grey, s.colour = false, false, 0
		case n == 2:
			s.dim = true
		case n == 7:
			s.reverse++
		case n == 22:
			s.dim = false
		case n == 90:
			s.grey, s.colour = true, colour(n)
		case n == 39:
			s.grey, s.colour = false, 0
		case n >= 30 && n <= 37, n > 90 && n <= 97:
			s.grey, s.colour = false, colour(n)
		case (n == 38 || n == 48) && number(i+1) == 5:
			if n == 38 {
				s.colour = colour(number(i + 2))
				s.grey = number(i+2) == 8 || number(i+2) >= 232 && number(i+2) <= 250
			}
			i += 2
		case (n == 38 || n == 48) && number(i+1) == 2:
			if n == 38 {
				low, high := min(number(i+2), number(i+3), number(i+4)), max(number(i+2), number(i+3), number(i+4))
				s.colour = colour(number(i+2)*31 + number(i+3)*17 + number(i+4)*7)
				s.grey = high-low <= 24 && high <= 176
			}
			i += 4
		}
	}
}

func (s *screen) useFullScreen(on bool) {
	if on == s.fullScreen {
		return
	}
	s.changes()
	s.fullScreen, s.insert, s.wrapNext = on, false, false
	s.top, s.bottom = 0, s.height-1
	if on {
		s.mainRows, s.mainRow, s.mainCol = s.rows, s.row, s.col
		s.first += len(s.rows)
		s.rows, s.row, s.col = make([]screenRow, s.height), 0, 0
		return
	}
	s.first += len(s.rows)
	s.rows, s.row, s.col = s.mainRows, s.mainRow, min(s.mainCol, s.cols-1)
	s.mainRows = nil
	s.row = max(s.row, s.origin())
}

// lineOver says what came since the last character. A shell that marks where it reads a line also says when it has stopped. Without
// marks, Enter gives a return and a new line. When bash only moves the cursor down in a line, it sends another return after them.
type lineOver int

const (
	returnLast lineOver = 1 << iota
	enterLast
	marksOff // the shell has said that it no longer reads the line
)

// endOldLine is called before text goes to the cursor's row. A shell clears the rows that a longer line had needed, as when someone
// goes back in the history, and later the output of a shorter one starts there. That is not a part of the command. Only a full
// row can go on in the next one.
func (s *screen) endOldLine() {
	above, width := s.rows[s.row-1].cells, s.rows[s.row].width
	isFull := len(above) >= width && width > 0 && above[width-1] != 0
	if !isEmpty(s.rows[s.row]) || isFull && s.over&(enterLast|marksOff) == 0 {
		return
	}
	for row := s.row; row < len(s.rows) && s.rows[row].wrapped && isEmpty(s.rows[row]); row++ {
		s.rows[row].wrapped = false
	}
	if s.beforeNewRow != nil {
		row, col := s.row, s.col
		s.row, s.col = row-1, min(len(above), s.cols-1)
		s.beforeNewRow()
		s.row, s.col = row, col
	}
}

func (s *screen) eraseBelow() {
	if row := &s.rows[s.row]; s.col == 0 && row.wrapped && isEmpty(*row) {
		row.wrapped = false // zsh fills a row with spaces to get to a new one for its prompt
	}
	s.erase(s.col, s.cols)
	clear(s.rows[s.row+1:])
}

// erase blanks part of the cursor's row.
func (s *screen) erase(from, to int) {
	row := &s.rows[s.row]
	if to >= len(row.cells) {
		row.cells = row.cells[:min(from, len(row.cells))]
	} else if from < to {
		clear(row.cells[from:to])
	}
}

// emojiCells lists the older symbols that terminals show as emoji, two cells wide.
var emojiCells = []rune("⌚⌛⏩⏪⏫⏬⏰⏳◽◾☔☕♈♉♊♋♌♍♎♏♐♑♒♓♿⚓⚡⚪⚫⚽⚾⛄⛅⛎⛔⛪⛲⛳⛵⛺⛽✅✊✋✨❌❎❓❔❕❗➕➖➗➰➿⬛⬜⭐⭕")

// runeCells returns how many columns a character takes up.
func runeCells(r rune) int {
	switch {
	case r < 0x80:
		return 1
	case r >= 0x0300 && r <= 0x036f, r >= 0x200b && r <= 0x200f, r >= 0xfe00 && r <= 0xfe0f, r < 0xa0:
		return 0
	case r >= 0x1100 && r <= 0x115f, r >= 0x2e80 && r <= 0xa4cf, r >= 0xac00 && r <= 0xd7a3, r >= 0xf900 && r <= 0xfaff,
		r >= 0xfe30 && r <= 0xfe6f, r >= 0xff00 && r <= 0xff60, r >= 0xffe0 && r <= 0xffe6, r >= 0x1f300 && r <= 0x1faff, r >= 0x20000 && r <= 0x3fffd,
		r >= 0x231a && r <= 0x2b55 && slices.Contains(emojiCells, r):
		return 2
	}
	return 1
}
