package sshproxy

import (
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// ExtractedCommand represents one interactive command submitted by an operator.
type ExtractedCommand struct {
	Command  string
	Redacted bool

	// also holds other readings of the same line. The rules check them, but they are never logged, because
	// they can hold a password.
	also []string
	// hints are readings that are probably wrong, such as text that was typed and then changed in a way that only
	// the shell knows. A rule that matches one raises an alert, but does not end the session.
	hints []string
	// prompt is what was to the left of the line, if that is known.
	prompt string
	// indent is the space at the start of the line, which the other fields can lack. It matters if the line goes on with the one before.
	indent string
	// follows is set for a line that the same shell got in one piece with the line before.
	follows bool
	// unread is set if neither the keys nor the screen say what the line was.
	unread bool
	// checkOnly is set for a key that might run the line. The rules apply, but it is not logged yet.
	checkOnly bool
	// continues is set for a line of pasted text, because the next line can be a part of the same command.
	continues bool
	// ran is set for a line that the shell has already run. It is too late to block it, so a rule only raises an alert.
	ran bool
	// early is set for a line that was typed before the host showed what it is for. The rules apply at once, but it is
	// logged only when fate says that it did not answer a question for a secret. It is the number of that line.
	early int
	// checked is set for a line that the rules have seen before. It is only logged.
	checked bool
	// exposed is set for a secret that was visible on the screen, or that was typed where a shell reads commands.
	exposed bool
	// onlyIfFlagged is set for something that is not known to be a command. It is logged only if a rule matches it.
	onlyIfFlagged bool
}

const (
	hiddenInput    = "[REDACTED: typed without being shown on the screen]"
	redactedInput  = "[REDACTED: sensitive prompt input]"
	unclearInput   = "[REDACTED: may be the answer to a question]"
	unreadInput    = "[could not be read from the screen]"
	mismatchedNote = " [differs from the keys typed]"
	confirmedNote  = " [this is what ran, as the screen showed after Enter]"
	mayHaveRunNote = " [may have run]"
	goesOnNote     = " [may go on to the right]"

	maxOSCSequenceRunes = 256
	maxCSIParamRunes    = 32

	// A longer line is logged in parts. Each part starts with the end of the one before it, so that a rule
	// still sees a command that crosses the boundary.
	maxLineRunes  = 8192
	maxPasteRunes = 64 << 10 // a shell shows pasted text only once it has all of it
	lineOverlap   = 2048
)

// CommandParser works out which commands an operator runs in a terminal. It has two sources. The keys say what
// was typed, but not what Up or Tab did. The screen says what the shell shows, but not what is hidden, and it also
// shows things that nobody typed, such as a file in an editor. So a line is logged only if the screen shows it at
// the cursor, in the place where typing began.
type CommandParser struct {
	mu     sync.Mutex
	screen *screen
	line   lineEditor

	started     bool       // something has been typed since the last line was entered
	tentative   bool       // it may only be an answer that the terminal sends by itself
	prompt      screenPos  // where typing started
	lastPrompt  string     // the last prompt that was not blank
	prompts     promptBook // the prompts of the shells in this session
	panes       bool       // the program that fills the screen runs shells in it, as tmux does
	reported    bool       // the log already says that lines in this program cannot be read
	abandonedAt int        // which row the cursor was on when Ctrl-C was pressed, or Ctrl-D on an empty line; otherwise -1
	sensitive   bool       // the host seems to be asking for a password

	mayHaveRun  *pendingLine // a line that a key such as Escape-a may have run
	lineStarted time.Time
	lastKeys    time.Time
	unsent      bool // the host has not been sent the latest keys yet
	lastEnter   time.Time
	lastOutput  time.Time
	replyAt     time.Time       // when the host first wrote something after the latest keys
	entered     enteredLine     // the last line that was entered
	unconfirmed *enteredCommand // set until the shell has gone to the next row
	reaction    time.Duration   // how long the host has recently taken to show a key

	partial    []byte // an unfinished character
	state      keyState
	escapeAt   time.Time
	csiParams  []rune
	oscRunes   int
	paste      bool               // the terminal says that the keys are pasted
	collects   bool               // the shell collects pasted text, and runs it at the next Enter
	pasted     int                // where the line being pasted starts
	pasteMode  int                // which time the shell asked for that
	wasShown   bool               // the screen has shown what was typed on this line
	waiting    []ExtractedCommand // found while the host was writing, and returned with the next key
	literal    bool               // Ctrl-V was pressed, so the next key is only text
	ctrlD      bool               // the last key was Ctrl-D at the end of the line
	ctrlX      bool               // the last key was Ctrl-X
	escaped    bool               // Escape was pressed on its own on this line, as for the commands of vi
	recalls    bool               // since then, a key may have put another command on the line
	idleRow    int                // the row where a shell has waited at its empty prompt, and nobody typed. What comes there now is not its own
	noEditorAt string             // the prompt of a shell that has shown that it has no line editor, as a key
	noEditor   bool               // it has shown that with the keys that are being sent now
	forgotten  string             // typed since the last Enter, but taken by another program as far as anyone can tell
	echoedText bool               // the terminal has shown the forgotten text, so a shell without a line editor may run it
	blanks     int                // how often Enter was pressed on its own since the shell last waited, before its prompt came
	lastLine   string             // the line that it waited for then
	inProgram  string             // typed in a program that fills the screen, since it last answered
	early      []earlyLine        // lines that were entered before the host showed what they are for
	lineBreaks int                // how often Enter was pressed without a line break from the host yet
	lastEarly  int                // the id of the last one
	breaks     int                // how many line breaks the host has written
	promptIdle bool               // a shell shows its prompt and nothing after it
	statement  bool               // the last line was a part of a statement in SQL*Plus
	mixed      mixedText
}

type keyState int

const (
	keyPlain keyState = iota
	keyEscape
	keyCSI
	keySS3
	keyOSC
	keyOSCEscape
	keyMouse
)

// earlyLine is a line that was entered where no shell was known to be reading one. It can be a command, or the answer to
// a question that has not been shown yet, such as one for a password. No list of questions is ever complete. So the log
// gets such a line only once a shell has shown it again after its prompt, and otherwise leaves it out with an alert.
type earlyLine struct {
	id       int
	text     string
	letters  []rune // the same without spaces
	mentions bool   // it contains something like a question for a secret
	at       string // what was to the left of it
	label    bool   // that was a question, such as "Region [None]:"

	// Where the terminal has shown what was typed does not count as a shell that shows the line.
	echoes       int // how many line breaks belong to what was typed up to here
	row          int
	clears       int // how often the screen had been cleared by then
	scrolls      int
	pasteModes   int
	shownAt      string // a shell may have shown the line after this, but nobody has used that as a prompt yet
	shownByShell bool

	asked   bool // the host has asked for a secret since
	decided bool
	leftOut leftOut
	logged  bool // the log has left it out already. A shell can still show that it was a command.
	done    bool // and has another entry for it now
}

// leftOut says why the log leaves out a line.
type leftOut int

const (
	notLeftOut  leftOut = iota
	unclear             // it can be a command or an answer
	mayBeSecret         // the host asked for a secret after it
)

const (
	// earlyTimeout is how long an alert about such a line may wait.
	earlyTimeout = 2 * time.Second
	// promptQuiet is how long a shell shows its prompt and nothing else before it is clear that it has read everything
	// that was typed for it.
	promptQuiet = time.Second
	// idleAtPrompt is how long a shell shows nothing after its prompt before it is clear that it has not filled in the line.
	idleAtPrompt = 100 * time.Millisecond
	// maxEarly limits how many such lines wait, as when someone pastes a file into a program.
	maxEarly = 2000
)

var (
	// visibleQuestion matches what is to the left of an answer that someone can see the question for. Other text, such as
	// "Connecting... ", does not ask for anything.
	visibleQuestion = regexp.MustCompile(`(?i)[:?]\s*([\[(][^\])]*[\])]\s*)?$|[\[(]\s*(y|yes|n|no)\b[^\])]*[\])]\s*$`)
	nameQuestion    = regexp.MustCompile(`(?i)\b(user ?name( for '[^']*')?|user|login( as)?|e-?mail( address)?|account|name)(\s*[\[(][^\])]*[\])])*\s*:\s*$|^enter (the )?file in which to save the key[^:]*:\s*$`)
	// nextLine matches the prompt of SQL*Plus for the next line of a statement.
	nextLine = regexp.MustCompile(`^ {0,2}\d{1,3}  $`)
	yesOrNo  = regexp.MustCompile(`(?i)[\[(]\s*y(es)?\s*/\s*no?\s*[\])]\s*[?:]?\s*$`)
	// keyQuestion matches a question that a single key can answer, such as "[y/N]", "(a/b/c)" or "[1-3]". A label such as "Checking the disk: "
	// asks for nothing, and neither does "[web-01]: ", "[2026-12-28] ", "(dry-run) " or "[1/3] ".
	keyQuestion = regexp.MustCompile(`\?\s*([\[(][^\])]*[\])]\s*)?$|[\[(]\s*([A-Za-z?]+(\s*/\s*[A-Za-z?]+)+|\d(\s*/\s*\d){2,}|\d\s*-\s*\d{1,2}|[A-Za-z]\s*-\s*[A-Za-z])\s*[\])]\s*:?\s*$`)
	shortAnswer = regexp.MustCompile(`^(?i)(y|yes|n|no|\d{1,2})$`)
	// earlyAnswer matches what answers one or more questions, such as "yy" or a code of six digits.
	earlyAnswer = regexp.MustCompile(`^(?i)([yn]{1,3}|yes|no|\d{1,8})$`)
)

// harmless reports whether a line is the answer to a question that has nothing to do with a secret.
func harmless(at, line string) bool {
	return visibleQuestion.MatchString(at) && !progress.MatchString(at) && (nameQuestion.MatchString(at) || shortAnswer.MatchString(line))
}

func (p *CommandParser) newEarlyLine(text, at string) earlyLine {
	s := p.screen
	return earlyLine{id: p.lastEarly, text: text, letters: []rune(squeeze(text)), mentions: secretQuestion.MatchString(text), at: at,
		label: visibleQuestion.MatchString(at) && !progress.MatchString(at), echoes: p.lineBreaks, row: s.cursorRow(), clears: s.clears, scrolls: s.scrolls, pasteModes: s.pasteModes}
}

// ranInShell reports whether a shell has taken a line: it has shown the line, or the line was typed at its prompt.
func (p *CommandParser) ranInShell(e *earlyLine) bool {
	if e.shownByShell || p.prompts.knows(e.at) {
		return true
	}
	// Someone has used that prompt since, or the cursor is at another like it now.
	return e.shownAt != "" && (p.prompts.knows(e.shownAt) || !p.screen.fullScreen && promptKey(p.screen.cursor().before) == promptKey(e.shownAt))
}

// decide says what the log does with a line. If it has left the line out by now, but a shell has run it after all, the
// line gets another entry.
func (p *CommandParser) decide(e *earlyLine) {
	ran := p.ranInShell(e)
	if e.logged && ran {
		p.waiting = append(p.waiting, ExtractedCommand{Command: e.text + confirmedNote, ran: true, checked: true})
		e.logged, e.done = false, true
	}
	if e.decided && !ran {
		return
	}
	switch e.decided = true; {
	case ran:
		e.leftOut = notLeftOut
	case e.asked:
		e.leftOut = mayBeSecret
	case e.label:
		e.leftOut = notLeftOut // the answer to a question that anyone could see
	default:
		e.leftOut = unclear
	}
}

// watchEarly looks at the cursor's line for what the early lines were for. It runs before the host leaves or changes
// that line, and after each piece of output, so nothing that the host shows is missed, even if it is wiped at once.
//
// Terminals pass on what was typed in order. So when a shell shows a line again after its prompt, that line is a
// command, and the ones before it went to other programs.
func (p *CommandParser) watchEarly(finished bool) {
	answered := finished && p.lineBreaks > 0 // someone has pressed Enter, and this is the line break for it
	if answered {
		p.lineBreaks--
	}
	p.promptIdle = false
	s := p.screen
	if finished && p.blanks > 0 && !s.fullScreen {
		p.findFilledIn()
	}
	if len(p.early) == 0 || s.fullScreen {
		return
	}
	var open []*earlyLine
	for i := range p.early {
		e := &p.early[i]
		if finished && e.echoes > 0 {
			e.echoes--
			continue
		}
		if !e.decided || e.logged {
			open = append(open, e)
		}
	}
	if len(open) == 0 {
		return
	}
	text := s.span(s.lineStart(), 0, s.lineEnd(), -1) + " "
	ask := func(text string) {
		if p.asksForSecret(text, open) {
			for _, e := range open {
				e.asked = true
			}
		}
	}
	before, rest, atPrompt := p.splitAtPrompt(text)
	if finished {
		if i := p.shownAgain(open, text, rest, atPrompt); i >= 0 {
			for _, e := range open[:i] {
				p.decide(e)
			}
			for _, e := range open[i+1:] {
				e.asked = false // that question came before this prompt
			}
			open[i].shownByShell = true
			p.noEditorAt = "" // it draws the line itself
			p.decide(open[i])
			return
		}
	}
	if !atPrompt {
		if finished && !answered && p.asksForSecret(text, open) {
			for _, e := range open { // it has its answer, but nobody has typed one since, so an early line was the answer
				p.prompts.distrust(e.at)
			}
		}
		ask(text)
		// A shell says in this way that it reads a line, whatever its prompt is. Or this is a prompt that has come back.
		p.promptIdle = p.shellReads(s.cursor().before) || slices.ContainsFunc(open, func(e *earlyLine) bool {
			return e.shownAt != "" && promptKey(e.shownAt) == promptKey(s.cursor().before)
		})
		return
	}
	ask(before)
	shown := squeeze(rest)
	if shown == "" {
		p.promptIdle = !finished
		return
	}
	if !finished && slices.ContainsFunc(open, func(e *earlyLine) bool {
		return strings.HasPrefix(string(e.letters), shown) || strings.HasPrefix(shown, string(e.letters))
	}) {
		return // the shell is still drawing it
	}
	ask(rest)
	if !finished || strings.TrimSpace(before) != "" {
		return
	}
	// Either the shell had put more on the line by itself, and ran all of it, or this is output that starts like the prompt.
	ran := ExtractedCommand{Command: strings.TrimSpace(rest), also: []string{rest}, prompt: p.prompts.last, ran: true}
	if e := open[0]; !e.asked && strings.HasSuffix(shown, string(e.letters)) && hasName(p.prompts.last) {
		ran.Command += confirmedNote
		e.shownByShell = true
		p.noEditorAt = ""
		p.decide(e)
	} else {
		ran = ExtractedCommand{Command: unreadInput, hints: []string{rest}, unread: true, onlyIfFlagged: true}
	}
	p.waiting = append(p.waiting, ran)
}

// findFilledIn looks for a line that a shell had put after its prompt by itself, as with "print -z" in zsh, and that ran because someone
// had pressed Enter before the prompt came. Nobody typed it, so nothing else would tell the log about it.
func (p *CommandParser) findFilledIn() {
	s := p.screen
	before, rest, atPrompt := p.splitAtPrompt(s.span(s.lineStart(), 0, s.lineEnd(), -1) + " ")
	if rest = strings.TrimSpace(rest); !atPrompt || strings.TrimSpace(before) != "" || rest != "" && squeeze(rest) == squeeze(p.lastLine) {
		return // it is output, or the line before, which the host shows only now
	}
	p.blanks--
	if rest == "" || p.unconfirmed != nil || slices.ContainsFunc(p.early, func(e earlyLine) bool { return !e.decided || e.logged }) {
		return // it was only Enter, or something else looks after it
	}
	// A program can have shown the prompt too, and even the marks of a shell, as with the file that script(1) writes.
	p.waiting = append(p.waiting, ExtractedCommand{Command: unclearInput, Redacted: true, hints: []string{rest}, prompt: p.prompts.last, ran: true, exposed: true})
}

// shownAgain returns which of the open lines a shell has shown after its prompt on a finished line, or -1. If nobody has
// used that prompt yet, it is only noted, because the output of a program can look the same.
func (p *CommandParser) shownAgain(open []*earlyLine, text, rest string, atPrompt bool) int {
	s, found, foundAt := p.screen, -1, -1
	at := ""
	asked := p.questionAbove() // then a program reads the line, even if it uses the same marks or the same prompt as a shell
	nameless := !hasName(text[:len(text)-len(rest)])
	for i, e := range open {
		if e.row == s.first+s.lineEnd() && e.clears == s.clears && e.scrolls == s.scrolls {
			continue // this is where it was typed
		}
		if atPrompt && !(asked && nameless) && (found < 0 || len(e.letters) > len(open[found].letters)) {
			after, ok := afterLine(rest, e.letters)
			next, _ := utf8.DecodeRuneInString(after)
			// If the line fills its last row, the output starts right after it.
			if ok && (after == "" || unicode.IsSpace(next) || utf8.RuneCountInString(strings.TrimSuffix(text, after))%s.cols == 0) {
				found = i
				continue
			}
		}
		left, ok := cutLine(text, e.letters)
		if prompt := strings.TrimRight(left, " "); len(prompt) < len(left)-1 {
			left = prompt + " " // the line itself is indented
		}
		switch {
		case !ok:
		case strings.TrimSpace(left) == "":
			// With an empty prompt, only the marks tell that a shell has read it. It must have begun to read since.
			if !asked && p.prompts.provesShell(left) && e.pasteModes != s.pasteModes && (s.reads() || s.readRow == s.cursorRow()) && found < 0 {
				found = i
			}
		case looksLikePrompt(left) && hasName(left) && !asksSecret(left) && (foundAt < 0 || len(e.letters) > len(open[foundAt].letters)):
			foundAt, at = i, left
		}
	}
	if found < 0 && foundAt >= 0 {
		// Two lines after the same prompt are proof. A shell can end before anyone has used it in another way.
		e := open[foundAt]
		e.shownAt = at
		for i := range p.early {
			if other := &p.early[i]; other.id != e.id && other.shownAt != "" && promptKey(other.shownAt) == promptKey(at) {
				p.prompts.learn(at, e.text)
				return foundAt
			}
		}
	}
	return found
}

// afterLine returns what follows a line at the start of some text, whatever the spaces in it.
func afterLine(text string, want []rune) (after string, ok bool) {
	for i, r := range text {
		if len(want) == 0 {
			return text[i:], true
		}
		if squeeze(string(r)) == "" {
			continue
		}
		if r != want[0] {
			return "", false
		}
		want = want[1:]
	}
	return "", len(want) == 0
}

// cutLine returns what is to the left of a line at the end of some text, whatever the spaces in it.
func cutLine(text string, want []rune) (left string, ok bool) {
	have := []rune(text)
	for len(want) > 0 {
		if len(have) == 0 {
			return "", false
		}
		r := have[len(have)-1]
		have = have[:len(have)-1]
		if squeeze(string(r)) == "" {
			continue
		}
		if r != want[len(want)-1] {
			return "", false
		}
		want = want[:len(want)-1]
	}
	return string(have), true
}

// settleEarly decides about the early lines if a shell waits at its prompt, because it has then read all of them.
func (p *CommandParser) settleEarly() {
	if p.promptIdle && time.Since(p.lastOutput) >= promptQuiet+4*p.reaction {
		p.settleAll()
	}
}

func (p *CommandParser) settleAll() {
	for i := range p.early {
		p.decide(&p.early[i])
	}
}

// splitAtPrompt finds the prompt of a shell in a line.
func (p *CommandParser) splitAtPrompt(text string) (before, rest string, ok bool) {
	if last := p.prompts.last; strings.TrimSpace(last) != "" {
		if at := strings.Index(text, last); at >= 0 {
			return text[:at], text[at+len(last):], true
		}
	}
	if _, rest, ok = p.prompts.split(text); ok {
		return "", rest, true
	}
	return "", "", p.prompts.knows(text) || p.prompts.knows(strings.TrimSuffix(text, " "))
}

// asksForSecret reports whether the host may be asking for a secret in some text. What people typed does not count.
func (p *CommandParser) asksForSecret(text string, open []*earlyLine) bool {
	if !asksSecret(text) {
		return false
	}
	typed := []string{}
	if line := p.line.String(); secretQuestion.MatchString(line) {
		typed = append(typed, line)
	}
	for _, e := range open {
		if e.mentions {
			typed = append(typed, e.text)
		}
	}
	for _, line := range typed {
		if part := squeeze(text); part != "" && strings.HasPrefix(squeeze(line), part) {
			return false // it is being drawn
		}
		text = strings.ReplaceAll(text, line, "")
	}
	return asksSecret(text)
}

// fate says whether the log leaves out an early line, once that is clear. If its alert cannot wait any longer, or if the
// session ends, it says what is known so far.
func (p *CommandParser) fate(id int, alert, last bool) (why leftOut, decided bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.settleEarly()
	i, ok := slices.BinarySearchFunc(p.early, id, func(e earlyLine, id int) int { return e.id - id })
	if !ok {
		return unclear, true
	}
	e := &p.early[i]
	if !e.decided && !alert && !last {
		return notLeftOut, false
	}
	wasDecided := e.decided
	if p.decide(e); e.leftOut == notLeftOut && !p.ranInShell(e) && (alert && !last || last && !wasDecided && !p.promptIdle) {
		e.leftOut = unclear // the question for a secret can still come, or could have
	}
	if why = e.leftOut; why == notLeftOut {
		p.early = slices.Delete(p.early, i, i+1)
	} else {
		e.logged = true
	}
	return why, true
}

// news returns what the parser has found out since the last key, such as a line that ran differently from what the
// screen had shown, and whether there is anything new.
func (p *CommandParser) news() (commands []ExtractedCommand, any bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	commands, p.waiting = p.waiting, nil
	return commands, len(commands) > 0 || slices.ContainsFunc(p.early, func(e earlyLine) bool { return e.decided && !e.logged && !e.done })
}

// pendingLine is a line that a key may have run, until the shell shows whether it did.
type pendingLine struct {
	ExtractedCommand
	entered enteredLine // where that was
	at      time.Time   // when
	line    int         // the number of that line on the screen
	last    int         // the last row of it
	text    string      // what the screen showed
	keeps   bool        // if it ran, the shell also keeps the line for the next command
	edits   bool        // it is opened in an editor instead
	stayed  bool        // the shell has answered since, but still reads the same line
	reads   bool        // the shell had said that it reads a line
	modes   int         // how often it had said so, or the opposite, by then
	length  int         // how much had been typed on the line, or -1
	keys    int         // and with how many keys
	breaks  int         // how many line breaks the host had written
	reverse int         // how often it had asked for reverse video
}

// enteredLine is what the screen showed when a line was entered. It tells whether the shell has moved on since.
type enteredLine struct {
	row, scrolls int
	text         string
	atShell      bool
	noEditor     bool // that shell has no line editor, as far as it has shown
	fillsNext    bool // the shell may show another command after its next prompt
	command      string
}

// NewCommandParser constructs a new interactive SSH command parser.
func NewCommandParser() *CommandParser {
	p := &CommandParser{screen: newScreen(), abandonedAt: -1, idleRow: -1}
	p.line.reset()
	p.screen.beforeNewRow = func() {
		p.breaks++
		p.watchEarly(true)
		if !p.isStillDrawn() {
			p.confirm()
		}
	}
	p.screen.stopsReading = func() {
		s := p.screen
		if p.unconfirmed != nil && s.col == 0 && s.row > 0 && s.cursorRow() > p.unconfirmed.prompt.row && isEmpty(s.rows[s.row]) {
			// Bash has gone to the next row already. Look at the line as it was when the cursor left it.
			row := s.row
			s.row, s.col = row-1, len(s.rows[row-1].cells)
			defer func() { s.row, s.col = row, 0 }()
			p.confirm()
			return
		}
		was, older := p.unconfirmed, len(p.waiting)
		p.confirm()
		if was != nil && len(p.waiting) == older && p.unconfirmed == nil {
			was.again = true
			p.unconfirmed = was // fish 4 writes out an abbreviation only now, before it goes to the next row
		}
	}
	p.screen.beforeChange = func() { p.watchEarly(false) }
	return p
}

// secretWords are what a question for a secret contains. The longer words also count right after other text, because
// someone may have begun to type before the question came.
const secretWords = `(` +
	// The words for a password in the languages of common software. A word boundary works only for Latin letters.
	`пароль|密码|密碼|口令|パスワード|暗証番号|비밀번호|` +
	`(passwort|kennwort|mot de passe|contrase[nñ]a|\bsenha|palavra-passe|wachtwoord|\bparola|\bhas[lł]o|\bheslo|jelsz[oó]|l[oö]senord|passord|adgangskode|salasana|[sş]ifre|` +
	`password|pass[ -]?phrase|passcode|passwd|token|secret|credentials?|connection[ _]string|(database|sas)[ _]url|community( string)?|(access|api|secret|private|encryption|master|auth|storage|account)_(access_)?key|` +
	`\b(pin|otp|(unseal|access|api|secret|private|wpa|sas|license|tacacs\+?|pre-?shared|encryption|recovery|master|auth|signing|storage|account|shared) key|(mfa|verification|one-time|authentication|authori[sz]ation|security|recovery|backup) code))\b)`

// sensitivePrompt finds a question for a secret at the end of a line. Before ">" there may be only a few words, because the prompt of
// a shell can have such a name in it too.
var sensitivePrompt = regexp.MustCompile(`(?i)(` + secretWords + `.*[:：]|(^|[\s_])(` + secretWords + `|pass|key)(\s[\p{L}\d()/ ]{1,30})?\s?>)$`)

// secretName finds the name of a secret in any text.
var secretName = regexp.MustCompile(`(?i)` + secretWords)

// secretQuestion finds the same in the middle of a line, where the host has gone on after the answer.
var secretQuestion = regexp.MustCompile(`(?i)` + secretWords + `[^:：>?？]*[:：>?？]`)

// hostPrompt matches the usual prompt of Debian and Ubuntu. The name of a host such as "credentials-api-1" asks for nothing.
var hostPrompt = regexp.MustCompile(`^[\w.-]+@[\w.-]+:[~/]\S* ?[$#]\s*$`)

// asksSecret reports whether some text has a question for a secret in it.
func asksSecret(text string) bool {
	return secretQuestion.MatchString(text) && !hostPrompt.MatchString(text)
}

func isSensitivePromptLine(line string) bool {
	return len(line) < 512 && sensitivePrompt.MatchString(strings.TrimSpace(line))
}

// Resize tells the parser how large the terminal is, because long commands wrap.
func (p *CommandParser) Resize(cols, rows int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.screen.resize(cols, rows)
}

// ObserveOutput follows what the host shows.
func (p *CommandParser) ObserveOutput(data []byte) {
	if len(data) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.lastKeys.After(p.lastOutput) && p.lastKeys.After(p.lastEnter) { // the first answer to some keys
		p.reaction = max(p.reaction*3/4, min(now.Sub(p.lastKeys), 2*time.Second))
	}
	p.noteSteady(now)
	if p.replyAt.IsZero() {
		p.replyAt = now
	}
	if !p.started && !p.screen.fullScreen && now.Sub(p.lastOutput) >= idleAtPrompt && p.prompts.knows(p.screen.cursor().before) {
		p.idleRow = p.screen.cursorRow()
	}
	wasFullScreen, wasAtShell := p.screen.fullScreen, p.started && p.atShell(p.prompt)
	p.screen.write(data)
	p.lastOutput = now
	if p.screen.pasteModes != p.pasteMode { // the shell has finished with one line, or starts on the next
		p.paste, p.collects, p.pasteMode = false, false, p.screen.pasteModes
	}
	if p.started && !p.unsent && len(p.line.text) > 0 && p.lineIsShown() {
		p.wasShown = true
	}
	if p.screen.fullScreen != wasFullScreen {
		ran := p.mayHaveRun
		p.mayHaveRun = nil
		switch {
		case p.screen.fullScreen && ran != nil && !ran.edits: // the line started this program
			p.waiting = append(p.waiting, ran.ExtractedCommand)
			p.entered.command = ran.Command
			p.startLine()
		case p.screen.fullScreen && (ran != nil || p.started && p.prompt.isShell && !p.prompt.onText && !p.line.exact):
			// A key such as Ctrl-X Ctrl-E opened the line in an editor, and the shell runs whatever is saved there.
			p.waiting = append(p.waiting, ExtractedCommand{Command: unreadInput, hints: []string{p.line.String()}, unread: true})
			p.startLine()
		case p.screen.fullScreen || wasAtShell:
			p.forget() // keys pressed in the other program are not part of the next line
		default:
			p.remember(p.inProgram) // but if they came at the same time as the one that ended it, the shell got them
			p.startLine()
		}
		p.inProgram = ""
		p.panes, p.reported = p.screen.fullScreen && runsShells.MatchString(p.entered.command), false
	}
	if !p.unsent {
		p.waiting = append(p.waiting, p.whetherItRan()...)
	}
	p.watchEarly(false)
	if !p.started { // once typing starts, the prompt is known
		p.sensitive = isSensitivePromptLine(p.screen.cursorLine()) || p.asksBelowQuestion()
	} else if p.prompt.early {
		p.findPrompt()
	}
}

// questionAbove reports whether the row above asks for a secret. A row where someone has typed a command does not.
func (p *CommandParser) questionAbove() bool {
	s := p.screen
	last := s.lineStart() - 1
	for last > 0 && strings.TrimSpace(s.rowText(last, 0, len(s.rows[last].cells))) == "" && s.lineStart()-last < 3 {
		last-- // a blank row can be between them
	}
	if last < 0 || p.answeredAt(last) {
		return false
	}
	row := last
	for row > 0 && s.rows[row].wrapped {
		row--
	}
	above := s.span(row, 0, last, -1)
	if s.fullScreen { // only this pane
		above, _, _ = strings.Cut(s.rowText(last, s.paneLeft(), max(s.paneLeft(), len(s.rows[last].cells))), "│")
	}
	_, _, typed := p.splitAtPrompt(above)
	return !typed && !strings.HasPrefix(strings.TrimSpace(above), ">") && isSensitivePromptLine(above)
}

// answeredAt reports whether the last line was entered on this row. What is there is no question any more.
func (p *CommandParser) answeredAt(row int) bool {
	s := p.screen
	return p.entered.row == s.first+row && (!s.fullScreen || p.entered.scrolls == s.scrolls) // rows in tmux scroll
}

// asksForNamedSecret reports whether a question that says nothing itself, such as "Enter a value: ", is for something that the
// rows above call a secret. Terraform asks for "var.db_password" like that, and shows the answer. Yes or no is no secret.
func (p *CommandParser) asksForNamedSecret(left, typed string) bool {
	s := p.screen
	if yesOrNo.MatchString(left) && (typed == "" || shortAnswer.MatchString(typed)) {
		return false
	}
	if s.fullScreen && !p.panes || !visibleQuestion.MatchString(left) || nameQuestion.MatchString(left) || progress.MatchString(left) {
		return false
	}
	for row := s.lineStart() - 1; row >= max(0, s.lineStart()-4) && !p.answeredAt(row); row-- {
		text := s.rowText(row, s.paneLeft(), max(s.paneLeft(), len(s.rows[row].cells)))
		if _, _, typed := p.splitAtPrompt(text); typed {
			return false
		}
		if secretName.MatchString(text) {
			return true
		}
	}
	return false
}

// asksBelowQuestion reports whether a program reads the answer on the row below its question, with nothing or only ">" to the
// left of it. Then the terminal shows the secret.
func (p *CommandParser) asksBelowQuestion() bool {
	s := p.screen
	left := s.span(s.lineStart(), s.paneLeft(), s.row, s.cursorCol())
	return p.belowQuestion(left) || p.asksForNamedSecret(left, "")
}

// belowQuestion is the same for what is to the left of an answer.
func (p *CommandParser) belowQuestion(left string) bool {
	left = strings.TrimSpace(left)
	return (!p.screen.fullScreen || p.panes) && (left == "" && p.screen.reads() || left != "" && strings.Trim(left, ">❯»›→") == "") && p.questionAbove()
}

// findPrompt looks for the shell's prompt if typing started before the shell showed it. The shell then draws the
// line again after it.
func (p *CommandParser) findPrompt() {
	if at, ok := p.newPrompt(); ok {
		at.bells, at.late = p.prompt.bells, true
		p.prompt = at
	}
}

// newPrompt finds the shell's prompt on the cursor's line, if it is not the one at which the last line was entered.
func (p *CommandParser) newPrompt() (at screenPos, ok bool) {
	last, row := p.prompts.last, p.screen.lineStart()
	if p.screen.fullScreen || !looksLikePrompt(last) || p.screen.first+row <= p.entered.row || !strings.HasPrefix(p.screen.span(row, 0, p.screen.row, p.screen.cursorCol()), last) {
		return at, false
	}
	return p.screen.after(row, 0, last), true
}

// runsShells matches the programs that fill the screen and run other shells in it.
var runsShells = regexp.MustCompile(`(^|[\s;&|/])(tmux|screen|byobu|zellij|tmate|dvtm|abduco)(\s|$)`)

// atShell reports whether a line started at the prompt of a shell, or of something that works like one.
func (p *CommandParser) atShell(at screenPos) bool {
	if !at.known || at.onText || !at.isShell && !at.reads && !p.prompts.knows(at.before) {
		return false
	}
	return !p.screen.fullScreen || p.panes || at.clear // a comment in an editor can start like the prompt of root
}

// keysSent notes when keys went to the host, so that waitForEcho knows what to wait for.
func (p *CommandParser) keysSent() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastKeys, p.replyAt, p.unsent = time.Now(), time.Time{}, false
}

const (
	hiddenTimeout     = 2 * time.Second        // how long plain text may take to appear before it counts as hidden
	maxHiddenTimeout  = 6 * time.Second        // the same, on a host that has been slow to show keys
	editTimeout       = 500 * time.Millisecond // how long a shell may take to react to other keys
	answerTimeout     = 3 * time.Second        // how long it may take to answer Tab or Up
	fullScreenTimeout = 150 * time.Millisecond
	filledInTimeout   = 100 * time.Millisecond // how long a shell may take to fill in the next line by itself
	programQuiet      = 150 * time.Millisecond // when a program has dealt with the keys it got
	altKeyTimeout     = 50 * time.Millisecond  // a terminal sends Alt and a key together
	echoQuiet         = 30 * time.Millisecond
	editQuiet         = 90 * time.Millisecond // for a line that only the shell knows, because a busy one pauses while it draws
)

// waitForEcho waits until the screen shows the line that is being entered. Someone typing rarely notices,
// because the screen has caught up by the time they press Enter.
func (p *CommandParser) waitForEcho(meanwhile func()) {
	for next := time.Now().Add(flushEvery); ; {
		if now := time.Now(); now.After(next) {
			next = now.Add(flushEvery)
			meanwhile()
		}
		p.mu.Lock()
		done := p.echoed(time.Now())
		p.mu.Unlock()
		if done {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (p *CommandParser) echoed(now time.Time) bool {
	if was := p.mayHaveRun; was != nil && !p.goesOn(was) { // it is not clear yet where this line begins
		waited, limit := now.Sub(p.lastKeys), min(max(hiddenTimeout, 4*p.reaction), maxHiddenTimeout)
		if len(p.line.keys) == was.keys {
			limit = editTimeout + 2*p.reaction
		}
		return waited >= limit || isSensitivePromptLine(p.screen.cursorLine()) && now.Sub(p.lastOutput) >= 4*echoQuiet
	}
	if !p.started && p.entered.atShell { // the shell may be about to fill in the next line
		return p.answered(now) || now.Sub(p.lastEnter) >= filledInTimeout+2*p.reaction
	}
	if !p.started || len(p.line.keys) == 0 {
		return true
	}
	if p.sensitive { // only to see whether the host shows a secret
		return p.lineIsShown() || now.Sub(p.lastKeys) >= 4*echoQuiet+2*p.reaction
	}
	if p.screen.fullScreen && !p.atShell(p.prompt) && !isEditorCommand(p.line.String()) && !(p.panes && p.screen.blankBelow(false)) {
		return true // enter ignores what is typed into a file, so pasting one need not wait
	}
	reacted, quiet, waited := p.lastOutput.After(p.lastKeys), now.Sub(p.lastOutput), now.Sub(p.lastKeys)
	if p.abandonedAt >= 0 {
		return p.movedOn() && quiet >= echoQuiet || waited >= editTimeout
	}
	if p.line.exact {
		if p.lineIsShown() {
			return true
		}
		if p.screen.fullScreen {
			return waited >= fullScreenTimeout+2*p.reaction || p.shown().cursorLine == p.line.String()
		}
		if shown := p.shown(); reacted && quiet >= 4*echoQuiet && (shown.text != "" && shown.known || p.isBeforePrompt() || p.noEditorAt != "" && p.isNotShownAgain()) {
			return true // it shows something else, and will not change
		}
		return waited >= min(max(hiddenTimeout, 4*p.reaction), maxHiddenTimeout)
	}
	if !p.screen.fullScreen && !p.shown().atPrompt {
		if p.entered.fillsNext && p.prompt.early {
			return waited >= min(max(hiddenTimeout, 4*p.reaction), maxHiddenTimeout) // the prompt comes with a line that the shell fills in
		}
		return reacted && quiet >= 4*echoQuiet || waited >= editTimeout+2*p.reaction // nothing may be reading the keys yet
	}
	if p.line.asked && !p.gotAnswer() {
		// The shell may have shown the letters before it, but is still working on the key itself.
		if p.screen.fullScreen {
			return waited >= editTimeout
		}
		return waited >= answerTimeout
	}
	if p.screen.fullScreen && waited >= fullScreenTimeout+2*p.reaction {
		return true
	}
	if waited >= editTimeout+2*p.reaction {
		return true
	}
	return reacted && quiet >= editQuiet && !p.isHalfDrawn()
}

// isHalfDrawn reports whether the screen shows only the beginning of the line that the keys seem to add up to. A busy
// host can stop in the middle of drawing it.
func (p *CommandParser) isHalfDrawn() bool {
	shown, typed := p.shown(), squeeze(p.line.String())
	text := squeeze(shown.text)
	return shown.known && len(text) < len(typed) && strings.HasPrefix(typed, text)
}

// gotAnswer reports whether the shell has reacted to a key such as Tab or Up. It changes the line, moves the
// cursor further than the typed text reaches, or beeps.
func (p *CommandParser) gotAnswer() bool {
	if p.screen.bells != p.prompt.bells || !p.prompt.known {
		return true
	}
	shown := p.shown()
	reached := (p.screen.cursorRow()-p.prompt.row)*p.screen.cols + p.screen.col - p.prompt.col
	return !shown.known || squeeze(shown.text) != squeeze(p.line.String()) || reached > len(p.line.text)
}

// answered reports whether the host has reacted to the last Enter, so that a prompt can be recognised.
func (p *CommandParser) answered(now time.Time) bool {
	return p.lastEnter.IsZero() || p.lastOutput.After(p.lastEnter) && now.Sub(p.lastOutput) >= echoQuiet
}

// waitsForPrompt reports whether the next line should wait until the shell has shown its prompt. That is only for a shell without a line
// editor. It shows the line only once, so that must be after the prompt. Any other shell has turned off the echo of the terminal when it
// gets Enter, and shows the next line itself, however early it comes. Half a second later the echo can be on again, and then the
// password that was pasted for a command that is slow to ask would be on the screen, and in the recording.
func (p *CommandParser) waitsForPrompt() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.entered.noEditor && !p.started
}

// startInput notes that new keys come. What a shell has shown before proves nothing for them, because another one with the same prompt can
// run by now, a program can have taken the keys, or the host was slow. A password in them must not wait.
func (p *CommandParser) startInput() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.noEditor, p.entered.noEditor = false, false
}

// waitForAnswer waits a little for the host to finish the last command and show its prompt.
func (p *CommandParser) waitForAnswer() {
	for deadline := time.Now().Add(editTimeout); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		p.mu.Lock()
		done := p.answered(time.Now()) && p.screen.col > 0
		p.mu.Unlock()
		if done {
			return
		}
	}
}

// shownLine is what the screen shows where a line was typed, split at the cursor.
type shownLine struct {
	text, before, after string
	suggested, old      string // text that follows, but does not belong to the line
	unsure              bool   // or old can be a part of it
	known               bool   // it is clear where typing began
	atPrompt            bool   // that was at a prompt, so a shell or another program is reading the keys
	cursorLine          string // everything up to the cursor on its line
}

func (p *CommandParser) shown() shownLine {
	before, known := p.screen.typedAfter(p.prompt)
	rest := p.screen.restFrom(p.screen.row, p.screen.cursorCol(), p.prompt, string(p.line.text[p.line.cursor:]), p.line.exact && !p.line.swallowed)
	after := rest.text
	if known && !p.screen.fullScreen && !p.line.exact && !p.line.lists {
		after += p.screen.below()
	}
	cursorLine := p.screen.span(p.screen.lineStart(), 0, p.screen.row, p.screen.cursorCol())
	if !known {
		before = cursorLine
	}
	atPrompt := known && strings.TrimSpace(p.prompt.before) != ""
	if !atPrompt {
		// What was typed before the prompt appeared is shown twice. The part after the prompt counts.
		for _, prompt := range []string{p.lastPrompt, p.prompts.last} {
			if p.screen.fullScreen && prompt != p.prompts.last {
				continue // in an editor, any text can be to the left of the cursor
			}
			if at := strings.Index(before, prompt); prompt != "" && at >= 0 && !atPrompt {
				before, atPrompt = before[at+len(prompt):], true
			}
		}
	}
	if at := historySearch.FindStringIndex(before); at != nil {
		before, known, atPrompt = before[at[1]:], true, true // bash puts this in place of the prompt
	}
	return shownLine{text: strings.TrimSpace(before + after), before: before, after: after, suggested: rest.suggested, old: rest.old, unsure: rest.unsure, known: known, atPrompt: atPrompt, cursorLine: strings.TrimSpace(cursorLine)}
}

var historySearch = regexp.MustCompile(`^\((failed )?(reverse-)?i-search\)` + "`[^']*':")

// lineIsShown reports whether the screen shows, at the cursor, exactly the line that the keys add up to. More may
// follow the cursor, because some shells suggest the rest of a command.
func (p *CommandParser) lineIsShown() bool {
	left, right := squeeze(string(p.line.text[:p.line.cursor])), squeeze(string(p.line.text[p.line.cursor:]))
	if left+right == "" && p.lastOutput.IsZero() {
		return true
	}
	shown := p.shown()
	if !strings.HasPrefix(squeeze(shown.after), right) {
		return false
	}
	if shown.known && !p.line.trimmed {
		return squeeze(shown.before) == left
	}
	if p.screen.fullScreen {
		return p.panes && shown.atPrompt && squeeze(shown.before) == left
	}
	return strings.HasSuffix(squeeze(shown.before), left)
}

// runs reports whether a key may make the shell run the line, or whether the line is so long that a part of it
// has to be logged. Either way the screen must show it first.
func (p *CommandParser) runs(key byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch key {
	case '\r', '\n':
		return !p.pasting()
	case 0x0f: // Ctrl-O, in bash and zsh
		return p.state == keyPlain
	case 0x04: // the second Ctrl-D in a row ends the input of a shell without a line editor, which then runs it
		return p.state == keyPlain && p.ctrlD && len(p.line.text) > 0
	case 'a', 'A', '#': // Alt and one of these, in zsh or bash
		return p.state == keyEscape && p.mayHoldCommand()
	case 0x05: // Ctrl-X Ctrl-E, in bash
		return p.state == keyPlain && p.ctrlX && p.mayHoldCommand()
	case 'v': // with the keys of vi. In plain text there can be many of them, so not each one waits.
		waits := p.state == keyPlain && p.escaped && p.recalls && !p.pasting() && p.mayHoldCommand()
		p.recalls = p.recalls && !waits
		return waits
	}
	return p.isFull()
}

// mayHoldCommand reports whether there may be a command on the line, so that a key can run it.
func (p *CommandParser) mayHoldCommand() bool {
	return p.started && (len(p.line.text) > 0 || !p.line.exact) && (!p.screen.fullScreen || p.atShell(p.prompt))
}

func (p *CommandParser) isFull() bool {
	limit := maxLineRunes
	if p.pasting() {
		limit = maxPasteRunes
	}
	return len(p.line.text) >= limit || len(p.line.keys) >= limit
}

// pasting reports whether the shell is collecting pasted text. Enter is only a part of it then, and nothing runs
// until someone presses Enter afterwards.
func (p *CommandParser) pasting() bool { return p.collects && p.atShell(p.prompt) }

// paneCollects reports whether the shell in a pane of tmux seems to collect pasted text. Tmux does not pass on that the shell asked
// for it. But another shell shows each line before it gets the next one.
func (p *CommandParser) paneCollects() bool {
	if !p.paste || p.collects || !p.started || p.sensitive || p.state != keyPlain || !p.panes || !p.screen.fullScreen ||
		!p.atShell(p.prompt) || strings.TrimSpace(p.line.String()) == "" || p.lineIsShown() {
		return false
	}
	p.prompt.severalRows = true // in a narrow pane, a single line can need several rows
	return !p.lineIsShown()
}

// lostPaste is the entry for pasted text in a pane of tmux, if the screen never showed what became of it.
func (p *CommandParser) lostPaste() []ExtractedCommand {
	typed := p.line.String()
	if !p.prompt.severalRows || typed == "" {
		return nil
	}
	var commands []ExtractedCommand
	first, rest, _ := strings.Cut(typed, "\n")
	if p.wasShown && p.line.exact { // the shell has shown that line at its prompt. What came after it can be the answer to a question.
		commands = append(commands, ExtractedCommand{Command: strings.TrimSpace(first), prompt: p.prompt.before, ran: true})
		if typed = strings.TrimSpace(rest); typed == "" {
			return commands
		}
	}
	return append(commands, ExtractedCommand{Command: hiddenInput, Redacted: true, exposed: true, hints: []string{typed}})
}

// openPaste is the entry for pasted text that is still on the screen as it was pasted. A shell that collects it has not run it, but
// one that is late and runs each line at once shows the same while the first of them runs.
func (p *CommandParser) openPaste() []ExtractedCommand {
	if !p.prompt.severalRows || !slices.Contains(p.line.text, '\n') {
		return nil
	}
	if !p.lineIsShown() {
		return p.lostPaste()
	}
	first, rest, _ := strings.Cut(p.line.String(), "\n")
	commands := []ExtractedCommand{{Command: strings.TrimSpace(first) + mayHaveRunNote, also: []string{first}, prompt: p.prompt.before, ran: true}}
	if rest = strings.TrimSpace(rest); rest != "" {
		commands = append(commands, ExtractedCommand{Command: unclearInput, Redacted: true, hints: []string{rest}})
	}
	return commands
}

// endPaste ends the line if the screen shows that the shell in a pane did not collect the pasted text, but ran it. What is typed from
// now on can be the answer to a question.
func (p *CommandParser) endPaste(r rune) {
	if !p.prompt.severalRows || p.paste || !p.started || !p.line.exact || p.unsent || !p.lastOutput.After(p.lastKeys) || !isEnter(r) && time.Since(p.lastOutput) < echoQuiet {
		return
	}
	if shown := p.shown(); shown.known && strings.HasPrefix(squeeze(p.line.String()), squeeze(shown.before)) {
		return // the shell has it, or is still drawing it
	}
	p.startLine()
	p.sensitive = isSensitivePromptLine(p.screen.cursorLine()) || p.asksBelowQuestion()
}

// pasteEnd is what the terminal sends after pasted text. Until then every key is text, whatever it is and however
// slowly it arrives.
const pasteEnd = "\x1b[201~"

// pastedKey adds a key to pasted text. At the end of a line the rules apply at once. The log follows when the text
// is entered.
func (p *CommandParser) pastedKey(r rune) []ExtractedCommand {
	p.line.edited = true
	p.line.cursor = len(p.line.text)
	p.line.insert(r)
	p.line.keys = append(p.line.keys, r)
	if n := len(p.line.text) - len(pasteEnd); r == '~' && n >= 0 && string(p.line.text[n:]) == pasteEnd {
		p.line.remove(n, len(p.line.text))
		p.line.keys = p.line.keys[:max(0, len(p.line.keys)-len(pasteEnd))]
		p.paste, p.collects = false, false
		return nil
	}
	if !isEnter(r) {
		return nil
	}
	line := string(p.line.text[min(p.pasted, len(p.line.text)):])
	indent := indentOf(line)
	line = strings.TrimSpace(line)
	c := ExtractedCommand{Command: line, indent: indent, checkOnly: true, continues: true, follows: p.pasted > 0 && !p.prompt.severalRows} // the shell asked for a command, so it is not a secret
	if p.pasted == 0 && p.prompt.known {
		c.prompt = p.prompt.before // it says whether the text goes on with an earlier line
	}
	if p.prompt.severalRows { // in tmux, that is only a guess
		c.Command, c.unread, c.also = unreadInput, true, []string{line}
	}
	p.line.text[len(p.line.text)-1] = '\n'
	p.pasted = len(p.line.text)
	if line == "" {
		return nil
	}
	return []ExtractedCommand{c}
}

// FeedInput processes keys on their way to the host and returns the commands that they enter.
func (p *CommandParser) FeedInput(data []byte) []ExtractedCommand {
	p.mu.Lock()
	defer p.mu.Unlock()
	var commands []ExtractedCommand
	data = append(p.partial, data...)
	p.partial = nil
	for len(data) > 0 {
		if !utf8.FullRune(data) {
			p.partial = append([]byte(nil), data...)
			break
		}
		r, size := utf8.DecodeRune(data)
		data = data[size:]
		commands = append(commands, p.key(r)...)
		if was := p.mayHaveRun; was != nil && was.length < 0 {
			was.length, was.keys = len(p.line.text), len(p.line.keys)
		} else if was != nil {
			was.length = min(was.length, len(p.line.text)) // Ctrl-U removes that too
		}
		p.unsent = true
	}
	return commands
}

// Finish returns a line that may have run just before the session ended.
func (p *CommandParser) Finish() []ExtractedCommand {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.early {
		if e := &p.early[i]; e.logged {
			p.decide(e) // a shell can have shown it since
		}
	}
	commands := append(p.waiting, p.whetherItRan()...)
	p.waiting = nil
	commands = append(commands, p.openPaste()...)
	if was := p.mayHaveRun; was != nil {
		p.mayHaveRun = nil
		if was.stayed {
			return append(commands, was.unknown())
		}
		commands = append(commands, was.entry()) // the shell can have ended with it
	}
	return commands
}

// blocked notes that a rule has stopped a line, so its Enter was not sent. Nothing after that is something that ran.
func (p *CommandParser) blocked() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.unconfirmed, p.mayHaveRun, p.waiting = nil, nil, nil
}

func isEnter(r rune) bool { return r == '\r' || r == '\n' }

func (p *CommandParser) key(r rune) (commands []ExtractedCommand) {
	commands, p.waiting = p.waiting, nil
	p.findMixed()
	p.endPaste(r)
	if p.collects && !p.started {
		p.beginLine()
		p.pasted = 0
	}
	if isEnter(r) && p.paneCollects() {
		p.collects, p.pasted, p.prompt.severalRows = true, 0, true
	}
	if p.pasting() && r != 0x03 {
		if p.isFull() {
			commands = append(commands, p.partOfLine()...)
		}
		return append(commands, p.pastedKey(r)...)
	}
	commands = append(commands, p.whetherItRan()...)
	if p.abandonedAt >= 0 {
		if p.movedOn() {
			p.startLine() // the shell has moved on, so the keys did what they usually do
		} else if !isEnter(r) {
			// More was typed before the shell answered, so there is no telling where the next prompt ends.
			p.abandonedAt, p.prompt = -1, screenPos{}
		}
	}
	if p.state == keyEscape && isEnter(r) && p.mayHoldCommand() {
		// With the keys of vi this runs the line. Otherwise it only adds a new line, or does nothing.
		commands = append(commands, p.mightRun(false, false)...)
		p.loneEscape()
		return commands
	}
	if p.state == keyEscape && time.Since(p.escapeAt) >= altKeyTimeout {
		if strings.ContainsRune("aA#", r) && p.mayHoldCommand() {
			commands = append(commands, p.mightRun(true, false)...)
		}
		p.loneEscape()
	}
	if p.started && p.mayHaveRun == nil && p.atAnotherPrompt() {
		if p.prompt.severalRows {
			p.startLine() // the shell has run the pasted lines
		} else if p.wasShown && p.atShell(p.prompt) && p.prompts.knows(p.prompt.before) {
			// The shell had shown this text, so it is still there, even if something has written over it.
			p.prompt.known, p.prompt.onText = false, true
		} else {
			p.forget()
		}
	}
	if !p.started && !isEnter(r) {
		p.beginLine()
		p.tentative = r == 0x1b
	}
	if p.screen.fullScreen && !p.atShell(p.prompt) {
		p.typedInProgram(r)
	}
	if p.isFull() && !isEnter(r) {
		commands = append(commands, p.partOfLine()...)
	}

	state := p.state
	p.state = keyPlain
	switch state {
	case keyOSC, keyOSCEscape: // an answer from the terminal, not something that was typed
		p.line.swallowed = true
		if p.oscRunes++; !isEnter(r) && r != 0x07 && !(state == keyOSCEscape && r == '\\') && p.oscRunes <= maxOSCSequenceRunes {
			p.state = keyOSC
			if r == 0x1b {
				p.state = keyOSCEscape
			}
			return commands
		}
		if !isEnter(r) {
			p.terminalAnswered()
			return commands
		}
		// Enter broke it off, so a shell takes it as text.
		p.line.edited, p.line.exact = true, false
		p.line.keys = append(p.line.keys, '^', '[')
	case keyMouse: // three more characters say which button and where
		if r >= 0x20 { // a report has no control characters
			p.line.swallowed = true
			if p.oscRunes++; p.oscRunes < 3 {
				p.state = keyMouse
			} else {
				p.terminalAnswered()
			}
			return commands
		}
	case keyCSI:
		if r == 'M' && len(p.csiParams) == 0 && p.screen.mouse {
			p.state, p.oscRunes = keyMouse, 0
			return commands
		}
		if r >= 0x40 && r <= 0x7e {
			p.sequence(string(p.csiParams), r)
			return commands
		}
		if r >= 0x20 && r <= 0x3f && len(p.csiParams) < maxCSIParamRunes {
			p.state = keyCSI
			p.csiParams = append(p.csiParams, r)
			return commands
		}
		// Broken off, for example by Enter. The key still counts.
	case keySS3:
		if r >= 0x40 && r <= 0x7e {
			p.sequence("", r)
			return commands
		}
	case keyEscape:
		switch {
		case r == '[':
			p.state, p.csiParams = keyCSI, p.csiParams[:0]
			return commands
		case r == 'O':
			p.state = keySS3
			return commands
		case r == ']' || r == 'P': // an answer about colours, or about the terminal itself
			p.state, p.oscRunes = keyOSC, 0
			return commands
		case r >= 0x20 && r != 0x7f:
			if strings.ContainsRune("aA#", r) && p.mayHoldCommand() {
				commands = append(commands, p.mightRun(true, false)...)
			}
			p.line.edited, p.line.exact = true, false             // Alt and a letter
			p.line.unsure = p.line.unsure || r != 'b' && r != 'f' // those two move by a word
			p.line.keys = append(p.line.keys, '^', '[', r)
			return commands
		}
	}
	return append(commands, p.plainKey(r)...)
}

// beginLine notes where a line starts.
func (p *CommandParser) beginLine() {
	p.started, p.prompt, p.lineStarted = true, screenPos{}, time.Now()
	if p.answered(time.Now()) || p.screen.fullScreen {
		p.prompt = p.screen.cursor()
		if at, ok, certain := p.filledIn(); ok && certain {
			p.prompt, p.line.exact, p.line.edited = at, false, true // only the screen has the start of this line
		} else if ok {
			p.prompt.known, p.prompt.onText, p.line.exact, p.line.edited = false, true, false, true
		}
		p.prompt.reads = p.shellReads(p.prompt.before)
		p.panes = p.panes || p.screen.fullScreen && (p.prompt.clear && p.prompts.knows(p.prompt.before) || p.screen.hasPaneStatus())
		if p.panes && !p.atShell(p.prompt) {
			p.prompt.known = false // another program, or a shell that is still busy
		}
		if strings.TrimSpace(p.prompt.before) != "" && !p.screen.fullScreen {
			p.lastPrompt = p.prompt.before
		}
	}
	p.prompt.bells, p.prompt.early = p.screen.bells, p.entered.atShell && !p.screen.fullScreen && !p.prompt.onText && strings.TrimSpace(p.prompt.before) == ""
}

// filledIn finds the prompt on the cursor's line if the shell has put a command after it by itself. Bash and zsh
// do that after Ctrl-O, for example, or to let people check what "!!" stands for. The output of a program can look
// the same, so the result is certain only if the shell is known to be waiting for a command.
func (p *CommandParser) filledIn() (at screenPos, ok, certain bool) {
	if p.screen.fullScreen && !p.panes || p.sensitive {
		return at, false, false // a shell that marks when it reads a command is not doing so now
	}
	row, left := p.screen.lineStart(), p.screen.paneLeft()
	line := p.screen.span(row, left, p.screen.row, p.screen.cursorCol())
	if p.entered.row == p.screen.cursorRow() && p.entered.scrolls == p.screen.scrolls && p.entered.text == line {
		return at, false, false // this is still the last line, and the shell has not answered yet
	}
	prompt, _, ok := p.prompts.split(line)
	if !ok {
		return at, false, false
	}
	// A shell fills in a line together with its prompt. What comes later without a key is from another program, such as a job in the background.
	certain = p.screen.pastes && !p.screen.fullScreen && p.idleRow != p.screen.first+row || prompt == p.prompts.last && p.entered.fillsNext
	if !certain && !looksLikePrompt(prompt) {
		return at, false, false // it can as well be the next question of a program
	}
	return p.screen.after(row, left, prompt), true, certain
}

// mayBeFilledIn reports whether the shell may fill in the line that starts now.
func (p *CommandParser) mayBeFilledIn() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.started && p.entered.atShell
}

// movedOn reports whether the shell has shown a new prompt since Ctrl-C was pressed.
func (p *CommandParser) movedOn() bool {
	if p.prompts.last != "" && p.screen.cursor().before == p.prompts.last {
		return true
	}
	return p.screen.cursorRow() > p.abandonedAt && time.Since(p.lastOutput) >= echoQuiet // or the prompt may still come
}

// terminalAnswered handles the end of something that the terminal sent by itself. It does not start a line.
func (p *CommandParser) terminalAnswered() {
	if p.tentative && len(p.line.keys) == 0 {
		p.startLine()
	}
}

// loneEscape handles Escape on its own. In an editor it ends what was being typed.
func (p *CommandParser) loneEscape() {
	p.state = keyPlain
	if p.screen.fullScreen && !p.atShell(p.prompt) {
		p.startLine()
		return
	}
	p.line.edited, p.line.exact, p.line.unsure, p.escaped, p.recalls = true, false, true, true, true
	p.line.keys = append(p.line.keys, '^', '[')
}

// atAnotherPrompt reports whether a program such as a pager has ended since the last key, and left the shell
// at a new prompt. What was pressed in that program is not part of the next command.
func (p *CommandParser) atAnotherPrompt() bool {
	if p.screen.fullScreen && !p.panes || p.unsent || !p.lastOutput.After(p.lastKeys) {
		return false // the host cannot have reacted to the keys yet
	}
	here := p.screen.cursor()
	if here.onText || !p.prompts.knows(here.before) && !p.prompts.endsWithLast(here.before) || p.lineIsShown() {
		return false // only a prompt that has been used before, because output can look like one
	}
	if p.isBeingDrawn() {
		return false // the typed text itself can look like a prompt
	}
	if p.line.String() != "" && time.Since(p.lastOutput) < echoQuiet {
		return false // the shell may be about to show what was typed before its prompt came
	}
	if p.isBeforePrompt() {
		return false
	}
	if !p.screen.fullScreen && here.row == p.prompt.row && promptShape(here.before) == promptShape(p.prompt.before) {
		return false // only drawn again, perhaps with another time
	}
	if here.before == p.prompt.before { // a new window with the same prompt
		return p.line.String() != "" && (!p.wasShown || p.prompt.severalRows)
	}
	return true
}

// isBeforePrompt reports whether the line was typed before the prompt came, and stands right in front of it now, as in "ls -l$ ". The
// terminal showed the keys. A shell without a line editor does not show them again, but Enter runs them. So does the prompt for the
// rest of a command, as in "one> ".
func (p *CommandParser) isBeforePrompt() bool {
	return p.standsBeforePrompt(p.screen.cursor().before)
}

// standsBeforePrompt reports the same for some text on the screen.
func (p *CommandParser) standsBeforePrompt(shown string) bool {
	if p.screen.reads() || p.screen.fullScreen || !p.line.exact {
		return false // a shell with a line editor shows the keys again, unless another program has taken them
	}
	line, shown := squeeze(p.line.String()), strings.TrimSpace(shown)
	stands := func(prompt string) bool {
		left, ok := strings.CutSuffix(shown, prompt)
		return ok && prompt != "" && line != "" && squeeze(left) == line
	}
	return stands(strings.TrimSpace(p.prompts.last)) || p.entered.atShell && stands(">")
}

// isNotShownAgain reports whether the prompt came after the line was typed, and the shell has not shown the line after it. Output can
// have come between the two. A single key was more likely for a program, as in "Press y to go on".
func (p *CommandParser) isNotShownAgain() bool {
	if p.screen.reads() || p.screen.fullScreen || !p.line.exact || p.sensitive || !p.lastOutput.After(p.lastKeys) || utf8.RuneCountInString(squeeze(p.line.String())) < 2 {
		return false
	}
	shown := p.shown()
	return shown.atPrompt && shown.text == "" && p.atShell(p.screen.cursor())
}

// isBeingDrawn reports whether the screen shows only the beginning of what was typed, up to the cursor.
func (p *CommandParser) isBeingDrawn() bool {
	shown := p.shown()
	soFar := squeeze(shown.before)
	return shown.known && soFar != "" && strings.HasPrefix(squeeze(p.line.String()), soFar)
}

// mightRun handles a key that runs the line in some shells and only edits it in others. The line is checked now,
// and logged once the shell has moved on.
func (p *CommandParser) mightRun(keepsLine, inEditor bool) []ExtractedCommand {
	before := p.settle()
	shown, typed := p.shown(), p.line.String()
	c := ExtractedCommand{Command: shown.text, also: []string{typed}}
	if p.prompt.known {
		c.prompt = p.prompt.before
	}
	readable := shown.known && !p.prompt.onText && p.atShell(p.prompt)
	switch {
	case p.sensitive:
		c.Command, c.Redacted = redactedInput, true
		c.exposed = p.lineIsShown() && typed != "" || !p.line.exact && shown.text != "" && !isMask(shown.text)
	case !p.atShell(p.prompt):
		c.Command, c.also, c.Redacted, c.exposed = unclearInput, []string{typed, shown.text}, true, true
	case p.line.exact && p.lineIsShown():
		c.Command, c.also = typed, []string{shown.text}
	case readable && shown.text == "" && typed == "" && p.line.asked && !p.gotAnswer():
		c.Command, c.unread = unreadInput, true // the host has not shown yet what a key such as Up did
	case readable && shown.text == "" && typed == "":
		return before
	case readable && (shown.text == "" || isMask(shown.text)):
		c.Command, c.Redacted, c.exposed = hiddenInput, true, p.prompts.knows(p.prompt.before)
	case !readable, p.isHalfDrawn(): // the end of it would be missing from the log
		c.Command, c.unread, c.hints = unreadInput, true, []string{shown.text}
	}
	if p.line.unsure { // the text that was typed can be gone, as after dd in vi
		c.also, c.hints = nil, append(c.hints, typed)
	}
	if !p.line.exact {
		c = p.mixed.mark(c)
	}
	s := p.screen
	p.mayHaveRun = &pendingLine{ExtractedCommand: c, entered: p.whereEntered(), at: time.Now(), line: p.lineNumber(), last: s.first + s.lineEnd(),
		text: shown.text, keeps: keepsLine, edits: inEditor, reads: s.reads() || p.prompt.reads && s.pastes, modes: s.pasteModes, length: -1, breaks: p.breaks, reverse: s.reverse}
	p.mayHaveRun.ran = true // by the time that it is logged
	p.mayHaveRun.entered.command, p.mayHaveRun.entered.fillsNext = c.Command, keepsLine
	c.checkOnly = true
	return append(before, c)
}

// whetherItRan returns the line that a key such as Escape-a may have run, if the shell now shows that it did.
func (p *CommandParser) whetherItRan() []ExtractedCommand {
	was := p.mayHaveRun
	if was == nil || !p.hasRun(was) {
		return nil
	}
	p.carryOver(was)
	return []ExtractedCommand{was.entry()}
}

// hasRun looks for proof that the shell has run a line. It says that it has stopped reading, or its prompt is there again,
// further down. Another row alone proves nothing, because the line can go on there.
func (p *CommandParser) hasRun(was *pendingLine) bool {
	s := p.screen
	if was.reads && s.pasteModes != was.modes {
		return !was.edits || s.pastes // while an editor has the line, the shell does not read either
	}
	text := s.span(s.lineStart(), s.paneLeft(), s.row, s.cursorCol())
	since := squeeze(string(p.line.text[min(max(was.length, 0), len(p.line.text)):]))
	if at := strings.LastIndex(text, was.prompt); !was.reads && !was.keeps && was.text != "" && strings.TrimSpace(was.prompt) != "" && at >= 0 && p.lastOutput.After(was.at) &&
		squeeze(text[at+len(was.prompt):]) == since {
		return true // the prompt is there without the line. In tmux it can be on the same row, because rows scroll without a trace.
	}
	if was.reads || p.lineNumber() == was.line && p.breaks == was.breaks {
		// If the shell has answered and still reads the same line, it did not run, unless the shell is very slow.
		was.stayed = was.stayed || !p.unsent && p.lastOutput.After(p.lastKeys) && time.Since(p.lastOutput) >= editQuiet && p.atShell(p.prompt)
		return false
	}
	if !s.fullScreen && !was.keeps && !p.unsent && len(p.line.keys) == was.keys && strings.TrimSpace(text) != "" && !strings.Contains(squeeze(text), squeeze(was.text)) {
		return true // nobody has typed this, so a program has written it
	}
	for _, prompt := range []string{p.prompts.last, was.prompt} {
		at := strings.LastIndex(text, prompt)
		if strings.TrimSpace(prompt) == "" || at < 0 {
			continue
		}
		if rest := squeeze(text[at+len(prompt):]); !was.keeps && was.text != "" && strings.HasPrefix(rest, squeeze(was.text)) && !strings.HasPrefix(since, rest) {
			// The shell had not read the line before, or it shows the line again. So the key can still run it.
			was.line, was.last, was.stayed, was.reads, was.modes, was.breaks = p.lineNumber(), s.first+s.lineEnd(), false, s.reads(), s.pasteModes, p.breaks
			return false
		}
		return true
	}
	return false
}

// settle decides about a line that a key may have run, because the next line is entered now. If nothing shows what became of
// it, the log says so. A line that is dropped would be missing without a trace.
func (p *CommandParser) settle() []ExtractedCommand {
	was := p.mayHaveRun
	if was == nil {
		return nil
	}
	if p.goesOn(was) {
		if p.mayHaveRun = nil; p.onlySelects(was) && was.length > 0 && was.length <= len(p.line.text) {
			p.line.remove(was.length-1, len(p.line.text)) // the key is not part of the line
		}
		return nil
	}
	c := was.unknown()
	if was.length == len(p.line.text) && was.keys == len(p.line.keys) {
		c = was.entry() // whichever of the two keys it was, one of them runs it
	}
	c.hints = append(slices.Clone(c.hints), p.line.String())
	p.carryOver(was)
	return []ExtractedCommand{c}
}

// goesOn reports whether the screen shows that a key did not run the line, because what was typed since is a part of it.
// While a shell reads keys, only the shell shows them. So if they are there and it has not gone on, it has added them.
func (p *CommandParser) goesOn(was *pendingLine) bool {
	if was.reads && p.screen.pasteModes != was.modes || !was.reads && (p.lineNumber() != was.line || p.breaks != was.breaks) {
		return false
	}
	text, before := squeeze(p.shown().text), squeeze(was.text)
	return p.onlySelects(was) || p.lineIsShown() || before != "" && len(text) > len(before) && strings.HasPrefix(text, before)
}

// entry is the entry for a line that has run. If it was opened in an editor, the shell runs what was saved there, whatever that is.
func (was *pendingLine) entry() ExtractedCommand {
	c := was.ExtractedCommand
	if was.edits && !c.Redacted && !c.unread {
		c.hints, c.also = append(append(slices.Clone(c.hints), c.Command), c.also...), nil
		c.Command, c.unread = unreadInput, true
	}
	return c
}

// onlySelects reports whether a "v" was the key of zsh that selects text, and not the one of bash that opens an editor. The shell has
// answered with reverse video, still reads, and shows the same line. Anything else can be a late answer to the key before.
func (p *CommandParser) onlySelects(was *pendingLine) bool {
	return was.edits && was.stayed && p.screen.reverse != was.reverse && squeeze(p.shown().text) == squeeze(was.text)
}

// unknown is the entry for a line of which nobody can tell whether it ran.
func (was *pendingLine) unknown() ExtractedCommand {
	c := was.ExtractedCommand
	if !c.Redacted && !c.unread {
		c.Command, c.also = c.Command+mayHaveRunNote, append(slices.Clone(c.also), c.Command)
	}
	return c
}

// carryOver starts a new line with what was typed since a key ran the last one.
func (p *CommandParser) carryOver(was *pendingLine) {
	text, keys := slices.Clone(p.line.text[min(was.length, len(p.line.text)):]), len(p.line.keys)-was.keys
	ctrlX, escaped := p.ctrlX, p.escaped && strings.Contains(string(p.line.keys[min(was.keys, len(p.line.keys)):]), "^[")
	p.mayHaveRun = nil
	p.startLine()
	p.ctrlX, p.escaped, p.recalls = ctrlX, escaped, escaped // the next key can belong to the one before it
	p.entered, p.lastEnter, p.sensitive = was.entered, was.at, false
	if was.entered.atShell {
		if !was.Redacted && !was.unread {
			p.prompts.learn(was.prompt, was.Command)
			p.prompts.entered(was.prompt, was.Command)
		}
		if p.lineBreaks = 0; p.screen.cursorRow() <= was.last {
			p.lineBreaks = 1 // it is still to come
		}
	}
	if len(text) == 0 {
		return
	}
	p.started, p.lineStarted, p.prompt.early, p.prompt.bells = true, time.Now(), true, p.screen.bells
	p.line.insert(text...)
	p.line.keys = append(p.line.keys, text...)
	p.line.exact, p.line.edited = keys == len(text) && !was.keeps, keys != len(text) || was.keeps
	p.findPrompt()
}

// lineNumber tells the cursor's line from earlier ones, also after the screen has scrolled.
func (p *CommandParser) lineNumber() int {
	n := p.screen.first + p.screen.lineStart()
	if p.screen.fullScreen {
		n += p.screen.scrolls
	}
	return n
}

func (p *CommandParser) plainKey(r rune) []ExtractedCommand {
	literal, afterCtrlD, afterCtrlX := p.literal, p.ctrlD, p.ctrlX
	p.literal, p.ctrlD, p.ctrlX = false, false, r == 0x18
	if literal && (isEnter(r) || r == 0x0f) { // only text, unless no shell is reading the keys yet
		var commands []ExtractedCommand
		if p.mayHoldCommand() {
			commands = p.mightRun(false, false)
		}
		p.line.edited, p.line.exact = true, false
		p.line.insert(' ')
		return commands
	}
	if isEnter(r) || r == 0x0f {
		commands := p.enter()
		p.entered.fillsNext = p.entered.fillsNext || r == 0x0f
		return commands
	}
	var commands []ExtractedCommand
	if p.escaped && strings.ContainsRune("kjGnN/?+-", r) {
		p.recalls = true // with the keys of vi, these can put another command on the line
	}
	if (r == 0x05 && afterCtrlX || p.escaped && (r == 'v' || r == '#')) && !literal && p.mayHoldCommand() {
		if was := p.mayHaveRun; r != 0x05 && was != nil && (was.edits || was.stayed) {
			p.mayHaveRun = nil // the line went on after an earlier one of these
		}
		if r == 0x05 || p.mayHaveRun == nil {
			commands = p.mightRun(false, r != '#') // the shell opens the line in an editor, and runs what comes back
		}
	}
	if r >= 0x20 && r != 0x7f {
		p.line.insert(r)
		p.line.keys = append(p.line.keys, r)
		return commands
	}
	if r == 0x1b && !literal {
		p.state, p.escapeAt = keyEscape, time.Now()
		return nil
	}
	name := []rune{'^', (r + '@') & 0x7f}
	p.line.keys = append(p.line.keys, name...)
	switch {
	case literal:
		p.line.edited = true
		p.line.insert(name...)
	case r == '\t' && (p.paste || p.line.String() == ""): // indentation, not a request to complete a name
		p.line.edited = true
		p.line.insert(' ')
	case r == 0x16: // Ctrl-V
		p.line.edited, p.literal = true, true
	case r == 0x03: // Ctrl-C
		p.waiting = append(p.waiting, p.openPaste()...)
		p.prompt.severalRows = false
		if was := p.mayHaveRun; was != nil {
			if p.mayHaveRun = nil; !was.stayed {
				commands = append(commands, was.unknown())
			}
		}
		p.line.edited, p.paste, p.collects = true, false, false
		p.line.remove(0, len(p.line.text))
		p.abandonedAt, p.sensitive = p.screen.cursorRow(), false
		p.gaveUp()
	case r == 0x04:
		if len(p.line.text) == 0 && p.line.exact {
			p.abandonedAt, p.sensitive = p.screen.cursorRow(), false
		} else if afterCtrlD {
			commands = p.mightRun(false, false)
		}
		p.ctrlD = p.line.cursor == len(p.line.text) // further left it only deletes a character
		p.line.control(r)
		return commands
	default:
		if r == 0x1a || r == 0x1c { // Ctrl-Z, Ctrl-backslash
			p.gaveUp()
		}
		p.line.control(r)
	}
	return commands
}

// gaveUp notes that someone stops the program that has the terminal. "Starting the vault:" is no question, so what was typed
// after it can be the answer to one that did not come.
func (p *CommandParser) gaveUp() {
	if p.screen.fullScreen || p.atShell(p.screen.cursor()) {
		return
	}
	for i := range p.early {
		if e := &p.early[i]; strings.HasSuffix(strings.TrimSpace(e.at), ":") {
			e.asked = true
		}
	}
}

// sequence handles a key or an answer that the terminal sends as an escape sequence.
func (p *CommandParser) sequence(params string, final rune) {
	switch {
	case final == '~' && params == "200":
		p.paste, p.collects = true, p.screen.pastes && !p.screen.fullScreen // tmux gives a program each line at once
		p.pasted = len(p.line.text)
		p.terminalAnswered()
	case final == '~' && params == "201":
		p.paste, p.collects = false, false
		p.terminalAnswered()
	case final == 'R' || final == 'c' || final == 'n' || final == 't' || final == 'u' && strings.HasPrefix(params, "?"),
		(final == 'M' || final == 'm') && strings.HasPrefix(params, "<"), final == 'y' && strings.HasSuffix(params, "$"),
		params == "" && (final == 'I' || final == 'O'):
		p.terminalAnswered() // it reports its position, type, size, focus, or a mouse click by itself
	default:
		p.line.keys = append(p.line.keys, []rune("^[["+params+string(final))...)
		p.line.sequence(params, final)
	}
}

// isEditorCommand reports whether vim or less would act on a line, and not only take it as text.
func isEditorCommand(line string) bool {
	return strings.HasPrefix(line, ":") || strings.HasPrefix(line, "!")
}

const maxForgotten = 64 << 10 // more than a terminal holds for a program that is not reading

// forget drops what was typed, because another program seems to have taken it. That is a guess, because the screen
// can be late. So the rules see the text together with the next line, and at least raise an alert.
func (p *CommandParser) forget() {
	if text := squeeze(p.line.String()); !p.sensitive {
		p.remember(p.line.String())
		s := p.screen
		since := s.span(min(max(0, p.entered.row-s.first), s.row), 0, s.row, s.cursorCol())
		p.echoedText = p.echoedText || !s.fullScreen && !s.reads() && utf8.RuneCountInString(text) > 1 && strings.Contains(squeeze(since), text)
	}
	p.startLine()
}

// remember keeps text for the rules that nobody else has seen.
func (p *CommandParser) remember(text string) {
	if strings.TrimSpace(text) != "" {
		p.forgotten = lastPart(p.forgotten + text)
	}
}

func lastPart(text string) string {
	return strings.ToValidUTF8(text[max(0, len(text)-maxForgotten):], "")
}

// typedInProgram notes a key for a program that fills the screen, such as a pager. If the program ends before it has
// answered, the shell can be the one that gets the key.
func (p *CommandParser) typedInProgram(r rune) {
	if !p.unsent && p.lastOutput.After(p.lastKeys) && time.Since(p.lastOutput) >= programQuiet {
		p.inProgram = "" // it has answered, and is still there
	}
	switch {
	case isEnter(r):
		p.inProgram += "\n"
	case r >= 0x20 && r != 0x7f:
		p.inProgram += string(r)
	}
	if len(p.inProgram) > 2*maxForgotten {
		p.inProgram = lastPart(p.inProgram)
	}
}

// afterQuitting returns what is left of some keys if one of the first of them ended a program such as a pager.
func afterQuitting(keys string) (rests []string) {
	for i, r := range keys[:min(len(keys), 64)] {
		if r == 'q' || r == 'Q' || r == 'Z' {
			rests = append(rests, keys[i+1:])
		}
	}
	return rests
}

// dropWhatEndedAProgram takes the first keys off the line if the shell got only the rest of them. That happens if
// someone goes on typing after a key such as q in a pager, before the shell has shown its prompt.
func (p *CommandParser) dropWhatEndedAProgram() {
	if !p.started || !p.line.exact || p.line.cursor < len(p.line.text) || p.prompt.isShell && !p.prompt.late || p.screen.fullScreen || p.sensitive || p.lineIsShown() {
		return
	}
	at, ok := p.newPrompt()
	if !ok {
		return
	}
	was := p.prompt
	p.prompt = at
	text := squeeze(p.shown().text)
	for i := range p.line.text {
		if rest := string(p.line.text[i:]); text != "" && squeeze(rest) == text {
			p.remember(string(p.line.text[:i]))
			p.line.remove(0, i)
			p.line.cursor = len(p.line.text)
			return
		}
	}
	p.prompt = was
}

// enter handles Enter. It adds what was forgotten to what the line says.
func (p *CommandParser) enter() []ExtractedCommand {
	if before := p.settle(); before != nil {
		return append(before, p.enter()...)
	}
	p.dropWhatEndedAProgram()
	if line := p.line.String(); p.started && !p.sensitive && p.line.exact && line != "" { // the question can have come after typing began
		left, ok := cutLine(p.screen.span(p.screen.lineStart(), p.screen.paneLeft(), p.screen.row, p.screen.cursorCol()), []rune(squeeze(line)))
		p.sensitive = ok && (p.belowQuestion(left) || p.asksForNamedSecret(left, line))
	}
	forgotten, typed, keys, shown := p.forgotten, p.line.String(), string(p.line.keys), p.shown().text
	mayRunToo, wasExact := p.echoedText, p.line.exact
	p.forgotten, p.echoedText = "", false
	inStatement := strings.HasSuffix(p.prompts.at, "SQL> ") || p.statement && nextLine.MatchString(p.prompts.at)
	p.statement = inStatement
	prompt, canCheck := p.prompt, p.started && !p.sensitive && !p.screen.fullScreen && p.atShell(p.prompt)
	behindPrompt := p.isBehindPrompt()
	blankAt := screenPos{} // only Enter, at an empty prompt. The shell can still show a line there that it had got before.
	if at := p.screen.cursor(); (!p.started || typed == "") && !p.screen.fullScreen && p.atShell(at) {
		blankAt = at
	}
	kept := p.keptByOutput(prompt)
	commands := p.enterLine()
	if mayRunToo {
		p.noEditorAt = promptKey(p.prompts.last)
		if len(commands) == 0 {
			commands = []ExtractedCommand{{Command: unclearInput, Redacted: true, also: []string{forgotten}, exposed: true}}
		} else if c := &commands[0]; !c.Redacted && !c.unread && !strings.HasSuffix(c.Command, "]") {
			c.Command += mismatchedNote
		}
	}
	if len(commands) == 1 && commands[0].unread && !canCheck && strings.HasPrefix(commands[0].Command, unreadInput) {
		commands[0].Command = unreadInput // the keys can be a password
	}
	p.unconfirmed = nil
	if canCheck && len(commands) < 2 {
		p.unconfirmed = &enteredCommand{prompt: prompt, blank: typed == "" && keys == "", kept: kept}
		if wasExact {
			p.unconfirmed.typed = squeeze(typed)
		}
		if len(commands) == 1 {
			p.unconfirmed.logged = strings.TrimSuffix(strings.TrimSuffix(commands[0].Command, mismatchedNote), mixedNote)
			if !wasExact { // after a key such as Up or Tab, what the shell had shown by then counts
				p.unconfirmed.typed = squeeze(p.unconfirmed.logged)
			}
			if commands[0].Command == redactedInput {
				p.unconfirmed = nil // the answer to a question
			}
		}
	}
	if p.unconfirmed == nil && !canCheck && blankAt.known && len(commands) == 0 {
		p.unconfirmed = &enteredCommand{prompt: blankAt, blank: true}
	}
	if canCheck || behindPrompt {
		p.blanks, p.lastLine = 0, typed
		if typed == "" {
			p.lastLine = shown
		}
	} else if keys == "" && len(commands) == 0 && !blankAt.known && !p.screen.fullScreen {
		p.blanks++
	}
	atPrompt := canCheck || behindPrompt || p.prompts.knows(prompt.before)
	switch {
	case atPrompt:
		p.lineBreaks = 1
	case !p.screen.fullScreen:
		p.lineBreaks++
	}
	if len(commands) == 1 && !commands[0].Redacted && !commands[0].unread && !atPrompt && !p.screen.fullScreen && !p.shellHas(strings.TrimSuffix(commands[0].Command, mismatchedNote), keys) && !harmless(prompt.before, typed) && !(inStatement && nextLine.MatchString(prompt.before)) {
		p.lastEarly++
		commands[0].early = p.lastEarly
		p.early = append(p.early, p.newEarlyLine(strings.TrimSuffix(commands[0].Command, mismatchedNote), prompt.before))
		for i := range len(p.early) - maxEarly {
			p.decide(&p.early[i])
		}
		for len(p.early) > maxEarly && (p.early[0].logged || p.early[0].done) {
			p.early = p.early[1:]
		}
	} else if len(commands) == 1 && commands[0].Command == hiddenInput && typed != "" && !atPrompt && !p.screen.fullScreen {
		// The terminal did not show it, but a shell can still get it. Then the log has another entry.
		p.lastEarly++
		e := p.newEarlyLine(typed, "") // where it was typed proves nothing, because "Enter a value: " can ask for anything
		e.echoes, e.row, e.decided, e.leftOut, e.logged = 0, -1, true, unclear, true
		p.early = append(p.early, e)
	} else if atPrompt {
		p.settleAll() // a shell waited for this line, so it had read all that was typed before
		p.early = slices.DeleteFunc(p.early, func(e earlyLine) bool { return e.logged || e.done })
	}
	hints := []string{}
	if !canCheck && !p.screen.fullScreen { // a pager that is still starting may take the first keys, and the shell the rest
		hints = afterQuitting(typed)
	}
	if forgotten != "" {
		hints = append(append(hints, afterQuitting(forgotten+typed)...), forgotten, forgotten+typed, forgotten+shown)
	}
	if len(hints) == 0 {
		return commands
	}
	if len(commands) == 0 {
		return []ExtractedCommand{{Command: unreadInput, hints: hints, unread: true, onlyIfFlagged: true}}
	}
	commands[0].hints = append(commands[0].hints, hints...)
	return commands
}

// isBehindPrompt reports whether the line being entered is directly after a prompt that came only once typing had begun, as
// with pasted lines. That is as good as a prompt that was there before.
func (p *CommandParser) isBehindPrompt() bool {
	if p.sensitive || p.screen.fullScreen || !p.line.exact || p.line.String() == "" {
		return false
	}
	left, ok := cutLine(p.screen.span(p.screen.lineStart(), 0, p.screen.row, p.screen.cursorCol()), []rune(squeeze(p.line.String())))
	if !ok || !looksLikePrompt(left) || asksSecret(left) {
		return false
	}
	// A program can show "> " too, below a question. A shell shows it directly below the line before, for the rest of a command.
	below := p.entered.row == p.screen.first+p.screen.lineStart()-1
	// The keys that the terminal had shown before can be to the left of the prompt.
	return hasName(left) && p.prompts.provesShell(left) || p.prompts.knows(left) || hasName(p.prompts.last) && p.prompts.endsWithLast(left) || below && (restOfCommand.MatchString(left) || restOfStatement(left, p.prompts.last))
}

// shellReads reports whether a shell says that it reads a line here. Any program with a line editor sends the same marks, such as
// a script that asks with "read -e", so the prompt to the left of the line must fit too.
func (p *CommandParser) shellReads(left string) bool {
	return p.screen.reads() && p.prompts.provesShell(left)
}

// shellHas reports whether the cursor's line is the prompt of a shell and then this text. The keys that came before the
// prompt can be to the left of it. With a prompt of only "# ", anything else there can be a progress report.
func (p *CommandParser) shellHas(line, keys string) bool {
	letters := []rune(squeeze(line))
	if left, shown := cutLine(p.screen.span(p.screen.lineStart(), 0, p.screen.row, p.screen.cursorCol()), letters); shown && p.shellReads(left) {
		return true
	}
	before, rest, ok := p.splitAtPrompt(p.screen.span(p.screen.lineStart(), 0, p.screen.lineEnd(), -1))
	_, shown := afterLine(rest, letters)
	certain := hasName(p.prompts.last) || strings.HasPrefix(squeeze(keys), squeeze(before))
	return ok && certain && shown
}

// enteredCommand is what the log has for the last line, until the shell confirms it.
type enteredCommand struct {
	prompt screenPos
	logged string
	blank  bool     // it was only Enter
	typed  string   // what was typed, if each key added a letter. Anything after it on the row was not typed.
	kept   []string // see keptByOutput
	again  bool     // it has been compared once, when the shell said that it stopped reading
}

// keptByOutput returns the parts of a line that stay if another program writes now: what is to the left of the cursor, if the cursor is
// inside the line, and the rows above it.
func (p *CommandParser) keptByOutput(prompt screenPos) (kept []string) {
	s := p.screen
	row, ok := s.rowOf(prompt, s.cursorCol())
	if !ok || s.fullScreen || row != s.lineStart() { // the search of fish has the cursor on a row of its own
		return nil
	}
	if strings.TrimSpace(s.restFrom(s.row, s.cursorCol(), prompt, "", false).text) != "" {
		kept = append(kept, squeeze(s.span(row, prompt.col, s.row, s.cursorCol())))
	}
	if row < s.row {
		kept = append(kept, squeeze(s.span(row, prompt.col, s.row, 0)))
	}
	return kept
}

// isStillDrawn reports whether the shell has not finished with the last line that was entered. If someone presses Enter quickly, a
// shell can still be drawing the line, and it moves to its next row in the same way as Enter does.
func (p *CommandParser) isStillDrawn() bool {
	return p.unconfirmed != nil && p.screen.marks && p.screen.markRow == p.unconfirmed.prompt.row
}

// confirm compares the last line with what the log has. A shell finishes drawing the line before it goes to the next
// row and runs it, so now the screen is right, however late it was when Enter was pressed. If the log is wrong, it
// gets another entry. That is too late to block the command, but not for an alert.
func (p *CommandParser) confirm() {
	was := p.unconfirmed
	p.unconfirmed = nil
	if was == nil {
		return
	}
	row, ok := p.screen.rowOf(was.prompt, p.screen.cols)
	if !ok {
		// fish 4 can show another prompt for the line that runs, so there is no telling where an abbreviation begins.
		s := p.screen
		if line := s.span(s.lineStart(), 0, s.lineEnd(), -1); was.again && was.prompt.isShell && s.first+s.lineStart() == was.prompt.row &&
			strings.TrimSpace(line) != "" && !strings.Contains(squeeze(line), squeeze(was.logged)) {
			p.waiting = append(p.waiting, ExtractedCommand{Command: unclearInput, Redacted: true, hints: []string{line}, prompt: was.prompt.before, ran: true, exposed: true})
		}
		return
	}
	text, start, col := "", p.screen.lineStart(), was.prompt.col
	if row < start { // a command of several rows
		text, col = p.screen.span(row, col, start-1, -1)+"\n", 0
	} else {
		start = row
	}
	if text == "" {
		if rest := p.screen.restFrom(start, col, was.prompt, was.logged, true); rest.follows && squeeze(rest.text) == squeeze(was.logged) {
			return
		}
	}
	text = strings.TrimSpace(text + p.screen.restFrom(start, col, was.prompt, "", false).text)
	if text == "" || isMask(text) || squeeze(text) == squeeze(was.logged) || strings.Count(text, "\n") > strings.Count(was.logged, "\n") {
		return // more rows than that are the output
	}
	if strings.HasPrefix(squeeze(was.logged), squeeze(text)) {
		p.unconfirmed = was // a line of several rows is still being drawn
		return
	}
	overwritten := slices.ContainsFunc(was.kept, func(left string) bool { return strings.HasPrefix(squeeze(text), left) })
	if (was.blank || overwritten || isInterrupted(squeeze(text), was.typed) || strings.Contains(text, "\n") && strings.Contains(was.logged, "\n")) && !p.wasTyped(text) {
		// Nobody typed the rest. It can be the output of a job in the background, a suggestion, or what fish shows while it searches.
		p.waiting = append(p.waiting, ExtractedCommand{Command: unclearInput, Redacted: true, hints: []string{text}, prompt: was.prompt.before, ran: true, exposed: true})
		return
	}
	p.waiting = append(p.waiting, ExtractedCommand{Command: text + confirmedNote, also: []string{text}, prompt: was.prompt.before, ran: true})
}

// wasTyped reports whether someone has typed a line lately. Only keys count, because the screen can already have shown output to the right of
// the cursor when Enter came.
func (p *CommandParser) wasTyped(line string) bool {
	line = squeeze(line)
	return line == squeeze(p.line.String()) || slices.ContainsFunc(p.early, func(e earlyLine) bool { return line == string(e.letters) })
}

// startLine forgets the line, so that the next key starts another.
func (p *CommandParser) startLine() {
	p.waiting = append(p.waiting, p.lostPaste()...)
	p.line.reset()
	p.started, p.tentative, p.prompt, p.abandonedAt, p.pasted, p.wasShown = false, false, screenPos{}, -1, 0, false
	p.ctrlX, p.escaped, p.recalls, p.mixed = false, false, false, mixedText{}
	if was := p.mayHaveRun; was != nil {
		p.mayHaveRun = nil
		p.waiting = append(p.waiting, was.unknown())
	}
}

// enterLine works out what a line says when it is entered, and starts a new one.
func (p *CommandParser) enterLine() (commands []ExtractedCommand) {
	if mixed := p.mixed; mixed.found && !p.line.exact {
		defer func() {
			for i, c := range commands {
				commands[i] = mixed.mark(c)
			}
		}()
	}
	if !p.started || len(p.line.keys) == 0 {
		if at, ok, certain := p.filledIn(); ok {
			p.prompt, p.started, p.line.exact, p.line.keys = at, true, false, append(p.line.keys, '^', 'M')
			if !certain {
				text := p.shown().text
				p.startLine()
				p.lastEnter = time.Now()
				return []ExtractedCommand{{Command: unreadInput, hints: []string{text}, unread: true}}
			}
		}
	}
	trimmed := p.line.trimmed
	started, keys, exact, unsure, typed := p.started, string(p.line.keys), p.line.exact, p.line.unsure, p.line.String()
	indent := indentOf(string(p.line.text)) // String leaves it out
	shown, isShown, ahead := p.shown(), p.lineIsShown(), p.isBeforePrompt()
	if ahead || p.isNotShownAgain() {
		p.noEditorAt, p.noEditor = promptKey(p.prompts.last), true
	} else if p.atShell(p.prompt) && !restOfCommand.MatchString(p.prompt.before) && promptKey(p.prompt.before) != p.noEditorAt {
		p.noEditorAt = "" // this is another shell
	}
	if p.prompt.onText || !exact && !shown.atPrompt {
		// The screen also has old text there, or it only repeats the keys because no shell has read them yet.
		shown.known = false
	}
	if exact && typed != "" && isSensitivePromptLine(strings.TrimSuffix(shown.cursorLine, strings.TrimSpace(string(p.line.text[:p.line.cursor])))) {
		p.sensitive = true
	}
	sensitive, prompt, atShell, wasPasted := p.sensitive, p.prompt, p.atShell(p.prompt), p.pasted > 0
	inEditor := p.screen.fullScreen && !atShell && !(p.panes && shown.atPrompt)
	mayBeShell := inEditor && p.panes && len(squeeze(typed)) > 1 && p.screen.blankBelow(false) && (shown.cursorLine == "" || strings.Contains(squeeze(shown.cursorLine), squeeze(typed)))
	reacted := p.lastOutput.After(p.lineStarted)
	isCommand := exact && isShown && typed != "" || !exact && atShell && shown.known && shown.text != ""
	if isCommand && !sensitive && !prompt.onText && prompt.known && (!p.screen.fullScreen || atShell) {
		p.prompts.learn(prompt.before, typed)
		p.panes = p.panes || p.screen.fullScreen && atShell
	}
	if started {
		p.prompts.entered(prompt.before, typed)
	}
	p.entered = p.whereEntered()
	p.entered.noEditor = p.noEditor && p.noEditorAt != "" && !p.screen.reads() && !p.screen.fullScreen && (p.entered.atShell || shown.atPrompt || ahead)
	if atShell && !p.screen.fullScreen {
		p.screen.pastes = false // the shell turns this off before it runs anything, unless the connection to it has broken off
	}
	p.prompt.severalRows = false                // the log gets an entry for it now
	p.entered.fillsNext = recallsHistory(typed) // with histverify, the shell shows what it stands for first
	if !sensitive && exact && isShown {
		p.entered.command = typed
	} else if !sensitive && shown.known && shown.atPrompt {
		p.entered.command = shown.text
	}
	p.startLine()
	p.sensitive = false
	p.lastEnter = time.Now()

	at := ""
	if prompt.known {
		at = prompt.before
	}
	one := func(command string, also ...string) []ExtractedCommand {
		return []ExtractedCommand{{Command: command, also: also, prompt: at, indent: indent}}
	}
	hidden := func(text string, unread bool) []ExtractedCommand {
		p.line.forget()
		return []ExtractedCommand{{Command: text, Redacted: true, also: []string{typed}, hints: []string{shown.text}, unread: unread, indent: indent}}
	}
	if !started || keys == "" {
		return nil
	}
	if sensitive {
		if typed == "" && shown.text == "" {
			return nil
		}
		commands := hidden(redactedInput, false) // even if it is shown, because a password must not stay in the log for good
		commands[0].exposed = isShown && typed != "" || !exact && shown.text != "" && !isMask(shown.text)
		return commands
	}
	if inEditor && p.panes && prompt.onText && typed != "" { // the host may have been late to show the line before, at the prompt of a shell
		return []ExtractedCommand{{Command: unreadInput, hints: []string{typed}, unread: true, onlyIfFlagged: true}}
	}
	if inEditor {
		// An editor or a pager. Its lines are not commands, except those that it runs itself.
		if exact && shown.cursorLine == typed && isEditorCommand(typed) {
			return one(typed)
		}
		if mayBeShell && !p.reported { // in tmux, with a prompt that nobody has used before
			p.reported = true
			return []ExtractedCommand{{Command: unreadInput, also: []string{typed}, unread: true, indent: indent}}
		}
		if mayBeShell { // the log has said it once, but the rules have to see every line
			return []ExtractedCommand{{Command: unreadInput, hints: []string{typed}, unread: true, onlyIfFlagged: true}}
		}
		return nil
	}
	if atShell {
		p.reported = false
	}
	// Only the shell knows for sure that this is not part of the line.
	aside := []string{shown.suggested, shown.old, shown.text + " " + shown.old}
	note := ""
	if shown.unsure {
		note = goesOnNote
	}

	switch {
	case ahead: // the shell runs it now, unless a program has taken it, such as one that reads the six digits of a code
		commands := hidden(unclearInput, false)
		commands[0].exposed = true
		return commands
	case exact && isShown && strings.Contains(typed, "\n"): // pasted, so all of it runs now
		var lines []ExtractedCommand
		for _, line := range strings.Split(typed, "\n") {
			indent := indentOf(line)
			if line = strings.TrimSpace(line); line != "" {
				lines = append(lines, ExtractedCommand{Command: line, indent: indent, follows: len(lines) > 0})
			}
		}
		if len(lines) > 0 {
			lines[0].prompt = at
		}
		return lines
	case exact && isShown:
		if typed == "" {
			return nil
		}
		if shown.atPrompt && !trimmed && !prompt.onText && squeeze(shown.text) != squeeze(typed) {
			if !shown.known {
				return []ExtractedCommand{{Command: unreadInput, also: []string{typed, shown.text}, unread: true}}
			}
			return one(shown.text+mismatchedNote, shown.text, typed)
		}
		if shown.known && squeeze(shown.text) == squeeze(typed) && !prompt.severalRows {
			typed = shown.text // only the spaces can differ, and the screen is right about those
		}
		if atShell && !strings.HasSuffix(strings.TrimSpace(prompt.before), ">") && recallsHistory(typed) { // only the shell knows which earlier command this stands for
			return []ExtractedCommand{{Command: typed, also: []string{typed}, unread: true, prompt: at}}
		}
		return one(typed)
	case !shown.known:
		if typed == "" && exact {
			return nil
		}
		if exact && shown.atPrompt && !prompt.onText && shown.text != "" && strings.HasSuffix(squeeze(typed), squeeze(shown.text)) {
			return one(shown.text, typed)
		}
		// The rest of the line on the screen may be anything, so it is checked but not logged.
		return []ExtractedCommand{{Command: unreadInput, also: []string{typed}, hints: []string{shown.text}, unread: true, indent: indent}}
	case shown.text == "" || isMask(shown.text):
		if typed == "" && !exact && shown.old != "" {
			return []ExtractedCommand{{Command: unreadInput, hints: aside, unread: true, onlyIfFlagged: true}}
		}
		if typed == "" && (exact || reacted) {
			return nil // for example, Up and then Down
		}
		commands := hidden(hiddenInput, !exact)
		commands[0].exposed = atShell && p.prompts.knows(prompt.before)
		return commands
	case strings.Contains(squeeze(shown.text), squeeze(keys)) && (exact || squeeze(keys) != squeeze(typed)):
		// The host shows the keys themselves, so nothing has acted on them yet, or nothing will.
		switch {
		case !exact:
			return []ExtractedCommand{{Command: unreadInput + " keys: " + keys, also: []string{typed, shown.text}, unread: true}}
		case typed == "":
			return one(shown.text)
		}
		return one(typed, shown.text)
	case !exact && wasPasted: // and then edited
		var lines []ExtractedCommand
		for _, line := range strings.Split(shown.text, "\n") {
			indent := indentOf(line)
			if line = strings.TrimSpace(line); line != "" {
				lines = append(lines, ExtractedCommand{Command: line, indent: indent, follows: len(lines) > 0})
			}
		}
		if len(lines) > 0 {
			lines[0].prompt = at
			if last := &lines[len(lines)-1]; unsure { // in a pane, a row can end in the middle of a word
				last.hints = append(aside, typed)
			} else {
				last.also, last.hints = []string{typed}, aside
			}
		}
		return lines
	case !exact && unsure:
		return []ExtractedCommand{{Command: shown.text + note, also: []string{shown.text}, hints: append(aside, typed), prompt: at}}
	case !exact: // everything that was typed is still there, even if a slow screen does not show it yet
		return []ExtractedCommand{{Command: shown.text + note, also: []string{typed, shown.text}, hints: aside, prompt: at}}
	case strings.Contains(shown.before, "\n"):
		// Something else wrote to the screen while the line was typed, such as a job in the background.
		if !prompt.severalRows && isInterrupted(squeeze(shown.text), squeeze(typed)) {
			commands := one(typed)
			commands[0].hints = []string{shown.text} // the shell can have written the other rows too, as for an abbreviation
			return commands
		}
		p.line.forget()
		return []ExtractedCommand{{Command: hiddenInput, Redacted: true, also: []string{typed}, unread: true}}
	case squeeze(typed) == squeeze(shown.text):
		return one(typed) // only the cursor is somewhere else
	case strings.HasPrefix(squeeze(typed), squeeze(shown.text)):
		return hidden(hiddenInput, false) // the host stopped showing the keys part of the way, as for a password
	case len(shown.text) >= 8 && strings.ContainsAny(shown.text[:1]+shown.text[len(shown.text)-1:], "<>") &&
		strings.Contains(squeeze(typed), squeeze(strings.Trim(shown.text, "<>"))):
		return one(typed) // a simple terminal shows only part of a long line, and marks where it goes on
	case squeeze(keys) == squeeze(typed) && isInterrupted(squeeze(shown.text), squeeze(typed)):
		return one(typed, shown.text) // the screen has more in one place, which can be the output of a job in the background
	}
	return one(shown.text+mismatchedNote, shown.text, typed)
}

// indentOf returns the space at the start of a line.
func indentOf(line string) string {
	return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
}

// isInterrupted reports whether some text is what was typed, with something else in one place in the middle.
func isInterrupted(shown, typed string) bool {
	if typed == "" || len(shown) <= len(typed) {
		return false
	}
	same := 0
	for same < len(typed) && shown[same] == typed[same] {
		same++
	}
	return strings.HasSuffix(shown, typed[same:])
}

// recallsHistory reports whether bash or zsh would replace a part of the line with an earlier command, as in "!!".
func recallsHistory(line string) bool {
	quoted, escaped := false, false
	for i, r := range line {
		switch {
		case escaped:
			escaped = false
		case r == '\'':
			quoted = !quoted
		case quoted:
		case r == '\\':
			escaped = true
		case r == '!' && i+1 < len(line) && (line[i+1] >= 'a' && line[i+1] <= 'z' || line[i+1] >= 'A' && line[i+1] <= 'Z' ||
			line[i+1] >= '0' && line[i+1] <= '9' || strings.IndexByte("!?#$*^-", line[i+1]) >= 0):
			return true
		}
	}
	return strings.HasPrefix(line, "^") && strings.Count(line, "^") > 1
}

// whereEntered notes what the screen shows when a line is entered.
func (p *CommandParser) whereEntered() enteredLine {
	s, at := p.screen, p.prompt
	if !p.started { // only Enter, as for a blank line between two pasted commands
		at = s.cursor()
	}
	return enteredLine{row: s.cursorRow(), scrolls: s.scrolls, atShell: p.atShell(at), text: s.span(s.lineStart(), s.paneLeft(), s.row, s.cursorCol())}
}

// partOfLine logs the start of a very long line and keeps the end of it.
func (p *CommandParser) partOfLine() []ExtractedCommand {
	typed, isShown := p.line.String(), p.lineIsShown()
	defer func() { p.pasted = 0 }()
	keep := func(line []rune) []rune {
		n := copy(line, line[max(0, len(line)-lineOverlap):])
		clear(line[n:])
		return line[:n]
	}
	p.line.text, p.line.keys, p.line.trimmed = keep(p.line.text), keep(p.line.keys), true
	p.line.cursor = min(p.line.cursor, len(p.line.text))
	switch {
	case typed == "":
		return nil
	case !p.atShell(p.prompt):
		return []ExtractedCommand{{Command: unclearInput, Redacted: true, also: []string{typed}, exposed: true}}
	case p.sensitive:
		return []ExtractedCommand{{Command: redactedInput, Redacted: true, also: []string{typed}}}
	case !isShown:
		return []ExtractedCommand{{Command: hiddenInput, Redacted: true, also: []string{typed}}}
	}
	return []ExtractedCommand{{Command: typed}}
}

// isMask reports whether a password prompt is showing one symbol for each key.
func isMask(shown string) bool {
	symbols := squeeze(shown)
	first, _ := utf8.DecodeRuneInString(symbols)
	return symbols != "" && strings.ContainsRune("*•●·", first) && strings.Trim(symbols, string(first)) == ""
}
