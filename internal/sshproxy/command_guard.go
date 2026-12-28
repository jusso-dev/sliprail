package sshproxy

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// CommandGuard logs the commands run in one session and applies the command rules to them.
type CommandGuard struct {
	pam      *pam.Service
	audit    *audit.Logger
	recorder *Recorder
	identity audit.Entry // who, where, and which session; copied into every event
	tier     int

	mu      sync.Mutex
	parser  *CommandParser
	seq     int
	unsaved int        // commands that could not be logged. The session ends then, and they do not run
	queue   []logEntry // held back until the host shows what they were
	hidden  int        // how many lines in a row the log could not show
	quiet   int        // how many of the lines in a row that it left out call for an alert
	failed  error      // a problem with writing to the log that Input has not reported yet
	onFail  func()     // see OnFailure
	ended   bool       // Finish was called
	timer   bool       // flush will run

	unfinished     string // earlier lines of a command that continues
	late           bool   // the screen never showed the last of them, so the next line can seem to be at the prompt before it
	statement      string // the lines so far of a statement that is not finished
	withoutRemarks string // the same as a shell sees it
	statementAt    string // the prompt at which it began, if known
	script         []byte // commands piped to a shell that may not be sent yet
	scriptChecked  int    // how much of that has been checked
	dataTail       []byte // the end of the last line sent to another program
}

// BlockedCommand describes a command that a rule refused to let through.
type BlockedCommand struct {
	RuleID string
	Reason string
}

func (b *BlockedCommand) String() string {
	return fmt.Sprintf("A rule blocks this command (%s): %s", b.RuleID, b.Reason)
}

// NewCommandGuard creates a guard for one session. The identity entry supplies the actor, target,
// session, grant, and client address for each audit event, and any details to add to all of them.
func NewCommandGuard(pamSvc *pam.Service, auditLog *audit.Logger, recorder *Recorder, identity audit.Entry, targetTier int) *CommandGuard {
	return &CommandGuard{pam: pamSvc, audit: auditLog, recorder: recorder, identity: identity, tier: targetTier, parser: NewCommandParser()}
}

// OnFailure sets what ends the session if a line cannot be logged while nobody types. Lines that were typed early have their Enter by
// then, so the host would run the rest of them too.
func (g *CommandGuard) OnFailure(end func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.onFail = end
}

func (g *CommandGuard) reportFailure() {
	if g.failed != nil && g.onFail != nil {
		go g.onFail() // it can wait for something that waits for the guard
		g.onFail = nil
	}
}

// ObserveOutput lets the guard notice password prompts, so that what is typed next is not logged.
func (g *CommandGuard) ObserveOutput(data []byte) {
	g.parser.ObserveOutput(data) // has a lock of its own, because Input waits for output
	if !g.mu.TryLock() {
		return // Input is running, and picks up whatever is new
	}
	defer g.mu.Unlock()
	if commands, any := g.parser.news(); any {
		_, err := g.checkAll(commands)
		g.failed = errors.Join(g.failed, err, g.writeQueue(false))
		g.reportFailure()
	}
}

// flush logs the lines that have become clear, and alerts that have waited long enough, also while nobody types and
// the host is silent. It runs again as long as lines are waiting.
func (g *CommandGuard) flush() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ended {
		return
	}
	g.failed = errors.Join(g.failed, g.writeQueue(false))
	g.reportFailure()
	if g.timer = len(g.queue) > 0; g.timer {
		time.AfterFunc(flushEvery, g.flush)
	}
}

const flushEvery = 500 * time.Millisecond

// Resize tells the guard how large the terminal is.
func (g *CommandGuard) Resize(cols, rows int) { g.parser.Resize(cols, rows) }

// Finish logs a line that may have run just before the session ended. Call it before the recording is sealed.
func (g *CommandGuard) Finish() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ended = true
	_, err := g.checkAll(g.parser.Finish())
	if err = errors.Join(g.failed, err, g.writeQueue(true)); err != nil {
		log.Printf("session %s: the last command could not be logged: %v", g.identity.SessionID, err)
	}
}

// ErrNotSent wraps an error from the function that Input uses to send keys to the host.
var ErrNotSent = errors.New("could not send to the host")

// Input logs and checks what is typed in a terminal, and sends it on. The keys of a line are sent first, and
// Enter only once the screen shows the line and it has been checked. A non-nil result means that a command was
// blocked, and that its Enter was not sent.
func (g *CommandGuard) Input(data []byte, send func([]byte) error) (*BlockedCommand, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.reportFailure() // of a line from before, which these keys do not say
	if err := errors.Join(g.failed, g.writeQueue(false)); err != nil {
		return nil, err
	}
	g.parser.startInput()
	var ready []byte
	flush := func() error {
		if len(ready) == 0 {
			return nil
		}
		if err := send(ready); err != nil {
			return fmt.Errorf("%w: %w", ErrNotSent, err)
		}
		ready = nil
		g.parser.keysSent()
		return nil
	}
	lineStart := 0
	for i := range data {
		runs := g.parser.runs(data[i])
		if runs {
			if len(ready) > lineStart || g.parser.mayBeFilledIn() {
				if err := flush(); err != nil {
					return nil, err
				}
			}
			g.parser.waitForEcho(func() { g.failed = errors.Join(g.failed, g.writeQueue(false)) })
			if g.failed != nil { // the session ends, so this line must not run
				ready = ready[:min(lineStart, len(ready))]
				return nil, errors.Join(g.failed, flush())
			}
		}
		if blocked, err := g.checkAll(g.parser.FeedInput(data[i : i+1])); blocked != nil || err != nil {
			g.parser.blocked()
			ready = ready[:min(lineStart, len(ready))]
			return blocked, errors.Join(err, flush())
		}
		ready = append(ready, data[i])
		if !isEnter(rune(data[i])) && data[i] != 0x0f || !runs { // Enter inside pasted text does not end the line
			continue
		}
		lineStart = len(ready)
		if rest := data[i+1:]; hasEditingKeys(rest) || len(rest) > 0 && g.parser.waitsForPrompt() {
			// The next line can only be read if it is clear where it starts.
			if err := flush(); err != nil {
				return nil, err
			}
			lineStart = 0
			g.parser.waitForAnswer()
		}
	}
	return nil, flush()
}

// hasEditingKeys reports whether the next line of some keys uses more than plain typing.
func hasEditingKeys(keys []byte) bool {
	if end := bytes.IndexAny(keys, "\r\n"); end >= 0 {
		keys = keys[:end]
	}
	return bytes.ContainsFunc(bytes.TrimLeft(keys, "\t"), func(r rune) bool { return r < 0x20 || r == 0x7f })
}

func (g *CommandGuard) checkAll(commands []ExtractedCommand) (blocked *BlockedCommand, err error) {
	for _, c := range commands {
		if blocked, err = g.checkLine(c); blocked != nil || err != nil {
			return blocked, err
		}
	}
	return nil, nil
}

// Command checks a complete command that was not typed interactively.
func (g *CommandGuard) Command(command string) (*BlockedCommand, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.check(command, false)
}

// Count returns how many commands have been logged.
func (g *CommandGuard) Count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.seq - g.unsaved
}

// check applies the rules to a command, logs it, and reports whether a rule stopped it. The rules also see any
// other readings of the command. Those are not logged.
func (g *CommandGuard) check(command string, redacted bool, also ...string) (*BlockedCommand, error) {
	return g.checkLine(ExtractedCommand{Command: command, Redacted: redacted, also: also})
}

func (g *CommandGuard) checkLine(c ExtractedCommand) (*BlockedCommand, error) {
	if c.checked {
		return g.enqueue(logEntry{command: c.Command, ran: c.ran})
	}
	// Without the rules, a command that should be blocked could get through.
	rules, err := g.pam.ListCommandPolicies(context.Background())
	if err != nil {
		return nil, fmt.Errorf("load command rules: %w", err)
	}
	readings := c.also
	if !c.Redacted && !c.unread {
		readings = append([]string{c.Command}, c.also...)
	}
	isNew := g.isNewCommand(c.prompt)
	stale := isNew && g.late
	if isNew && !stale {
		if g.unfinished != "" { // the prompt for the rest of a command can be set to look like the usual one
			for _, reading := range readings {
				c.hints = append(slices.Clone(c.hints), g.unfinished+reading)
			}
		}
		g.unfinished, g.statement = "", ""
	}
	var v verdict
	consider := func(found verdict) {
		if found.kill && !v.kill || found.flagged && !v.flagged {
			v = found
		}
	}
	for _, reading := range readings {
		// A line that ends in a backslash continues on the next one.
		consider(g.judge(g.unfinished+c.indent+reading, rules))
		if g.unfinished != "" && (c.prompt == "" && !c.follows || stale) {
			consider(g.judge(reading, rules)) // the line before can have been for another program, and must not hide this one
		}
		consider(g.judgeAcrossLines(reading, rules))
	}
	for _, hint := range c.hints {
		for _, text := range []string{hint, g.unfinished + hint} {
			found := g.judge(text, rules)
			found.kill = false
			consider(found)
		}
	}
	v.kill = v.kill && !c.ran
	if c.unread && !c.checkOnly && !c.onlyIfFlagged && !v.flagged && g.canBlock(rules) {
		v = verdict{flagged: true, ruleID: "unreadable-command", reason: "Sliprail could not tell what this ran. Check the recording."}
	}
	if c.onlyIfFlagged && g.late && len(c.hints) == 1 {
		g.unfinished = unfinishedPart(g.unfinished + c.hints[0])
	}
	if c.onlyIfFlagged && !v.flagged {
		return nil, nil
	}
	if c.checkOnly && !v.kill {
		if c.continues {
			g.remember(c.indent + readings[0])
		}
		return nil, nil
	}
	if !c.Redacted && len(readings) > 0 {
		if g.statement == "" {
			g.statementAt = c.prompt
		}
		line := readings[0]
		for _, note := range []string{mismatchedNote, goesOnNote, mixedNote} {
			line = strings.TrimSuffix(line, note)
		}
		if stale {
			if g.statement = ""; len(c.also) > 0 {
				line = c.also[len(c.also)-1] // the screen still has the line before
			}
		}
		g.remember(c.indent + line)
		g.late = stale && g.unfinished != ""
	} else if len(readings) > 0 {
		g.remember(c.indent + readings[0]) // the host was too late to show it, but the shell has it all the same
		g.late = g.unfinished != "" || g.statement != ""
	}
	if g.hidden++; !c.Redacted {
		g.hidden = 0
	}
	if c.Redacted && !v.flagged && (c.exposed || g.hidden > maxHiddenLines) {
		v = g.leaveOut("The log leaves out what was typed here, because the host asked for a secret or did not show it. That can also hide a command, so check the recording.")
	}
	return g.enqueue(logEntry{command: c.Command, redacted: c.Redacted, verdict: v, early: c.early, ran: c.ran})
}

// maxHiddenLines is how many answers in a row may be hidden without an alert. Changing a password takes three.
const maxHiddenLines = 3

const lineNotLogged = "line-not-logged"

// leaveOut is the alert for a line that the log leaves out. Without it, someone could keep commands out of the log. If
// there are more in a row, as when someone types a file into a program, only the 4th, 16th, 64th and so on get another.
func (g *CommandGuard) leaveOut(reason string) verdict {
	g.quiet++
	for n := g.quiet; n > 1; n /= 4 {
		if n%4 != 0 {
			return verdict{}
		}
	}
	v := verdict{flagged: true, ruleID: lineNotLogged, reason: reason, severity: "medium"}
	if g.quiet == 1 {
		v.reason += " It can leave out the lines right after it too."
	} else {
		v.reason += fmt.Sprintf(" These are %d lines in a row now.", g.quiet)
	}
	if g.quiet >= manyLeftOut {
		v.severity = "high"
	}
	return v
}

// manyLeftOut is how many lines in a row the log may leave out before the alert gets a high severity.
const manyLeftOut = 16

// unfinishedPart returns what a shell keeps of a line that ends in a backslash, because the command goes on with the next line.
func unfinishedPart(line string) string {
	rest, continues := strings.CutSuffix(line, `\`)
	if before := strings.TrimRight(rest, `\`); !continues || (len(rest)-len(before))%2 != 0 || len(rest) > maxScriptLine { // two of them are only a letter
		return ""
	}
	return rest
}

// remember keeps the lines of a command that is not finished, so that the rules can see all of it.
func (g *CommandGuard) remember(line string) {
	g.unfinished = unfinishedPart(g.unfinished + line)
	statement := g.statement + line + "\n"
	g.statement = ""
	if len(statement) > maxStatement {
		return
	}
	if unfinished, plain := isUnfinished(statement, g.statementAt); unfinished {
		g.statement, g.withoutRemarks = statement, plain
	}
}

// isNewCommand reports whether a line at this prompt starts a new command. A shell that waits for the rest of one
// shows another prompt, such as "> ".
func (g *CommandGuard) isNewCommand(prompt string) bool {
	return mainPrompt.MatchString(prompt) || strings.Trim(prompt, "> ") != "" && prompt == g.statementAt && !restOfCommand.MatchString(prompt)
}

const maxStatement = 8 << 10

var (
	// A database client can also end its prompt with "#", as in "prod=# ".
	mainPrompt   = regexp.MustCompile(`(^|[^-=*!^'"($])[$%#❯»λ➜]\s*$|^\s*[❯»λ➜▶→]\s`)
	sqlStatement = regexp.MustCompile(`(?i)^\s*(select|insert|update|delete|drop|alter|create|truncate|grant|revoke|merge)\b`)
	sqlCall      = regexp.MustCompile(`(?i)^\s*(call|exec|with)\b`) // the names of shell commands too
)

// isUnfinished reports whether a shell or a database client would wait for more: a quotation mark is still open, the line ends in a pipe or
// "&&", or a line of SQL has no semicolon yet. The prompt tells which of them it is, if it is known. It also returns the text without
// remarks, because the shell does not see them.
func isUnfinished(text, prompt string) (unfinished bool, plain string) {
	inShell := mainPrompt.MatchString(prompt)
	comments := prompt == "" || inShell
	comment, last, operator := false, ' ', ""
	var kept strings.Builder
	var quote rune
	escaped := false
	for _, r := range text {
		before := last
		last = r
		if comment = comment && r != '\n' || !comment && comments && r == '#' && quote == 0 && !escaped && unicode.IsSpace(before); comment {
			continue // an apostrophe in a remark is only that, and a pipe before it still waits for the next line
		}
		kept.WriteRune(r)
		switch {
		case comments && quote == 0 && !escaped && (r == '|' || r == '&'):
			operator += string(r)
			continue
		case unicode.IsSpace(r) && !escaped && quote == 0:
			continue
		case escaped:
			escaped = false
		case r == '\\' && quote != '\'':
			escaped = true
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"' || r == '`':
			quote = r
		}
		operator = ""
	}
	isSQL := !inShell && (sqlStatement.MatchString(text) || prompt != "" && sqlCall.MatchString(text))
	waits := operator == "|" || operator == "||" || operator == "|&" || operator == "&&"
	return quote != 0 || waits || isSQL && !strings.HasSuffix(strings.TrimSpace(text), ";"), kept.String()
}

// judgeAcrossLines finds a rule that matches a line together with the ones before it, as in a statement that is
// typed over several lines. Lines stay separate, so ".*" in a rule does not reach from one to the next.
func (g *CommandGuard) judgeAcrossLines(line string, rules []pam.CommandPolicy) (v verdict) {
	if g.statement == "" {
		return v
	}
	for _, rule := range rules {
		if !rule.Enabled || g.tier > rule.MaxEAMTier {
			continue
		}
		re, err := compilePolicyRegex(rule.Pattern)
		if err != nil {
			continue
		}
		for _, before := range []string{g.statement, g.withoutRemarks} {
			for _, match := range re.FindAllStringIndex(before+line, -1) {
				if match[0] < len(before)-1 && match[1] > len(before) {
					found := verdict{flagged: true, kill: rule.Action == pam.PolicyActionKill, ruleID: rule.Name, reason: rule.Reason}
					if found.kill {
						return found
					}
					v = found
				}
			}
		}
	}
	return v
}

// canBlock reports whether any rule could have stopped a command on this target.
func (g *CommandGuard) canBlock(rules []pam.CommandPolicy) bool {
	return slices.ContainsFunc(rules, func(r pam.CommandPolicy) bool {
		return r.Enabled && r.Action == pam.PolicyActionKill && g.tier <= r.MaxEAMTier
	})
}

type verdict struct {
	flagged, kill  bool
	ruleID, reason string
	severity       string // of the alert, if it is not high
}

func (g *CommandGuard) judge(command string, rules []pam.CommandPolicy) (v verdict) {
	v.flagged, v.kill, v.ruleID, v.reason = EvaluateCommandPolicyWithCustom(command, false, g.tier, rules)
	return v
}

// judgeBlocking applies only the rules that end a session. It is quick enough for the lines of a large file.
func (g *CommandGuard) judgeBlocking(text string, rules []pam.CommandPolicy) (v verdict) {
	text = strings.TrimSpace(text)
	if text == "" {
		return v
	}
	normalised := NormaliseCommandForPolicy(text)
	for _, r := range rules {
		if !r.Enabled || r.Action != pam.PolicyActionKill || g.tier > r.MaxEAMTier {
			continue
		}
		if re, err := compilePolicyRegex(r.Pattern); err == nil && matchesCommand(re, text, normalised) {
			return verdict{flagged: true, kill: true, ruleID: r.Name, reason: r.Reason}
		}
	}
	return v
}

// logEntry is a command on its way to the log.
type logEntry struct {
	seq      int
	command  string
	redacted bool
	verdict  verdict
	elapsed  float64
	entered  time.Time
	ran      bool // the shell has run it already
	early    int  // the number that the parser gave the line, if it cannot say yet whether it is a secret
}

// enqueue logs a command, as soon as it is clear what it is, and reports whether a rule stopped it.
func (g *CommandGuard) enqueue(entry logEntry) (*BlockedCommand, error) {
	g.seq++
	entry.seq, entry.elapsed, entry.entered = g.seq, g.recorder.ElapsedSeconds(), time.Now()
	if v := entry.verdict; v.kill {
		return &BlockedCommand{RuleID: v.ruleID, Reason: v.reason}, g.write(entry)
	}
	if entry.early == 0 {
		return nil, errors.Join(g.writeQueue(false), g.write(entry))
	}
	g.queue = append(g.queue, entry)
	if !g.timer {
		g.timer = true
		time.AfterFunc(flushEvery, g.flush)
	}
	return nil, g.writeQueue(false)
}

// writeQueue logs the waiting lines that have become clear. Each keeps its number, so the log stays in the order in
// which they were entered. With last set, it logs all of them.
func (g *CommandGuard) writeQueue(last bool) (err error) {
	waiting := g.queue
	g.queue = nil
	for _, entry := range waiting {
		alert := entry.verdict.flagged && time.Since(entry.entered) >= earlyTimeout // it cannot wait any longer
		why, decided := g.parser.fate(entry.early, alert, last)
		if !decided {
			g.queue = append(g.queue, entry)
			continue
		}
		if why != notLeftOut {
			reason := "It was not clear whether this was a command or the answer to a question, such as a password, so the log leaves it out. Check the recording."
			entry.command, entry.redacted = unclearInput, true
			if why == mayBeSecret {
				entry.command, reason = redactedInput, "This was typed before the host asked for a secret, so the log leaves it out. Check the recording."
			}
			if !entry.verdict.flagged {
				entry.verdict = g.leaveOut(reason)
			}
		}
		err = errors.Join(err, g.write(entry))
	}
	return err
}

func (g *CommandGuard) write(entry logEntry) error {
	command, v := pam.PrintableCommand(entry.command), entry.verdict
	if !entry.redacted {
		g.quiet = 0
	}
	events := []audit.Entry{g.event("session.command", "success", "", "", map[string]any{"seq": entry.seq, "elapsed_seconds": entry.elapsed,
		"command": command, "redacted": entry.redacted, "flagged": v.flagged, "flag_rule": v.ruleID, "policy_killed": v.kill})}
	alert := map[string]any{"seq": entry.seq, "elapsed_seconds": entry.elapsed, "rule_id": v.ruleID, "command": command}
	switch {
	case v.flagged && v.kill:
		events = append(events, g.event("session.policy_killed", "refused", "critical", v.reason, alert))
	case v.flagged:
		events = append(events, g.event("session.command_flagged", "success", cmp.Or(v.severity, "high"), v.reason, alert))
	}
	if g.audit == nil {
		events = nil
	}
	if err := g.pam.RecordCommand(context.Background(), g.identity.SessionID, entry.seq, entry.elapsed, command, entry.redacted, v.flagged, v.reason, events...); err != nil {
		if entry.early == 0 && !entry.ran { // one that was typed early can have run, so the evidence must not look complete
			g.unsaved++
		}
		return err
	}
	if !v.flagged {
		return nil
	}
	if v.kill {
		_ = g.recorder.WriteMarker(fmt.Sprintf("Blocked, and the session ended: %s (%s)", v.reason, v.ruleID))
		return nil
	}
	alerts := "Alert"
	if g.recorder.ElapsedSeconds()-entry.elapsed > 0.5 { // the alert had to wait, so other lines can have come in between
		alerts = "Alert about the line entered at " + formatElapsed(entry.elapsed)
	}
	_ = g.recorder.WriteMarker(fmt.Sprintf("%s: %s (%s)", alerts, v.reason, v.ruleID))
	return nil
}

// event is an audit event about this session.
func (g *CommandGuard) event(action, outcome, severity, reason string, details map[string]any) audit.Entry {
	e := g.identity
	maps.Copy(details, g.identity.Details)
	e.Action, e.Outcome, e.Severity, e.Reason, e.Details = action, outcome, severity, reason, details
	return e
}

func (g *CommandGuard) record(action, outcome, severity, reason string, details map[string]any) error {
	if g.audit == nil {
		return nil
	}
	_, err := g.audit.Record(context.Background(), g.event(action, outcome, severity, reason, details))
	return err
}

// TerminationNotice is the message shown to an operator whose session was ended for them.
func TerminationNotice(by, reason string) string {
	return formatTerminationBanner(by, reason)
}

// WriteInput records input sent to a command that has no terminal, such as a piped script. Terminal
// input is not recorded this way, because a terminal echoes what may be shown and hides passwords.
func (r *Recorder) WriteInput(data []byte) error {
	if r == nil || len(data) == 0 {
		return nil
	}
	return r.writeEvent("i", strings.ToValidUTF8(string(data), "\uFFFD"), true)
}

// atEndOfInput reports whether the line that was typed last is still at the cursor, whether the cursor is at something like a prompt while
// nobody has entered that line, and whether a program fills the screen.
func (g *CommandGuard) atEndOfInput() (now endScreen) {
	p := g.parser
	p.mu.Lock()
	defer p.mu.Unlock()
	// The line must still be where it began. Otherwise the last key can only look as if it was there, as in "Delete it? Y/n: y". The
	// prompt of a shell to the left of it says enough, also if it is another one than before, as after cd.
	typed := p.started && p.line.String() != ""
	if keys := string(p.line.keys); !typed && strings.Contains(keys, "^U") && strings.Trim(keys, "^DU") == "" {
		p.line.reset() // only endOfInput typed here. Otherwise the next Ctrl-D looks as if it could run a line that nobody knows.
	}
	text := p.screen.upToCursor()
	now.lineOpen = typed && (p.shown().known && p.lineIsShown() && p.isAnswering() || p.isBehindPrompt() || p.shellWaits())
	// Nobody types "yes" or a number as a command, so a shell that is still starting does not have to get it whole.
	answer := visibleQuestion.MatchString(p.prompt.before) || strings.TrimSpace(p.prompt.before) == "" && earlyAnswer.MatchString(p.line.String())
	now.atPrompt = typed && (looksLikePrompt(text) || answer)
	now.program = p.screen.fullScreen || p.screen.showsPaneStatus() // tmux can do without the second screen
	if left := strings.TrimRight(text, "?"); !p.sensitive && looksLikePrompt(left) && p.prompts.provesShell(left) {
		now.marks = len(text) - len(left)
	}
	return now
}

// closingWord matches what ends a command of several lines, or the shell.
var closingWord = regexp.MustCompile(`^(done|fi|esac|end|endif|endsw|[})]|EO[A-Z]+|END|exit|logout)[;&]?$`)

// endsInCommand reports whether the line that was typed last can only be a command: it has several words or a path, or it ends a command of
// several lines. If a script ends there without a line break, the line gets one at once, as if the script had it. Whoever reads the line
// then gets both, the same as with ssh alone. A single word, a number or a few letters can also be keys for a program that asks something,
// and then Enter would answer its next question.
func (g *CommandGuard) endsInCommand() bool {
	p := g.parser
	p.mu.Lock()
	defer p.mu.Unlock()
	line := strings.TrimSpace(p.line.String())
	return p.started && !p.screen.fullScreen && !p.screen.showsPaneStatus() &&
		(strings.ContainsFunc(line, unicode.IsSpace) || strings.Contains(line, "/") || closingWord.MatchString(line))
}

// shellWaits reports whether a shell waits at its prompt, with nothing after it. A shell without a line editor has got the line, but does
// not show it again. If another program has taken the line, Enter only gives another prompt.
func (p *CommandParser) shellWaits() bool {
	if p.screen.fullScreen || p.sensitive {
		return false
	}
	at := p.screen.cursor().before
	if p.prompts.knows(at) && p.prompts.provesShell(at) || hasName(p.prompts.last) && p.prompts.endsWithLast(at) || p.standsBeforePrompt(p.screen.upToCursor()) {
		return true // not at a question that only ends like a short prompt, such as "> "
	}
	// A script of a single line arrives before the first prompt, which nobody has used yet.
	prompt, ok := afterLine(at, []rune(squeeze(p.line.String())))
	return ok && looksLikePrompt(prompt) && hasName(prompt) && p.prompts.provesShell(prompt)
}

// isAnswering reports whether a single key such as "y" or "c" was typed at a question or a prompt. Otherwise a slow program can be running that has
// not asked anything yet. If it reads only one key then, Enter would be the answer to its next question.
func (p *CommandParser) isAnswering() bool {
	left := p.prompt.before
	line := p.line.String()
	if utf8.RuneCountInString(line) != 1 && (!earlyAnswer.MatchString(line) || strings.TrimSpace(left) != "") {
		return true // but "yes" on an empty row came before its question
	}
	return p.atShell(p.prompt) || looksLikePrompt(left) || keyQuestion.MatchString(left)
}
