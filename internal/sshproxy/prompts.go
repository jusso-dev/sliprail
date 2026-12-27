package sshproxy

import (
	"maps"
	"regexp"
	"strings"
	"unicode"
)

// promptBook remembers the prompts at which someone has entered commands. The end of a prompt is only a hint that
// it is one, because people choose their own, and because a file or a progress report can end the same way.
type promptBook struct {
	last string          // the shell prompt that was used most recently
	used map[string]int  // how often each kind of prompt was used
	asks map[string]bool // text that a program showed before it asked for a secret

	at, line string // where the last line was entered, whatever that was, and the line
	asked    bool   // a question for a secret came after that
	emptied  bool   // the last command at a prompt with a name took the prompt away, as "PS1=" does
}

const (
	maxPromptRunes = 256
	maxPrompts     = 64
)

var (
	promptEnd   = regexp.MustCompile(`[$#%>❯»λ➜\x{e0b0}\x{e0b1}]\s*$`)
	promptStart = regexp.MustCompile(`^\s*[❯»λ➜▶→]\s|^\.\.\. +$`) // the last one is Python, waiting for the rest
	pythonRest  = regexp.MustCompile(`^\.\.\. +$`)                // since 3.13 it indents the next line by itself
	// progress matches the end of a progress report, such as "45%", "[ 45%]" or "[=====>", and of an arrow before a value,
	// as in "[name] => ". The prompt of a database client can be "sales=> ", and that of a shell "sam 12% ".
	progress = regexp.MustCompile(`(^|[\s\[(])\d+([.,]\d+)?\s?%[\])]?\s*$|#{4,}\s*$|^\s*#+$|={2,}>?\s*$|\S\s+[-=]>\s*$`)
	// account matches a prompt with a person, a host and a folder, such as "[root@esxi01:~] " or "sam@web1:/etc ". The target of
	// rsync looks the same, and ssh can ask for a password after it. So it has to be learned too, but it can be learned again
	// after output with "secret:".
	account = regexp.MustCompile(`^\[[\w.-]+@[\w.-]+[: ][^\]\s]+\] ?$|^[\w.-]+@[\w.-]+[: ][~/]\S* $`)
	// place matches a prompt of only a host and a folder, or only the time.
	place = regexp.MustCompile(`^[^\s:]+:[~/]\S* $|^\[?\d\d?:\d\d(:\d\d)?\]? $`)
)

// looksLikePrompt reports whether some text starts or ends the way that shell prompts do.
func looksLikePrompt(before string) bool {
	return !progress.MatchString(before) && (promptEnd.MatchString(before) || promptStart.MatchString(before))
}

// hasName reports whether a prompt says more than "# " or "> ". Those are at the start of other lines too.
func hasName(prompt string) bool {
	return strings.Contains(promptShape(prompt), "w") || prompt == ">>> "
}

// promptKey is what prompts are recognised by. Usually that is their shape. Text that is only words, or ends like a
// question, has to be the same, because that is what programs show too. So does a name and ">".
func promptKey(prompt string) string {
	shape := promptShape(prompt)
	switch {
	case pythonRest.MatchString(prompt):
		return ">>> "
	case shape == "", strings.TrimSpace(prompt) == "", isSensitivePromptLine(prompt):
		return ""
	case strings.Trim(shape, "w :?") == "" && !place.MatchString(prompt):
		return "=" + prompt
	case isClientPrompt(prompt):
		return "=" + prompt // another program can ask in the same way, as in "vault> "
	}
	return shape
}

// restOfCommand matches what shells show when a command goes on in the next line: "> ", or in zsh what it waits for, such as "for> ".
var restOfCommand = regexp.MustCompile(`^((for|foreach|while|until|repeat|if|then|else|elif|elif-then|case|select|function|quote|dquote|bquote|dollar-quote|errorquote|cmdsubst|mathsubst|procsubst|braceparam|pipe|errpipe|cmdand|cmdor|heredoc|heredocd|subsh|cursh|array|math|cond|always) ?)*> *$`)

// These match what database clients show when a statement goes on in the next line.
var (
	// psql: "sales=> " and then "sales-> ", or "sales(> " after an open bracket. A "*" says that a transaction is open.
	psqlPrompt = regexp.MustCompile("^(\\S+?)([-=*'\"$(^!])[*!?]?[>#] $")
	// mysql: "    -> ", or "    '> " after an open quotation mark.
	mysqlRest = regexp.MustCompile("^ {4}([-'\"`]|/\\*)> $")
	// sqlite3: "   ...> ", or "(x1...> " after an open bracket.
	sqliteRest = regexp.MustCompile("^( {3}|\\(x\\d|\\(\\.\\.|\\)x!|[;'\"`\\[] {2}|/\\* )\\.\\.\\.> $")
)

// restOfStatement reports whether a prompt is that of a client which waits for the rest of a statement. The last prompt that is known
// tells whether it is the same client, because a script can ask with "vault-> " too.
func restOfStatement(prompt, last string) bool {
	if mysqlRest.MatchString(prompt) || sqliteRest.MatchString(prompt) {
		return true
	}
	was, is := psqlPrompt.FindStringSubmatch(last), psqlPrompt.FindStringSubmatch(prompt)
	return was != nil && is != nil && was[1] == is[1] && is[2] != "="
}

// emptiesPrompt matches a command that leaves a shell without a prompt.
var emptiesPrompt = regexp.MustCompile(`(^|[;&]\s*)(export\s+)?(PS1|PROMPT|prompt)=(''|"")?\s*($|[;&])`)

// isClientPrompt matches the prompts of database clients and the like, such as "orders> ": only words, and then ">".
func isClientPrompt(prompt string) bool {
	shape := promptShape(prompt)
	return strings.HasSuffix(strings.TrimSpace(shape), ">") && strings.Trim(shape, "w :()[]>") == "" && !strings.ContainsAny(prompt, "/~")
}

// provesShell reports whether a prompt shows by itself that a shell reads the line after it. With nothing or only ">" to the left,
// or with a name and ">", it can as well be a script that asks for something. Then a shell must have used that prompt before.
func (b *promptBook) provesShell(prompt string) bool {
	if b.knows(prompt) {
		return true
	}
	if strings.TrimSpace(prompt) == "" { // a shell without a prompt. Where one with a prompt runs, this is something else
		return strings.TrimSpace(b.last) == "" || b.emptied
	}
	if strings.HasPrefix(promptKey(prompt), "=") && strings.TrimSpace(b.last) != "" { // only words, as in "What is your API token? "
		return false
	}
	return strings.Trim(strings.TrimSpace(prompt), ">›") != "" && !isClientPrompt(prompt) && !secretQuestion.MatchString(prompt)
}

// promptShape replaces each name in a prompt, so that it stays the same when the folder or the time changes.
func promptShape(prompt string) string {
	var b strings.Builder
	last := rune(0)
	for i, r := range prompt {
		if i > 4*maxPromptRunes {
			return ""
		}
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), strings.ContainsRune("_-.~/", r):
			r = 'w'
		case unicode.IsSpace(r):
			r = ' '
		case r == '❮': // some prompts turn round for the commands of vi
			r = '❯'
		}
		if (r == 'w' || r == ' ') && r == last {
			continue
		}
		b.WriteRune(r)
		last = r
	}
	return b.String()
}

// learn notes that a command was entered at a prompt. Text that does not look like one, such as "Connecting... ", is one
// only if it comes back directly after a command, and then someone enters something else. A program that tries again
// shows its text again too, but it gets the same answer.
func (b *promptBook) learn(prompt, line string) {
	key := promptKey(prompt)
	if account.MatchString(prompt) && prompt == b.at && line != b.line && !b.asked {
		delete(b.asks, key)
	}
	if key == "" || b.used[key] == 1 && !looksLikePrompt(prompt) && (promptKey(b.at) != key || b.line == line || b.asked) {
		return
	}
	if b.used == nil || len(b.used) >= maxPrompts && b.used[key] == 0 {
		b.used = map[string]int{}
	}
	b.used[key]++
	if hasName(prompt) && !restOfCommand.MatchString(prompt) { // the command is over, so "> " can be the question of a script again
		maps.DeleteFunc(b.used, func(key string, _ int) bool { return restOfCommand.MatchString(strings.TrimPrefix(key, "=")) })
	}
	if b.knows(prompt) && !pythonRest.MatchString(prompt) { // other lines end like that too, such as "Connecting... "
		b.last = prompt
	}
}

// entered notes where a line was entered.
func (b *promptBook) entered(at, line string) {
	if strings.TrimSpace(at) != "" {
		b.emptied = emptiesPrompt.MatchString(line)
	}
	b.at, b.line, b.asked = at, line, false
}

// knows reports whether commands have been entered at a prompt like this one.
func (b *promptBook) knows(prompt string) bool {
	key := promptKey(prompt)
	if looksLikePrompt(prompt) {
		return b.used[key] > 0
	}
	return b.used[key] > 1 && !b.asks[key]
}

// distrust notes that a question for a secret came after some text. So it is not a prompt, unless it looks like one. That
// stays so for the whole session: a script can show the same text for several hosts, and only some of them ask.
func (b *promptBook) distrust(text string) {
	if b.asks == nil || len(b.asks) >= maxPrompts {
		b.asks = map[string]bool{}
	}
	b.asks[promptKey(text)], b.asked = true, true
	if b.last == text && !looksLikePrompt(text) {
		b.last = ""
	}
}

// endsWithLast reports whether the last prompt that was used follows other text, such as output without a line break.
func (b *promptBook) endsWithLast(line string) bool {
	return strings.TrimSpace(b.last) != "" && len(line) > len(b.last) && strings.HasSuffix(line, b.last)
}

// split divides a line into a known prompt and the text after it, for example when the shell has filled in a
// command by itself. It returns false if there is no such prompt, or nothing after it.
func (b *promptBook) split(line string) (prompt, rest string, ok bool) {
	if b.last == "" || strings.HasSuffix(line, b.last) { // the prompt may follow output that did not end its line
		return "", "", false
	}
	if rest, found := strings.CutPrefix(line, b.last); found {
		return b.last, rest, strings.TrimSpace(rest) != ""
	}
	if promptEnd.MatchString(line) || b.knows(line) {
		return "", "", false
	}
	runes := 0
	for i, r := range line {
		if runes++; runes > maxPromptRunes {
			break
		}
		if end := i + len(string(r)); unicode.IsSpace(r) && b.knows(line[:end]) {
			return line[:end], line[end:], strings.TrimSpace(line[end:]) != ""
		}
	}
	return "", "", false
}
