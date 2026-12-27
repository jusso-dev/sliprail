package sshproxy

import (
	"strings"
	"time"
)

// mixedText notices what another program, such as a job in the background, writes into a line that someone is editing. The
// shell does not know about it, so the screen no longer shows what the shell runs. After a key such as Up, the screen is the
// only source for the line, so the log must say so.
//
// A shell changes the line only in answer to a key. So once it has answered the last one, any other change is not its own.
type mixedText struct {
	steady string   // the line up to the cursor, once the shell had answered
	wrote  bool     // the host has written more since
	found  bool     // and that changed the line
	before string   // the line before the first change
	added  []string // text that was added, without spaces
}

const (
	mixedNote = " [another program may have written a part of this]"
	// answerSpread is how long the answer to a key can go on after it has begun.
	answerSpread = time.Second
	// maxCompletion is how long a shell may take to complete a name, if nothing shows that it has answered.
	maxCompletion = 15 * time.Second
	maxMixed      = 8
)

// noteSteady is called before the host's output changes the screen.
func (p *CommandParser) noteSteady(now time.Time) {
	m := &p.mixed
	if m.wrote || !p.started || p.unsent || len(p.line.keys) == 0 || p.abandonedAt >= 0 || p.mayBeOver() || p.pasting() || !p.atShell(p.prompt) {
		return
	}
	limit := answerTimeout
	if p.line.lists {
		limit = maxCompletion
	}
	if now.Sub(p.lastKeys) < limit && (p.replyAt.IsZero() || now.Sub(p.replyAt) < max(answerSpread, 2*p.reaction)) {
		return
	}
	if p.line.asked && !p.gotAnswer() && now.Sub(p.lastKeys) < maxCompletion {
		return // it has only shown the letters before a key such as Tab
	}
	if text, ok := p.screen.typedAfter(p.prompt); ok {
		m.steady, m.wrote = squeeze(text), true
	}
}

// mayBeOver reports whether a key such as Escape-a may have run the line. A shell that marks where it reads says that it still does.
func (p *CommandParser) mayBeOver() bool {
	was := p.mayHaveRun
	return was != nil && !(was.reads && p.screen.pasteModes == was.modes)
}

// findMixed is called before the next key, when the host has written all it had to.
func (p *CommandParser) findMixed() {
	m := &p.mixed
	if !m.wrote {
		return
	}
	m.wrote = false
	if p.mayBeOver() {
		return
	}
	text, ok := p.screen.typedAfter(p.prompt)
	now := squeeze(text)
	added, isLonger := strings.CutPrefix(now, m.steady)
	typed := squeeze(string(p.line.text[:p.line.cursor]))
	switch {
	case ok && now == m.steady:
		return // for example, a prompt that was drawn again, or a suggestion after the cursor
	case ok && m.found && now == m.before: // the shell has drawn its line again
		m.found, m.added = false, nil
		return
	case ok && isLonger && strings.HasSuffix(typed, added) && !strings.HasSuffix(m.steady, typed):
		return // a slow host shows the keys only now
	case ok && p.line.lists && !strings.HasSuffix(typed, "...") && (strings.HasSuffix(m.steady, "...") || strings.HasSuffix(m.steady, "…")):
		return // zsh can show dots while it looks for names
	}
	if !m.found {
		m.found, m.before = true, m.steady
	}
	if ok && isLonger && len(m.added) < maxMixed {
		m.added = append(m.added, added)
	}
}

// mark says in the log that a line may hold something else too. The rules also check it without that.
func (m mixedText) mark(c ExtractedCommand) ExtractedCommand {
	if !m.found || c.Redacted || c.unread {
		return c
	}
	together, apart := c.Command, c.Command
	for _, text := range m.added {
		together, apart = withoutText(together, text, ""), withoutText(apart, text, " ")
	}
	c.also = append([]string{c.Command, together, apart}, c.also...)
	c.hints = append(c.hints, m.before)
	c.Command, c.unread = c.Command+mixedNote, true
	return c
}

// withoutText takes some text out of a line, whatever the spaces in it.
func withoutText(line, text, instead string) string {
	want, letters, at := []rune(text), []rune{}, []int{}
	all := []rune(line)
	for i, r := range all {
		if squeeze(string(r)) != "" {
			letters, at = append(letters, r), append(at, i)
		}
	}
	for i := 0; len(want) > 0 && i+len(want) <= len(letters); i++ {
		if string(letters[i:i+len(want)]) != text {
			continue
		}
		from := at[i]
		for from > 0 && squeeze(string(all[from-1])) == "" {
			from--
		}
		return string(all[:from]) + instead + string(all[at[i+len(want)-1]+1:])
	}
	return line
}
