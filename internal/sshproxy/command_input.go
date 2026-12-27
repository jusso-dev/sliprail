package sshproxy

import (
	"bytes"
	"context"
	"fmt"
	"slices"

	"github.com/jusso-dev/sliprail/internal/pam"
)

const (
	maxScriptLine = 1 << 20
	maxDataLine   = 8 << 10
)

// Script checks commands piped to a shell. Each line is logged and checked before any of it may be sent, so
// an unfinished line is kept back until the rest of it arrives or EndScript is called. The result is the input
// that may be sent now, even if a later line was blocked.
func (g *CommandGuard) Script(data []byte) (ready []byte, blocked *BlockedCommand, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.script = append(g.script, data...)
	for {
		end := bytes.IndexByte(g.script[g.scriptChecked:], '\n')
		if end < 0 {
			break
		}
		end += g.scriptChecked
		if blocked, err = g.scriptLine(g.script[g.scriptChecked:end]); blocked != nil || err != nil {
			g.script, g.scriptChecked = nil, 0
			return ready, blocked, err
		}
		if g.unfinished != "" { // half of a command must not run if the other half is blocked
			g.scriptChecked = end + 1
			continue
		}
		ready = append(ready, g.script[:end+1]...)
		g.script, g.scriptChecked = g.script[end+1:], 0
	}
	if len(g.script) > maxScriptLine {
		g.script = nil
		return ready, &BlockedCommand{RuleID: "line-too-long", Reason: fmt.Sprintf("a line longer than %d bytes cannot be checked", maxScriptLine)}, nil
	}
	g.script = slices.Clone(g.script) // let go of what has been sent
	return ready, nil, nil
}

// EndScript checks a last line that has no line break. A shell runs such a line when its input ends.
func (g *CommandGuard) EndScript() (ready []byte, blocked *BlockedCommand, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	last := g.script[g.scriptChecked:]
	ready, g.script, g.scriptChecked = g.script, nil, 0
	if blocked, err = g.scriptLine(last); blocked != nil || err != nil {
		return nil, blocked, err
	}
	return ready, nil, nil
}

func (g *CommandGuard) scriptLine(line []byte) (*BlockedCommand, error) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil, nil
	}
	return g.check(string(line), false, withoutNUL(line))
}

// withoutNUL returns the text as a shell reads it, because shells drop NUL characters.
func withoutNUL(data []byte) string { return string(bytes.ReplaceAll(data, []byte{0}, nil)) }

// Data checks input for a program that is not known to run it as commands, such as a file being unpacked. Only
// rules that end the session apply, and only a line that breaks one is logged. The recording has all of it.
func (g *CommandGuard) Data(data []byte) (*BlockedCommand, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	rules, err := g.pam.ListCommandPolicies(context.Background())
	if err != nil {
		return nil, fmt.Errorf("load command rules: %w", err)
	}
	rules = slices.DeleteFunc(rules, func(r pam.CommandPolicy) bool { return r.Action != pam.PolicyActionKill })
	lines := bytes.Split(append(g.dataTail, data...), []byte{'\n'})
	if len(rules) > 0 {
		for i, line := range lines {
			text := withoutNUL(line)
			v := g.judgeBlocking(g.unfinished+text, rules)
			if !v.kill {
				v = g.judgeAcrossLines(text, rules)
			}
			if v.kill {
				return g.enqueue(logEntry{command: string(line), redacted: false, verdict: v})
			}
			if i < len(lines)-1 { // the last one is not complete yet
				g.remember(text)
			}
		}
	}
	last := lines[len(lines)-1]
	g.dataTail = slices.Clone(last[max(0, len(last)-maxDataLine):])
	return nil, nil
}
