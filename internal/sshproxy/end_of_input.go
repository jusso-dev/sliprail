package sshproxy

import (
	"sync/atomic"
	"time"
)

// inputEndQuiet is how long the host must be silent before Sliprail tells it that nothing more will be typed.
const inputEndQuiet = time.Second

// endOfInput finishes a session whose client has nothing more to type, as in ssh host < script. What it typed still runs. The host
// has a terminal, which does not know the end of a file. So once the host is quiet, this types Ctrl-D as a person would, and Enter
// first if the last line has no end. It does so again after more output, because a program can have taken the first one. It returns
// when the client or the session has gone. A line that a lost connection has cut short is never run. While a program fills the
// screen, it types nothing, so such a session lasts until the program ends, or until the idle limit.
func endOfInput(clientGone, sessionDone <-chan struct{}, lastOutput *atomic.Int64, screen func() (lineOpen, atPrompt, program bool), lineOpen bool, typeKey func(key byte) bool) {
	lastKey, answered, twice := time.Now(), int64(-1), int64(-1)
	ticker := time.NewTicker(inputEndQuiet / 5)
	defer ticker.Stop()
	for {
		select {
		case <-clientGone:
			return
		case <-sessionDone:
			return
		case <-ticker.C:
		}
		output := lastOutput.Load()
		if output == answered || time.Since(lastKey) < inputEndQuiet || time.Since(time.Unix(0, output)) < inputEndQuiet {
			continue
		}
		stillOpen, atPrompt, program := screen()
		if program {
			continue // Ctrl-D would close the shells in tmux one after the other, or delete text in an editor
		}
		key := byte(0x04)
		switch {
		case lineOpen && stillOpen: // otherwise a program has taken the keys, and Enter would answer its next question
			key, lineOpen = '\r', false
		case lineOpen && atPrompt && twice != output:
			twice = output // a shell without a line editor runs the line at the second Ctrl-D in a row
		default:
			answered = output // the line can still come back, as when a slow command or a shell that starts has not read it yet
		}
		if !typeKey(key) {
			return
		}
		lastKey = time.Now()
	}
}

// isEchoOfCtrlD reports whether the terminal has only shown Ctrl-D while it collects a line, as macOS and the BSDs do. They move the cursor
// back after it. That is not new output. Otherwise Sliprail types it again and again while a shell starts, and the second one means that a
// line without an end is over. Without the way back, a program has read the key, and may want another.
func isEchoOfCtrlD(output []byte) bool { return string(output) == "^D\b\b" }
