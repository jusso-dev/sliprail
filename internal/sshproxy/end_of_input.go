package sshproxy

import (
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// inputEndQuiet is how long the host must be silent before Sliprail tells it that nothing more will be typed.
const inputEndQuiet = time.Second

// A program that starts slowly can throw away what was typed before it reads. If it stays silent, it gets Ctrl-D again after this time, and
// then a few times more, each after twice as long.
const (
	inputEndAgain  = 3 * time.Second
	inputEndAgains = 4
)

// endScreen is what the screen says after the client has typed its last key.
type endScreen struct {
	lineOpen bool // the last line stands there, and waits for Enter
	atPrompt bool // it stands behind a prompt or a question
	program  bool // a program fills the screen
	marks    int  // how many "?" stand behind the prompt of a shell, with nothing else
}

// endOfInput finishes a session whose client has nothing more to type, as in ssh host < script. What it typed still runs. The host
// has a terminal, which does not know the end of a file. So once the host is quiet, this types Ctrl-D as a person would. With lineOpen,
// the last line has no end and is not clearly a command (see endsInCommand). If it still stands there, it gets Enter first. It does so again after more output, because a program can have taken the first one. It returns
// when the client or the session has gone. A line that a lost connection has cut short is never run. While a program fills the
// screen, it types nothing, so such a session lasts until the program ends, or until the idle limit.
func endOfInput(clientGone, sessionDone <-chan struct{}, lastOutput *atomic.Int64, screen func() endScreen, lineOpen bool, typeKey func(key byte) bool) {
	lastKey, answered, twice, cleared, again, sent := time.Now(), int64(-1), int64(-1), false, 0, 0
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
		if output == answered && !lineOpen && again < inputEndAgains && time.Since(lastKey) >= inputEndAgain<<again {
			again++
			answered = -1
		}
		if output == answered || time.Since(lastKey) < inputEndQuiet || time.Since(time.Unix(0, output)) < inputEndQuiet {
			continue
		}
		now := screen()
		if now.program {
			continue // Ctrl-D would close the shells in tmux one after the other, or delete text in an editor
		}
		// A question can end in the same way, as in "Which disk #?". Ctrl-U does not take that away, and a line editor answers it with a bell.
		cleared = cleared && now.marks > 0
		key := byte(0x04)
		switch {
		case !lineOpen && now.marks > 0 && now.marks <= sent && !cleared:
			// BusyBox adds each Ctrl-D that came while a command ran to its next line, as "?". On a line with text, Ctrl-D ends nothing.
			key, cleared = 0x15, true // Ctrl-U
		case lineOpen && now.lineOpen: // otherwise a program has taken the keys, and Enter would answer its next question
			key, lineOpen = '\r', false
		case lineOpen && now.atPrompt && twice != output:
			twice = output // a shell without a line editor runs the line at the second Ctrl-D in a row
		default:
			answered = output // the line can still come back, as when a slow command or a shell that starts has not read it yet
		}
		if !typeKey(key) {
			return
		}
		if key == 0x04 {
			sent++
		}
		lastKey = time.Now()
	}
}

// lastLineIsWhole reports whether a client that has nothing more to type has typed all of its last line, or whether the line was cut short. A
// line that somebody was still typing must not run. The end of the input also comes if the connection is lost. With a shared connection, as
// with ControlMaster of OpenSSH, the connection goes on if only the terminal was closed. Then the channel closes. So this waits a moment for
// that, and then asks on the channel itself, as sshd does to find dead clients. If the client does not answer, neither is known.
func lastLineIsWhole(client ssh.Channel, clientGone, sessionDone <-chan struct{}) (whole, cut bool) {
	answered := make(chan bool, 1)
	pause, limit := time.After(inputEndQuiet), time.After(6*inputEndQuiet)
	for {
		select {
		case <-clientGone:
			return false, true
		case <-sessionDone:
			return false, true
		case <-pause:
			go func() {
				_, err := client.SendRequest("keepalive@openssh.com", true, nil) // any answer will do
				answered <- err == nil
			}()
		case there := <-answered:
			return there, !there
		case <-limit:
			return false, false
		}
	}
}

// isEchoOfCtrlD reports whether the terminal has only shown Ctrl-D while it collects a line, as macOS and the BSDs do. They move the cursor
// back after it. That is not new output. Otherwise Sliprail types it again and again while a shell starts, and the second one means that a
// line without an end is over. Without the way back, a program has read the key, and may want another.
func isEchoOfCtrlD(output []byte) bool { return string(output) == "^D\b\b" }
