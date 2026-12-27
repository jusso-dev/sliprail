package sshproxy

import (
	"bytes"
	"sync/atomic"
	"time"
)

const (
	firstPromptQuiet = 200 * time.Millisecond // how long the host must be silent after its first output
	firstPromptWait  = 3 * time.Second        // how long the first line waits for that at most
)

// waitForFirstPrompt holds back the first line until the host has shown its prompt. A script that is piped into ssh arrives before
// that, and the log cannot tell whether such a line is a command or the answer to a question that is still to come. Keys without
// Enter need not wait.
func waitForFirstPrompt(keys []byte, started time.Time, lastOutput *atomic.Int64, gone ...<-chan struct{}) (waited bool) {
	if !bytes.ContainsAny(keys, "\r\n") {
		return false
	}
	for time.Since(started) < firstPromptWait {
		if last := lastOutput.Load(); last != 0 && time.Since(time.Unix(0, last)) >= firstPromptQuiet {
			break
		}
		for _, end := range gone {
			select {
			case <-end:
				return true
			default:
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return true
}
