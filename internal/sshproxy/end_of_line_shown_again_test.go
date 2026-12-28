package sshproxy

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// typeAtTheEnd runs endOfInput against a host that answers each key, and returns the keys that it typed.
func typeAtTheEnd(t *testing.T, guard *CommandGuard, limit time.Duration, answer func(key byte, count int) (output string, ended bool)) string {
	t.Helper()
	var output atomic.Int64
	output.Store(time.Now().UnixNano())
	done, gone := make(chan struct{}), make(chan struct{})
	timer := time.AfterFunc(limit, func() { close(gone) })
	defer timer.Stop()
	var keys strings.Builder
	endOfInput(gone, done, &output, guard.atEndOfInput, true, func(key byte) bool {
		keys.WriteByte(key)
		blocked, err := guard.Input([]byte{key}, func([]byte) error { return nil })
		if err != nil || blocked != nil {
			t.Errorf("%q: %v, %v", key, blocked, err)
		}
		text, ended := answer(key, keys.Len())
		if text != "" {
			guard.ObserveOutput([]byte(text))
			output.Store(time.Now().UnixNano())
		}
		if ended {
			close(done)
		}
		return !ended
	})
	return keys.String()
}

// These answers to Ctrl-D do not show that anything still has the line, so Enter must not be typed. It could accept the default of a question.
func TestLineIsNotShownAgain(t *testing.T) {
	for name, c := range map[string]struct{ prompt, line, answer string }{
		"a question of the same kind": {"Start? [y/N] ", "y", "\r\nStart? [y/N] "},
		"another question":            {"Start? [y/N] ", "y", "\r\nDelete all? [Y/n] "},
		"the line without its prompt": {"> ", "web-02", "\r\nweb-02"},
		"after another prompt":        {"> ", "web-02", "\r\nDelete web-02"},
		"on the same row":             {"> ", "web-02", "\r> web-02"},
		"with a default behind it":    {"> ", "web-02", "\r\n> web-02 [Y/n] "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, _, guard := guardWithDatabase(t)
			if _, err := guard.Input([]byte(c.line), func([]byte) error { return nil }); err != nil {
				t.Fatal(err)
			}
			guard.ObserveOutput([]byte(c.prompt + c.line))
			keys := typeAtTheEnd(t, guard, 6*time.Second, func(_ byte, count int) (string, bool) {
				if count > 1 {
					return "", false
				}
				return c.answer, false
			})
			if strings.Contains(keys, "\r") {
				t.Errorf("typed %q", keys)
			}
			guard.Finish()
		})
	}
}
