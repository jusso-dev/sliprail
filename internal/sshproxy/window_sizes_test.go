package sshproxy

import (
	"math/rand/v2"
	"testing"
)

// Random output and keys, in windows of any size that change at any time. Nothing may crash.
func TestNoCrash(t *testing.T) {
	out := []string{"ready$ ", "a", "日", "bbbbbbbbbbbb", " ", "│", "\r", "\n", "\r\n", "\b", "\t", "\x1b[?2004h", "\x1b[?2004l", "\x1b[?1049h", "\x1b[?1049l", "\x1b[K", "\x1b[J", "\x1b[2J", "\x1b[H",
		"\x1b[A", "\x1b[3B", "\x1b[C", "\x1b[70D", "\x1b[5;9H", "\x1b[2;4r", "\x1b[r", "\x1b[3L", "\x1b[2M", "\x1bM", "\x1bD", "\x1b[4P", "\x1b[3@", "\x1b[2;1H", "[0] 0:zsh*", "\x1b[7m", "\x1b[0m", "tmux\r\n"}
	in := []string{"a", "tmux", "echo b", "\r", "\x03", "\x04", "\x7f", "\x15", "\x19", "\x17", "\x01", "\x05", "\x1b[A", "\x1b[D", "\t", "\x1b", pasteOn, pasteOff, "x\ry\\\rz", "\x18\x05", "日"}
	for seed := range 6000 {
		random := rand.New(rand.NewPCG(uint64(seed), 41))
		p := NewCommandParser()
		p.panes = seed%3 == 0
		steps := []string{}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("CRASH %v, seed %d, after %q", r, seed, steps)
				}
			}()
			for range 220 {
				switch n := random.IntN(20); {
				case n == 0:
					p.Resize(random.IntN(12), random.IntN(6))
				case n < 12:
					text := out[random.IntN(len(out))]
					steps = append(steps, text)
					p.ObserveOutput([]byte(text))
				default:
					keys := in[random.IntN(len(in))]
					steps = append(steps, keys)
					for i := range len(keys) {
						p.runs(keys[i])
						p.FeedInput([]byte(keys[i : i+1]))
					}
					p.keysSent()
				}
			}
			p.Finish()
		}()
	}
}
