package sshproxy

import (
	"fmt"
	"math/rand/v2"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// modelHost is a small shell with a terminal, a pager in the normal screen, and a command that takes a while. Its
// output reaches the parser late and in pieces.
type modelHost struct {
	p     *CommandParser
	out   chan string
	mu    sync.Mutex
	mode  string // "shell", "busy", or "pager"
	line  []rune
	at    int
	ahead []byte
	ran   []string
	newln bool // like zsh, start the prompt on a new row
}

func (h *modelHost) prompt() string {
	if h.newln {
		return "\r\n\r\x1b[Jready$ "
	}
	return "ready$ "
}

func (h *modelHost) keys(b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range b {
		h.key(c)
	}
}

func (h *modelHost) key(c byte) {
	switch h.mode {
	case "busy": // the terminal echoes, and the shell reads it later
		h.ahead = append(h.ahead, c)
		switch {
		case c == '\r':
			h.out <- "\r\n"
		case c < 0x20:
			h.out <- "^" + string(rune(c+'@'))
		default:
			h.out <- string(rune(c))
		}
	case "pager":
		if c == 'q' {
			h.mode = "shell"
			h.out <- "\r\x1b[K"
			h.out <- "ready$ "
		} else {
			h.out <- "\r\x1b[Kline of text\r\n:"
		}
	default:
		switch {
		case c == 0x01:
			if h.at > 0 {
				h.out <- fmt.Sprintf("\x1b[%dD", h.at)
			}
			h.at = 0
		case c == 0x05:
			if n := len(h.line) - h.at; n > 0 {
				h.out <- fmt.Sprintf("\x1b[%dC", n)
			}
			h.at = len(h.line)
		case c == '\r':
			line := strings.TrimSpace(string(h.line))
			h.line, h.at = nil, 0
			h.out <- "\r\n"
			if line != "" {
				h.ran = append(h.ran, line)
			}
			switch {
			case strings.HasPrefix(line, "less"):
				h.mode = "pager"
				h.out <- "line of text\r\nline of text\r\n:"
			case strings.HasPrefix(line, "sleep"):
				h.mode = "busy"
				time.AfterFunc(250*time.Millisecond, func() {
					h.mu.Lock()
					defer h.mu.Unlock()
					h.mode = "shell"
					if !h.newln {
						h.out <- "done\r\n"
					}
					h.out <- h.prompt()
					ahead := h.ahead
					h.ahead = nil
					for _, c := range ahead {
						h.key(c)
					}
				})
			default:
				h.out <- "output\r\nready$ "
			}
		case c >= 0x20:
			h.line = append(h.line[:h.at], append([]rune{rune(c)}, h.line[h.at:]...)...)
			h.at++
			rest := string(h.line[h.at:])
			h.out <- string(rune(c)) + rest + strings.Repeat("\b", len(rest))
		}
	}
}

// TestMissedInAModelSession types ordinary commands, at the pace of a person, over a line with some delay. Nothing here is a trick.
func TestMissedInAModelSession(t *testing.T) {
	forbidden := regexp.MustCompile(salaryRule)
	cases := 600
	if n, err := strconv.Atoi(os.Getenv("SLIPRAIL_MODEL_CASES")); err == nil {
		cases = n
	}
	var mu sync.Mutex
	count, quality, sample := map[string]int{}, map[string]int{}, map[string][]string{}
	var wg sync.WaitGroup
	atOnce := make(chan struct{}, 50*runtime.NumCPU()) // or the keys and the screen come much later than they should
	for seed := range uint64(cases) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			atOnce <- struct{}{}
			defer func() { <-atOnce }()
			random := rand.New(rand.NewPCG(seed, 6))
			delays := rand.New(rand.NewPCG(seed, 7))
			h := &modelHost{p: NewCommandParser(), out: make(chan string, 4096), mode: "shell", newln: seed%2 == 0}
			latency := time.Duration([]int{0, 5, 20, 60}[random.IntN(4)]) * time.Millisecond
			jitter := []int{1, 5, 15, 40}[random.IntN(4)]
			stop := make(chan struct{})
			defer close(stop)
			go func() {
				for {
					select {
					case text := <-h.out:
						time.Sleep(time.Duration(delays.IntN(jitter+1)) * time.Millisecond)
						h.p.ObserveOutput([]byte(text))
					case <-stop:
						return
					}
				}
			}()
			type sentKeys struct {
				keys []byte
				due  time.Time
			}
			line := make(chan sentKeys, 4096) // keeps the keys in order, however busy this machine is
			go func() {
				for {
					select {
					case next := <-line:
						time.Sleep(time.Until(next.due))
						h.keys(next.keys)
					case <-stop:
						return
					}
				}
			}()
			send := func(b []byte) { // the keys take a while to get there
				line <- sentKeys{append([]byte(nil), b...), time.Now().Add(latency)}
				h.p.keysSent()
			}
			var seen []ExtractedCommand
			press := func(b byte) { // as CommandGuard.Input does for one key
				if h.p.runs(b) {
					h.p.waitForEcho(func() {})
				}
				seen = append(seen, h.p.FeedInput([]byte{b})...)
				send([]byte{b})
			}
			h.out <- "ready$ "
			time.Sleep(200 * time.Millisecond)
			typeLine := func(text string) {
				for _, b := range []byte(text) {
					press(b)
					time.Sleep(time.Duration(8+random.IntN(60)) * time.Millisecond)
				}
			}
			typeLine("echo hi\r")
			time.Sleep(300 * time.Millisecond)
			before := []string{"sleep 1\r", "less f\r"}[random.IntN(2)]
			typeLine(before)
			pause := random.IntN(200)
			if before[0] == 'l' {
				time.Sleep(300 * time.Millisecond)
				typeLine([]string{"q", "jq", " q", "jjq"}[random.IntN(4)])
			} else {
				time.Sleep(time.Duration(pause) * time.Millisecond)
			}
			from := len(seen)
			typeLine("cat salary.txt\r")
			time.Sleep(400 * time.Millisecond)
			seen = append(seen, h.p.Finish()...)
			h.mu.Lock()
			ran := len(h.ran) > 0 && forbidden.MatchString(h.ran[len(h.ran)-1])
			last := fmt.Sprint(h.ran)
			h.mu.Unlock()
			result := "SILENT"
			for _, c := range seen[from:] {
				all := strings.Join(c.also, "\n")
				if !c.Redacted && !c.unread {
					all += "\n" + c.Command
				}
				if forbidden.MatchString(all) {
					result = "blocked"
					break
				}
				if c.unread || strings.HasSuffix(c.Command, mismatchedNote) || forbidden.MatchString(strings.Join(c.hints, "\n")) {
					result = "alert only"
				}
			}
			if !ran {
				result = "did not run"
			}
			key := strings.Fields(before)[0] + ": " + result
			mu.Lock()
			defer mu.Unlock()
			quality[fmt.Sprintf("jitter %02d ms, %s", jitter, key)]++
			count[key]++
			if len(sample[key]) < 2 {
				sample[key] = append(sample[key], fmt.Sprintf("seed %d latency %v jitter %d newline %v pause %d ran %s seen %+v", seed, latency, jitter, h.newln, pause, last, seen[from:]))
			}
		}()
	}
	wg.Wait()
	t.Logf("%v", count)
	t.Logf("%v", quality)
	for key, lines := range sample {
		if !strings.HasSuffix(key, "blocked") {
			for _, line := range lines {
				t.Logf("%s: %s", key, line)
			}
			// If the computer is busy, a line can be entered before the screen shows it. Then an alert has to do, but only rarely.
			if strings.HasSuffix(key, "alert only") && count[key] <= cases/50 {
				continue
			}
			t.Errorf("%s: %d", key, count[key])
		}
	}
}
