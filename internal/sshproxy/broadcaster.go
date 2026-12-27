package sshproxy

import (
	"sync"
	"unicode/utf8"
)

// SpectatorEvent is fanned out to read-only live session observers.
type SpectatorEvent struct {
	Type   string // "output" | "resize" | "terminated"
	Data   string
	Cols   int
	Rows   int
	Status string
	Reason string
}

const (
	maxSpectatorBacklog     = 32 * 1024
	maxSpectatorsPerSession = 32
)

// SessionBroadcaster fans out live terminal output to read-only spectators
// without ever blocking the primary SSH PTY pipeline.
type SessionBroadcaster struct {
	mu      sync.Mutex
	backlog []byte
	subs    map[chan SpectatorEvent]struct{}
	closed  bool
	endEv   *SpectatorEvent
	cols    int
	rows    int
}

// NewSessionBroadcaster creates a broadcaster for one active SSH session.
func NewSessionBroadcaster() *SessionBroadcaster {
	return &SessionBroadcaster{
		subs: make(map[chan SpectatorEvent]struct{}),
	}
}

// PublishOutput appends data to the rolling backlog and fans it out to active spectators.
func (b *SessionBroadcaster) PublishOutput(data []byte) {
	if b == nil || len(data) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}

	b.backlog = append(b.backlog, data...)
	if len(b.backlog) > maxSpectatorBacklog {
		start := len(b.backlog) - maxSpectatorBacklog
		// Advance past any UTF-8 continuation bytes so spectators never join mid-rune.
		for step := 0; step < 3 && start < len(b.backlog) && !utf8.RuneStart(b.backlog[start]); step++ {
			start++
		}
		b.backlog = append([]byte(nil), b.backlog[start:]...)
	}

	b.send(SpectatorEvent{Type: "output", Data: string(data)})
}

func (b *SessionBroadcaster) send(ev SpectatorEvent) {
	for ch := range b.subs {
		select {
		case ch <- ev:
		default:
			// Slow spectator drops frame rather than stalling the operator's SSH stream.
		}
	}
}

// Resize tells the people who watch how large the operator's terminal is, so that they see the same screen.
func (b *SessionBroadcaster) Resize(cols, rows int) {
	if b == nil || cols < 1 || rows < 1 || cols > maxRecordedSide || rows > maxRecordedSide {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.cols == cols && b.rows == rows {
		return
	}
	b.cols, b.rows = cols, rows
	b.send(SpectatorEvent{Type: "resize", Cols: cols, Rows: rows})
}

// Size is the size of the operator's terminal, or zero if it is not known.
func (b *SessionBroadcaster) Size() (cols, rows int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cols, b.rows
}

// Subscribe attaches a new read-only spectator, returning the current screen backlog,
// a live event channel, and an unsubscribe cleanup callback.
func (b *SessionBroadcaster) Subscribe() (backlog []byte, ch <-chan SpectatorEvent, unsubscribe func(), closed bool) {
	backlog, ch, unsubscribe, closed, _ = b.TrySubscribe()
	return backlog, ch, unsubscribe, closed
}

// TrySubscribe attaches a read-only spectator subject to maxSpectatorsPerSession,
// preventing observer connection floods from exhausting file descriptors or memory.
func (b *SessionBroadcaster) TrySubscribe() (backlog []byte, ch <-chan SpectatorEvent, unsubscribe func(), closed bool, limitReached bool) {
	if b == nil {
		return nil, nil, func() {}, true, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	snap := append([]byte(nil), b.backlog...)
	if b.closed {
		return snap, nil, func() {}, true, false
	}
	if len(b.subs) >= maxSpectatorsPerSession {
		return nil, nil, func() {}, false, true
	}

	subCh := make(chan SpectatorEvent, 128)
	b.subs[subCh] = struct{}{}

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.mu.Lock()
			if _, ok := b.subs[subCh]; ok {
				delete(b.subs, subCh)
				close(subCh)
			}
			b.mu.Unlock()
		})
	}
	return snap, subCh, unsub, false, false
}

// SpectatorCount returns how many live observers are currently watching.
func (b *SessionBroadcaster) SpectatorCount() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}

// Close notifies all active spectators that the session ended and closes their channels.
func (b *SessionBroadcaster) Close(status, reason string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	ev := SpectatorEvent{Type: "terminated", Status: status, Reason: reason}
	b.endEv = &ev
	for ch := range b.subs {
		select {
		case ch <- ev:
		default:
			// Evict one stale output frame so slow spectators still receive the terminal status/reason.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- ev:
			default:
			}
		}
		delete(b.subs, ch)
		close(ch)
	}
}
