package audit

import (
	"context"
	"log"
	"maps"
	"sync"
	"time"

	"github.com/jusso-dev/sliprail/internal/store"
)

const (
	maxWaiting    = 10_000
	happenedAtKey = "happened_at"
)

// waitingRoom has events that could not be logged when they happened.
type waitingRoom struct {
	mu      sync.Mutex
	entries []Entry
	every   time.Duration // how often to try again
}

// RecordAfterwards logs something that has happened and cannot be undone, such as the end of a session. If the disk is full, the event waits
// in memory until there is space again, and then says when it happened. If the server stops before that, the event is lost.
//
// Do not use it for something that is only allowed once it is logged. For that, the caller has to know at once, so it needs Record.
func (l *Logger) RecordAfterwards(entry Entry) {
	w := &l.waiting
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.entries) == 0 {
		_, err := l.Record(context.Background(), entry)
		if !store.CannotWrite(err) {
			return
		}
	}
	if len(w.entries) >= maxWaiting {
		log.Printf("audit: %s by %s is lost, because too many events wait for space on the disk", entry.Action, entry.ActorEmail)
		return
	}
	entry.Details = maps.Clone(entry.Details)
	if entry.Details == nil {
		entry.Details = map[string]any{}
	}
	entry.Details[happenedAtKey] = store.FormatTime(store.NowUTC())
	w.entries = append(w.entries, entry)
	if len(w.entries) == 1 {
		go l.logWaiting()
	}
}

// logWaiting logs the events that wait, in their order, and ends when there are none.
func (l *Logger) logWaiting() {
	w := &l.waiting
	every := w.every
	if every <= 0 {
		every = 5 * time.Second
	}
	for {
		time.Sleep(every)
		if l.LogWaiting() == 0 {
			return
		}
	}
}

// LogWaiting logs what RecordAfterwards could not log yet, and returns how many events still wait. A server that stops calls it once more.
func (l *Logger) LogWaiting() (left int) {
	w := &l.waiting
	for {
		w.mu.Lock()
		if len(w.entries) == 0 {
			w.mu.Unlock()
			return 0
		}
		_, err := l.Record(context.Background(), w.entries[0])
		if store.CannotWrite(err) {
			defer w.mu.Unlock()
			return len(w.entries)
		}
		w.entries = w.entries[1:]
		w.mu.Unlock()
	}
}
