package audit

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"
)

// often counts what someone without an account can cause again and again, such as refused sign-ins. If each was logged, they could
// fill the audit log, and hide other alerts behind these.
type often struct {
	every time.Duration // a minute, except in tests
	mu    sync.Mutex
	seen  map[string]*repeats
}

// repeats are the events from one source that have not been logged yet.
type repeats struct {
	timer *time.Timer
	count int
	last  Entry
	kind  string   // of names, for the details
	names []string // what differs between the events
	more  bool     // there are more names than these
}

const (
	oftenEvery      = time.Minute
	maxOftenSources = 10_000
	maxOftenNames   = 50
)

// RecordOften logs the first event of a source at once. It counts those that follow, and logs them together once a minute. That
// event has the details of the last one, how many there were (count), and what differed between them. For example, kind is
// "accounts" and name is the account that an address tried to sign in to. Both can be empty.
func (l *Logger) RecordOften(ctx context.Context, source, kind, name string, entry Entry) {
	o := &l.often
	source, entry.ActorEmail, entry.ClientIP = shorten(source), shorten(entry.ActorEmail), shorten(entry.ClientIP) // anyone can send 1 MB
	key := entry.Action + " " + source
	o.mu.Lock()
	if o.seen == nil {
		o.seen = map[string]*repeats{}
	}
	if o.seen[key] == nil && len(o.seen) >= maxOftenSources {
		key, kind, name = entry.Action, "sources", source // together, or the list would grow without end
	}
	if r := o.seen[key]; r != nil {
		r.count++
		r.last, r.kind = entry, kind
		if name = shorten(name); name != "" && !slices.Contains(r.names, name) {
			if len(r.names) < maxOftenNames {
				r.names = append(r.names, name)
			} else {
				r.more = true
			}
		}
		o.mu.Unlock()
		return
	}
	every := o.every
	if every == 0 {
		every = oftenEvery
	}
	r := &repeats{}
	r.timer = time.AfterFunc(every, func() { l.recordRepeats(key, r, every) })
	o.seen[key] = r
	o.mu.Unlock()
	_, _ = l.Record(ctx, entry)
}

// recordRepeats logs what a source did since the last time, and forgets the source if that is nothing.
func (l *Logger) recordRepeats(key string, r *repeats, again time.Duration) {
	l.often.mu.Lock()
	if l.often.seen[key] != r {
		l.often.mu.Unlock()
		return
	}
	entry, some := r.take()
	if some && again > 0 {
		r.timer.Reset(again)
	} else {
		r.timer.Stop()
		delete(l.often.seen, key)
	}
	l.often.mu.Unlock()
	if some {
		_, _ = l.Record(context.Background(), entry)
	}
}

// take returns the event for what has been counted, and starts again from zero.
func (r *repeats) take() (entry Entry, some bool) {
	if r.count == 0 {
		return Entry{}, false
	}
	entry = r.last
	entry.Details = maps.Clone(entry.Details)
	if entry.Details == nil {
		entry.Details = map[string]any{}
	}
	entry.Details["count"] = r.count
	if len(r.names) > 0 {
		entry.Details[r.kind] = r.names
		if r.more {
			entry.Details["more_"+r.kind] = true
		}
	}
	r.count, r.last, r.names, r.more = 0, Entry{}, nil, false
	return entry, true
}

// RecordCounted logs what RecordOften has counted so far. Call it before the server stops.
func (l *Logger) RecordCounted() {
	l.often.mu.Lock()
	seen := maps.Clone(l.often.seen)
	l.often.mu.Unlock()
	for _, key := range slices.Sorted(maps.Keys(seen)) {
		l.recordRepeats(key, seen[key], 0)
	}
}
