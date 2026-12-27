package audit

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func refuse(l *Logger, address, account string) {
	l.RecordOften(context.Background(), "address "+address, "accounts", account, Entry{Action: "auth.rate_limited", Outcome: "refused", ActorEmail: account, ClientIP: address, Details: map[string]any{"scope": "ip"}})
}

func TestRepeatsAreCountedAndLoggedOnceAMinute(t *testing.T) {
	_, l := openLog(t)
	l.often.every = 300 * time.Millisecond
	refuse(l, "192.0.2.1", "alice@acme.au")
	if events := eventsOf(t, l, "auth.rate_limited"); len(events) != 1 || events[0].Details["count"] != nil {
		t.Fatalf("the first must be logged at once: %v", events)
	}
	for i := range 200 {
		refuse(l, "192.0.2.1", fmt.Sprintf("account%d@acme.au", i%3))
	}
	refuse(l, "192.0.2.2", "bob@acme.au") // another address does not wait
	if events := eventsOf(t, l, "auth.rate_limited"); len(events) != 2 || events[1].ClientIP != "192.0.2.2" {
		t.Fatalf("%d events", len(events))
	}
	waitFor(t, "the repeats", func() bool { return len(eventsOf(t, l, "auth.rate_limited")) == 3 })
	last := eventsOf(t, l, "auth.rate_limited")[2]
	if last.ClientIP != "192.0.2.1" || last.Details["count"] != 200. || fmt.Sprint(last.Details["accounts"]) != "[account0@acme.au account1@acme.au account2@acme.au]" || last.Details["scope"] != "ip" {
		t.Errorf("%s %s", last.ClientIP, last.DetailsJSON)
	}
	waitFor(t, "it to forget the addresses", func() bool { l.often.mu.Lock(); defer l.often.mu.Unlock(); return len(l.often.seen) == 0 })
	if n := len(eventsOf(t, l, "auth.rate_limited")); n != 3 {
		t.Errorf("%d events, although nothing else happened", n)
	}
}

func TestCountedRepeatsAreLoggedWhenTheServerStops(t *testing.T) {
	_, l := openLog(t)
	for i := range 10_000 {
		refuse(l, "192.0.2.1", fmt.Sprintf("%d%s@acme.au", i, strings.Repeat("x", 1000)))
	}
	l.RecordCounted()
	l.RecordCounted()
	events := eventsOf(t, l, "auth.rate_limited")
	if len(events) != 2 {
		t.Fatalf("%d events", len(events))
	}
	last := events[1]
	if names := last.Details["accounts"].([]any); last.Details["count"] != 9999. || len(names) != maxOftenNames || last.Details["more_accounts"] != true || len(last.DetailsJSON) > 20_000 {
		t.Errorf("count %v, %d names, more: %v, %d bytes", last.Details["count"], len(names), last.Details["more_accounts"], len(last.DetailsJSON))
	}
}

// Somebody with very many addresses must not fill the memory or the log.
func TestTooManySourcesAreCountedTogether(t *testing.T) {
	_, l := openLog(t)
	l.often.seen = map[string]*repeats{}
	for i := range maxOftenSources {
		l.often.seen[fmt.Sprint("full ", i)] = &repeats{timer: time.NewTimer(time.Hour)}
	}
	for i := range 500 {
		refuse(l, fmt.Sprintf("2001:db8::%x", i), "alice@acme.au")
	}
	l.RecordCounted()
	events := eventsOf(t, l, "auth.rate_limited")
	if len(events) != 2 || events[1].Details["count"] != 499. || events[1].Details["sources"].([]any)[0] != "address 2001:db8::1" {
		t.Fatalf("%d events, the last with %s", len(events), events[len(events)-1].DetailsJSON)
	}
}

// The name in a refused sign-in can be as long as a request, which is 1 MB. The log shortens it, but what is counted keeps it.
func TestLongNamesAreCutBeforeTheyAreKept(t *testing.T) {
	_, l := openLog(t)
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc >> 20
	}
	before := heap()
	const sources = 200
	for i := range sources {
		for range 2 {
			l.RecordOften(context.Background(), fmt.Sprintf("address 2001:db8::%x", i), "accounts", "x", Entry{Action: "auth.rate_limited", Outcome: "refused", ActorEmail: strings.Repeat("a", 1<<20)})
		}
	}
	if after := heap(); after > before+50 {
		t.Errorf("%d addresses hold %d MB for a minute, and there can be %d", sources, after-before, maxOftenSources)
	}
	l.RecordCounted()
}

// Every refusal is counted, whatever happens at the same time.
func TestNoRefusalIsLostInTheCount(t *testing.T) {
	_, l := openLog(t)
	l.often.every = 20 * time.Millisecond
	var wg sync.WaitGroup
	const workers, each = 8, 300
	for w := range workers {
		wg.Go(func() {
			for i := range each {
				l.RecordOften(context.Background(), fmt.Sprint(i%3), "names", fmt.Sprint(w), Entry{Action: "a", Outcome: "refused"})
				if i%50 == 0 {
					l.RecordCounted()
				}
			}
		})
	}
	wg.Wait()
	l.RecordCounted()
	time.Sleep(100 * time.Millisecond)
	events, err := l.Query(context.Background(), QueryFilter{Action: "a", Limit: 10_000}, true)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, e := range events {
		n, _ := e.Details["count"].(float64)
		total += max(1, int(n))
	}
	if total != workers*each {
		t.Errorf("%d of %d are in the log", total, workers*each)
	}
}
