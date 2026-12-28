package audit

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/store"
)

// A real SQLITE_FULL, with many sessions that end at the same time, and a listener that logs something itself.
func TestManyEventsWaitForSpace(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := NewLogger(st, []byte("k"))
	l.waiting.every = 20 * time.Millisecond
	ctx := context.Background()
	l.AddListener(func(ev Event) {
		if ev.Action == "session.ended" {
			_, _ = l.Record(ctx, Entry{Action: "listener.saw", SessionID: ev.SessionID})
		}
	})
	var pages int
	if err := st.DB().QueryRow(`PRAGMA page_count`).Scan(&pages); err != nil {
		t.Fatal(err)
	}
	limit := func(n int) {
		var got int
		if err := st.DB().QueryRow(fmt.Sprintf(`PRAGMA max_page_count = %d`, n)).Scan(&got); err != nil {
			t.Fatal(err)
		}
	}
	limit(pages)
	for i := 0; ; i++ { // fill what is left
		if _, err := l.Record(ctx, Entry{Action: "fill", Reason: strings.Repeat("x", 3000)}); err != nil {
			t.Logf("full after %d: %v, waits: %v", i, err, store.CannotWrite(err))
			break
		}
	}
	before := runtime.NumGoroutine()
	const n = 200
	var wg sync.WaitGroup
	started := time.Now()
	big := strings.Repeat("y", 3000)
	for i := range n {
		wg.Go(func() {
			l.RecordAfterwards(Entry{Action: "session.ended", SessionID: fmt.Sprint("s", i), Reason: big})
			l.RecordAfterwards(Entry{Action: "session.recording_sealed", SessionID: fmt.Sprint("s", i), Reason: big})
		})
	}
	wg.Wait()
	t.Logf("%d ends took %v, %d more goroutines", n, time.Since(started), runtime.NumGoroutine()-before)
	limit(1 << 20)
	var ended, sealed, saw int
	for range 500 {
		time.Sleep(20 * time.Millisecond)
		_ = st.DB().QueryRow(`SELECT COUNT(*) FILTER (WHERE action='session.ended'), COUNT(*) FILTER (WHERE action='session.recording_sealed'), COUNT(*) FILTER (WHERE action='listener.saw') FROM audit_events`).Scan(&ended, &sealed, &saw)
		if sealed == n && saw == n {
			break
		}
	}
	time.Sleep(100 * time.Millisecond)
	var wrong int
	_ = st.DB().QueryRow(`SELECT COUNT(*) FROM audit_events a JOIN audit_events b ON a.session_id=b.session_id WHERE a.action='session.ended' AND b.action='session.recording_sealed' AND a.seq > b.seq`).Scan(&wrong)
	res, err := l.VerifyChain(ctx)
	t.Logf("ended %d sealed %d saw %d wrong order %d chain %v %v, goroutines %+d", ended, sealed, saw, wrong, res.Valid, err, runtime.NumGoroutine()-before)
	if ended != n || sealed != n || saw != n || wrong != 0 || !res.Valid {
		t.Error("lost, doubled or in the wrong order")
	}
}
