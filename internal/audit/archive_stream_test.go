package audit

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

// The log is read in pages. The archive must have every event of every page, with its details, and those of the chosen time once more.
func TestArchiveOfSeveralPages(t *testing.T) {
	const events = 2*pageSize + 7
	l, _ := newStatusLogger(t, pageSize-2)
	ctx := context.Background()
	_, cp, summary, err := l.BuildSignedAuditArchiveWindow(ctx, "Acme", "Australia", "2020-01-01", "2020-12-31")
	if err != nil || summary.MatchedEvents != 0 || cp.TotalEvents != pageSize-2 {
		t.Fatalf("nothing in the window: %+v, %+v, %v", cp, summary, err)
	}
	appendEvents(t, l, events-(pageSize-2))
	raw, cp, summary, err := l.BuildSignedAuditArchiveWindow(ctx, "Acme", "Australia", "2026-01-01", "")
	if err != nil {
		t.Fatal(err)
	}
	if cp.TotalEvents != events || cp.LastSeq != events || summary.MatchedEvents != events || summary.FirstSeq != 1 || summary.LastSeq != events {
		t.Fatalf("%+v, %+v", cp, summary)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"audit-events.jsonl", "window-events.jsonl"} {
		f, err := zr.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		text, _ := io.ReadAll(f)
		if res, err := VerifyJSONL(bytes.NewReader(text), nil); err != nil || !res.Valid || res.TotalEvents != events {
			t.Errorf("%s: %+v, %v", name, res, err)
		}
		if first, _, _ := strings.Cut(string(text), "\n"); !strings.Contains(first, `"Details":{"i":0}`) {
			t.Errorf("%s: the details are missing: %s", name, first)
		}
	}
}

func TestNoArchiveOfAChangedLog(t *testing.T) {
	l, st := newStatusLogger(t, pageSize+20)
	if _, err := st.DB().Exec(`UPDATE audit_events SET actor_email = 'someone@else.au' WHERE seq = ?`, pageSize+3); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.BuildSignedAuditArchive(context.Background(), "Acme", "Australia"); err == nil || !strings.Contains(err.Error(), "hash chain invalid at seq 2003") {
		t.Errorf("got %v", err)
	}
}
