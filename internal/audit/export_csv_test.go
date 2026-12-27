package audit

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
)

func TestExportCSVAndFormulaInjectionNeutralisation(t *testing.T) {
	events := []Event{
		{
			Seq:         1,
			Timestamp:   "2026-12-25T07:00:00.000Z",
			EventID:     "evt-1",
			Action:      "session.command",
			Outcome:     "success",
			Severity:    "info",
			ActorEmail:  "alice@acme.demo",
			ActorRole:   "operator",
			TargetName:  "syd-prod-01",
			Reason:      "=HYPERLINK(\"http://evil.invalid\",\"click\")",
			TicketRef:   "+12345",
			DetailsJSON: `{"cmd":"@SUM(1+1)"}`,
			PrevHash:    strings.Repeat("0", 64),
			EventHash:   strings.Repeat("a", 64),
		},
		{
			Seq:        2,
			Timestamp:  "2026-12-25T07:01:00.000Z",
			EventID:    "evt-2",
			Action:     "access.denied",
			Outcome:    "denied",
			Severity:   "low",
			ActorEmail: "bob@acme.demo",
			Reason:     "-cmd|' /C calc'!A0, with comma",
		},
	}

	var buf bytes.Buffer
	if err := ExportCSV(&buf, events); err != nil {
		t.Fatalf("ExportCSV failed: %v", err)
	}

	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("expected header + 2 rows, got %d", len(rows))
	}
	// Column indices: 12=ticket_ref, 13=reason
	if !strings.HasPrefix(rows[1][13], "'=HYPERLINK") {
		t.Fatalf("expected leading '=' formula neutralised, got %q", rows[1][13])
	}
	if !strings.HasPrefix(rows[1][12], "'+12345") {
		t.Fatalf("expected leading '+' formula neutralised, got %q", rows[1][12])
	}
	if !strings.HasPrefix(rows[2][13], "'-cmd") {
		t.Fatalf("expected leading '-' formula neutralised, got %q", rows[2][13])
	}
	// Normal fields must remain untouched.
	if rows[1][6] != "alice@acme.demo" || rows[1][8] != "syd-prod-01" {
		t.Fatalf("unexpected normal cell values: %q %q", rows[1][6], rows[1][8])
	}
}
