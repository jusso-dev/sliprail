package audit_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/csv"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestSanitiseCSVCellWhitespaceAndFormulaBypassResistance(t *testing.T) {
	mustPrefix := []string{
		`=CMD|' /C calc'!A0`,
		`+SUM(1,2)`,
		`-2+3`,
		`@HYPERLINK("https://evil.invalid")`,
		"\t=1+1",
		"\r=1+1",
		"\n=1+1",
		"   =HYPERLINK(\"https://evil.invalid\")",
		"  \t +1+1",
		"   -cmd",
		"  @SUM(A1:A2)",
		"\u00a0=HYPERLINK(\"https://evil.invalid\")",
		"\v=1+1",
		"\f+1+1",
		"\x00=CMD|' /C calc'!A0",
		"\x1b+SUM(1,2)",
		"\x00\x07 -2+3",
		"\x7f@HYPERLINK(\"https://evil.invalid\")",
	}
	for _, in := range mustPrefix {
		got := audit.SanitiseCSVCell(in)
		if !strings.HasPrefix(got, "'") {
			t.Errorf("SanitiseCSVCell(%q) = %q, expected leading apostrophe neutralisation", in, got)
		}
	}

	mustStayUnchanged := []string{
		"",
		"CHG-2026-0412",
		"alice.operator@acme.au",
		"2026-12-25T12:00:00.000Z",
		"Normal business justification for systemd restart",
	}
	for _, in := range mustStayUnchanged {
		if got := audit.SanitiseCSVCell(in); got != in {
			t.Errorf("SanitiseCSVCell(%q) = %q, expected unchanged", in, got)
		}
	}
}

func TestCEFExportDefeatsCRLFAndPipeHeaderInjectionAndJSONLRoundTrip(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "export-sec.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	hmacKey := make([]byte, 32)
	_, _ = rand.Read(hmacKey)
	logger := audit.NewLogger(st, hmacKey)

	ev, err := logger.Record(ctx, audit.Entry{
		Action:     "access.requested",
		Outcome:    "success",
		Severity:   "high",
		ActorEmail: "alice@acme.au",
		TargetName: "syd-prod-01|evil=injected",
		TicketRef:  "  =CHG-2026-9999",
		Reason:     "Line1\r\nCEF:0|Forged|Vendor|1|fake|Fake Event|10|src=1.2.3.4\n<script>alert(1)</script>",
		Details: map[string]any{
			"note": "raw <tag> & =formula",
		},
	})
	if err != nil {
		t.Fatalf("record audit event: %v", err)
	}

	// 1. CEF export MUST emit strictly one line (no raw CR/LF log forging) with escaped '=' and '\'.
	var cefBuf bytes.Buffer
	if err := audit.ExportCEF(&cefBuf, []audit.Event{ev}); err != nil {
		t.Fatalf("ExportCEF: %v", err)
	}
	cefLines := strings.Split(strings.TrimSuffix(cefBuf.String(), "\n"), "\n")
	if len(cefLines) != 1 {
		t.Fatalf("CEF export suffered newline log-injection (got %d lines):\n%s", len(cefLines), cefBuf.String())
	}
	if strings.Contains(cefLines[0], "\r") {
		t.Fatalf("CEF line still contains raw CR: %q", cefLines[0])
	}
	if !strings.Contains(cefLines[0], `dhost=syd-prod-01|evil\=injected`) || !strings.Contains(cefLines[0], `\r\nCEF:0|Forged`) {
		t.Fatalf("expected escaped '=' and CRLF in CEF extensions, got:\n%s", cefLines[0])
	}
	// Empty SessionID and GrantID must NOT emit dangling cs1Label / cs2Label keys; present TicketRef MUST emit cs3Label+cs3.
	if strings.Contains(cefLines[0], "cs1Label=") || strings.Contains(cefLines[0], "cs2Label=") {
		t.Fatalf("CEF emitted dangling cs1Label/cs2Label for empty SessionID/GrantID:\n%s", cefLines[0])
	}
	if !strings.Contains(cefLines[0], "cs3Label=TicketRef cs3=") {
		t.Fatalf("expected paired cs3Label/cs3 for populated TicketRef:\n%s", cefLines[0])
	}
	// NUL and C0/DEL control bytes (ESC, BEL, BS, DEL) must be stripped from CEF header and extensions.
	ctrlCEF := audit.FormatCEF(audit.Event{
		Action:  "auth.login\x00\x1b[31mspoof\x07",
		Outcome: "success",
		Reason:  "before\x00\x1b[2J\x07\x7fafter",
	})
	for _, r := range ctrlCEF {
		if r < 0x20 || r == 0x7f {
			t.Fatalf("CEF output contained unstripped control byte 0x%02x: %q", r, ctrlCEF)
		}
	}
	if !strings.Contains(ctrlCEF, "reason=before[2Jafter") {
		t.Fatalf("expected stripped control bytes with readable payload intact, got: %q", ctrlCEF)
	}

	// 2. CSV export neutralises whitespace-prefixed formula in ticket_ref cleanly.
	var csvBuf bytes.Buffer
	if err := audit.ExportCSV(&csvBuf, []audit.Event{ev}); err != nil {
		t.Fatalf("ExportCSV: %v", err)
	}
	rows, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("parse exported CSV: len=%d err=%v", len(rows), err)
	}
	if rows[1][12] != "'  =CHG-2026-9999" {
		t.Fatalf("expected whitespace-prefixed ticket formula neutralised, got %q", rows[1][12])
	}

	// 3. JSONL export does NOT mangle '<script>' with HTML escapes and passes HMAC verification!
	var jsonlBuf bytes.Buffer
	if err := audit.ExportJSONL(&jsonlBuf, []audit.Event{ev}); err != nil {
		t.Fatalf("ExportJSONL: %v", err)
	}
	if strings.Contains(jsonlBuf.String(), `\u003cscript\u003e`) {
		t.Fatalf("JSONL unexpectedly HTML-escaped angle brackets")
	}
	ver, err := audit.VerifyJSONL(bytes.NewReader(jsonlBuf.Bytes()), hmacKey)
	if err != nil || !ver.Valid || !ver.HMACChecked || ver.TotalEvents != 1 {
		t.Fatalf("JSONL HMAC round-trip verification failed: err=%v res=%+v", err, ver)
	}
}
