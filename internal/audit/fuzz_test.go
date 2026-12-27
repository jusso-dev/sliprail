package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode"
)

func FuzzFormatCEFAndSanitiseCSVCell(f *testing.F) {
	f.Add("access.approved", "alice@acme.au", "prod|bastion\\01", "reason=ok\r\nmsg=injected", "=CMD|' /C calc'!A0")
	f.Add("session.killed", "bob\x00@acme.au", "host\x1b[31m", "line1\nline2\t\x7f", "\x00=HYPERLINK(\"http://evil\")")
	f.Add("auth.login", "carol@acme.au", "", "", "  \t+1+1")
	f.Add("audit.exported", "dave@acme.au", "syd-db", "normal note", "-2+3")
	f.Add("user.created", "eve@acme.au", "target", "a\\b=c|d", "@SUM(A1:A2)")

	f.Fuzz(func(t *testing.T, action, actor, target, reason, cell string) {
		if len(action)+len(actor)+len(target)+len(reason)+len(cell) > 4096 {
			return
		}
		cef := FormatCEF(Event{
			Seq:        42,
			EventID:    "evt-fuzz-1",
			Timestamp:  "2026-12-26T05:00:00Z",
			Action:     action,
			Outcome:    "success",
			Severity:   "high",
			ActorEmail: actor,
			ActorRole:  "admin",
			TargetName: target,
			ClientIP:   "10.0.0.1",
			Reason:     reason,
			TicketRef:  cell,
			EventHash:  "deadbeef",
		})
		for i := 0; i < len(cef); i++ {
			b := cef[i]
			if b < 0x20 || b == 0x7f {
				t.Fatalf("FormatCEF leaked control byte 0x%02x in %q", b, cef)
			}
		}

		safe := SanitiseCSVCell(cell)
		if safe != "" && safe[0] != '\'' {
			trimmed := strings.TrimLeftFunc(safe, func(r rune) bool {
				return unicode.IsSpace(r) || unicode.IsControl(r)
			})
			if len(trimmed) > 0 {
				switch trimmed[0] {
				case '=', '+', '-', '@':
					t.Fatalf("SanitiseCSVCell failed to neutralise formula prefix: input=%q output=%q", cell, safe)
				}
			}
		}
	})
}

func FuzzVerifyJSONLAndCheckpointReceipt(f *testing.F) {
	f.Add([]byte(""), []byte(`{}`), []byte("hmac-secret"))
	f.Add([]byte(`{"Sequence":1,"EventId":"e1","TimeGenerated":"2026-12-26T00:00:00.000Z","Action":"auth.login","Outcome":"success","PrevHash":"`+GenesisPrevHash+`","EventHash":"deadbeef"}`+"\n"),
		[]byte(`{"schema_version":1,"first_seq":1,"last_seq":1,"total_events":1,"head_hash":"deadbeef","checkpoint_sha256":"deadbeef"}`),
		[]byte(""))
	f.Add([]byte("not-json\n{}\n"), []byte("corrupt"), []byte("key123"))

	f.Fuzz(func(t *testing.T, jsonlData, cpJSON, hmacKey []byte) {
		if len(jsonlData) > 16384 || len(cpJSON) > 8192 || len(hmacKey) > 256 {
			return
		}
		// Never panic on arbitrary JSONL streams in either full-chain or subset verification.
		_, _ = VerifyJSONL(bytes.NewReader(jsonlData), hmacKey)
		_, _ = VerifyEventSubsetJSONL(bytes.NewReader(jsonlData), hmacKey)

		var cp Checkpoint
		if err := json.Unmarshal(cpJSON, &cp); err == nil {
			receiptErr := VerifyCheckpointReceipt(cp, hmacKey)
			res, err := VerifyCheckpointAgainstJSONL(cp, bytes.NewReader(jsonlData), hmacKey)
			if err == nil && receiptErr != nil && res.Valid {
				t.Fatalf("VerifyCheckpointAgainstJSONL reported Valid=true despite VerifyCheckpointReceipt error %v", receiptErr)
			}
		}
	})
}
