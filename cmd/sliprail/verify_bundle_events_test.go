package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
)

// Someone changes a file in an evidence bundle, and makes every hash fit again. Only the audit events are signed, so the check
// must compare everything else with them.
func TestForgedEvidenceIsNoticed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "forged.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key := bytes.Repeat([]byte{7}, 32)
	ledger := audit.NewLogger(st, key)
	cast := []byte("{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"$ cat payroll.csv\\r\\n\"]\n")
	hashOf := func(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
	const olga, adam, dana, note = "olga@example.com.au", "adam@example.com.au", "dana@example.com.au", "Checked against CHG-1042"
	long := pam.PrintableCommand("echo " + strings.Repeat("x", 100_000)) // the log has only the start of it
	commands := []pam.SessionCommand{{Seq: 1, Command: long}, {Seq: 2, Command: "cat /etc/shadow", Flagged: true}, {Seq: 3, Command: "[REDACTED: sensitive prompt input]", Redacted: true}}
	entries := []audit.Entry{
		{Action: "access.requested", ActorEmail: olga, Reason: "Patch the app", TicketRef: "CHG-1042"},
		{Action: "access.approved", ActorEmail: adam, Reason: "ok"},
		{Action: "session.started", ActorEmail: olga, TargetName: "syd-pay-01", SessionID: "s"},
	}
	for _, c := range commands {
		entries = append(entries, audit.Entry{Action: "session.command", ActorEmail: olga, SessionID: "s", Details: map[string]any{"seq": c.Seq, "command": c.Command, "redacted": c.Redacted, "flagged": c.Flagged}})
	}
	entries = append(entries,
		audit.Entry{Action: "session.ended", ActorEmail: olga, SessionID: "s", Details: map[string]any{"command_count": 3, "recording_sha256": hashOf(cast)}},
		audit.Entry{Action: "session.recording_sealed", ActorEmail: "system:recorder", SessionID: "s", Details: map[string]any{"recording_sha256": hashOf(cast)}},
		audit.Entry{Action: "session.note_added", ActorEmail: dana, SessionID: "s", Details: map[string]any{"note_id": "n", "note_length": len(note), "note_sha256": pam.NoteHash(note)}},
	)
	for _, e := range entries {
		e.GrantID = "g"
		if _, err := ledger.Record(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	events, err := ledger.Query(ctx, audit.QueryFilter{}, true)
	if err != nil {
		t.Fatal(err)
	}

	transcript, err := sshproxy.RenderAsciicastTranscript(bytes.NewReader(cast), sshproxy.TranscriptMeta{SessionID: "s", Operator: olga})
	if err != nil {
		t.Fatal(err)
	}
	type bundle struct {
		session  pam.PAMSession
		grant    pam.AccessRequest
		commands []pam.SessionCommand
		notes    []pam.SessionNote
		events   []audit.Event
		cast     []byte
		raw      func(files map[string][]byte)
	}
	encode := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	honest := func() bundle {
		return bundle{
			session:  pam.PAMSession{ID: "s", GrantID: "g", TargetName: "syd-pay-01", UserEmail: olga, Status: pam.SessionEnded},
			grant:    pam.AccessRequest{ID: "g", RequesterEmail: olga, Reason: "Patch the app", TicketRef: "CHG-1042", Approvals: []pam.RequestApproval{{ReviewerEmail: adam}}},
			commands: slices.Clone(commands), notes: []pam.SessionNote{{ID: "n", AuthorEmail: dana, Note: note}}, events: slices.Clone(events), cast: slices.Clone(cast),
		}
	}
	filesOf := func(b bundle) map[string][]byte {
		b.session.RecordingSHA256 = hashOf(b.cast)
		return map[string][]byte{"session-metadata.json": encode(map[string]any{"recording_file_included": true, "session": b.session, "grant": b.grant}),
			"commands.json": encode(b.commands), "session-notes.json": encode(b.notes), "recording.cast": b.cast, "transcript.txt": []byte(transcript), "README.txt": []byte("Approved by: " + adam)}
	}
	hashes := map[string]string{}
	for name, data := range filesOf(honest()) {
		hashes[name] = hashOf(data)
	}
	for _, session := range []string{"another", "s"} {
		before, err := ledger.Query(ctx, audit.QueryFilter{}, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ledger.Record(ctx, audit.Entry{Action: "session.evidence_exported", ActorEmail: dana, SessionID: session, GrantID: "g", Details: map[string]any{
			"files": hashes, "audit_event_count": len(before), "audit_events_sha256": hashOfEvents(before)}}); err != nil {
			t.Fatal(err)
		}
	}
	if events, err = ledger.Query(ctx, audit.QueryFilter{}, true); err != nil {
		t.Fatal(err)
	}
	const export = 10 // the event about it
	check := func(t *testing.T, change func(*bundle)) BundleVerificationResult {
		t.Helper()
		b := honest()
		change(&b)
		files := filesOf(b)
		var lines bytes.Buffer
		if err := audit.ExportJSONL(&lines, b.events); err != nil {
			t.Fatal(err)
		}
		files["audit-events.jsonl"] = lines.Bytes()
		if b.raw != nil {
			b.raw(files)
		}
		path := filepath.Join(t.TempDir(), "bundle.zip")
		buildTestBundleZip(t, path, files, true)
		return VerifyEvidenceBundleFile(path, key)
	}
	swap := func(name, old, new string) func(*bundle) {
		return func(b *bundle) {
			b.raw = func(f map[string][]byte) {
				if !bytes.Contains(f[name], []byte(old)) {
					t.Fatalf("%s does not have %q", name, old)
				}
				f[name] = bytes.Replace(f[name], []byte(old), []byte(new), 1)
			}
		}
	}
	if res := check(t, func(*bundle) {}); !res.Valid {
		t.Fatalf("an honest bundle is refused: %q", res.Errors)
	}
	for name, c := range map[string]struct {
		change func(*bundle)
		says   string
	}{
		"another recording": {func(b *bundle) { b.cast = bytes.Replace(b.cast, []byte("payroll"), []byte("holiday"), 1) }, "recording.cast is not what was recorded"},
		"another command":   {func(b *bundle) { b.commands[1].Command = "cat /etc/motd" }, `command 2 is "cat /etc/motd"`},
		"a command is gone": {func(b *bundle) { b.commands = b.commands[:2] }, "command 3 is missing"},
		"an alert is gone":  {func(b *bundle) { b.commands[1].Flagged = false }, "flagged is false"},
		"a made-up command": {func(b *bundle) { b.commands = append(b.commands, pam.SessionCommand{Seq: 4, Command: "ls"}) }, "command 4 is not in the audit log"},
		"another person":    {func(b *bundle) { b.session.UserEmail = adam }, "started this session"},
		"another reason":    {func(b *bundle) { b.grant.Reason = "Emergency" }, `the audit log has "Patch the app"`},
		"another approver":  {func(b *bundle) { b.grant.Approvals[0].ReviewerEmail = dana }, "does not say that " + dana + " approved"},
		"no approver":       {func(b *bundle) { b.grant.Approvals = nil }, "session-metadata.json is not what was exported"},
		"another request":   {func(b *bundle) { b.grant.ID, b.session.GrantID = "h", "h" }, "allowed this session"},
		"an event is gone":  {func(b *bundle) { b.events = slices.Delete(b.events, 1, 2) }, "9 events before the export, but there were 10"},
		"an event is added": {func(b *bundle) { b.events = append(b.events, b.events[1]) }, "non-monotonic"},
		"from this morning": {func(b *bundle) { b.events = b.events[:export] }, "nothing proves what was in the bundle"},
		"emergency or not":  {func(b *bundle) { b.grant.IsBreakGlass = true }, "emergency access"},
		"another note":      {func(b *bundle) { b.notes[0].Note = "Checked against CHG-9999" }, "does not match the audit log"},
		"a note is gone":    {func(b *bundle) { b.notes = nil }, "1 notes are missing"},
		"command and event": {func(b *bundle) {
			b.commands = slices.Delete(b.commands, 1, 2)
			b.events = slices.Delete(b.events, 4, 5)
		}, "audit event about command 2 is missing"},
		"the last ones":         {func(b *bundle) { b.commands = b.commands[:2]; b.events = slices.Delete(b.events, 5, 6) }, "2 commands, but there were 3"},
		"no hash to go by":      {func(b *bundle) { b.events = slices.Delete(b.events, 6, 8); b.cast = []byte("{}\n") }, "no audit event says what the hash"},
		"no start":              {func(b *bundle) { b.events = slices.Delete(b.events, 2, 3) }, "no audit event about the start"},
		"details for people":    {func(b *bundle) { b.events[4].Details = map[string]any{"seq": 2.0, "command": "ls"} }, "not the ones that its hash is for"},
		"another summary":       {swap("README.txt", adam, dana), "README.txt is not what was exported"},
		"another transcript":    {swap("transcript.txt", "payroll", "holiday"), "transcript.txt is not what was exported"},
		"another header":        {swap("transcript.txt", olga, adam), "transcript.txt is not what was exported"},
		"another tier":          {swap("session-metadata.json", `"recording_bytes":0`, `"recording_bytes":7`), "session-metadata.json is not what was exported"},
		"no transcript":         {func(b *bundle) { b.raw = func(f map[string][]byte) { delete(f, "transcript.txt") } }, "transcript.txt is missing"},
		"one more file":         {func(b *bundle) { b.raw = func(f map[string][]byte) { f["NOTE.txt"] = []byte("All fine") } }, "NOTE.txt was not in the bundle"},
		"no export event":       {func(b *bundle) { b.events = slices.Delete(b.events, export, export+1) }, "nothing proves what was in the bundle"},
		"two actions on a line": {swap("audit-events.jsonl", `"Action":"access.approved"`, `"Action":"access.denied","Action":"access.approved"`), "its hash does not cover"},
		"a comment on a line":   {swap("audit-events.jsonl", `"Action":"access.approved"`, `"Action":"access.approved","Comment":"by the CIO"`), "its hash does not cover"},
		"not JSON":              {func(b *bundle) { b.raw = func(f map[string][]byte) { f["commands.json"] = []byte("[") } }, "commands.json cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			res := check(t, c.change)
			if res.Valid || !slices.ContainsFunc(res.Errors, func(e string) bool { return strings.Contains(e, c.says) }) {
				t.Errorf("valid %v, want a problem with %q in %q", res.Valid, c.says, res.Errors)
			}
		})
	}
}

// hashOfEvents is what the server logs about the events in a bundle.
func hashOfEvents(events []audit.Event) string {
	var chain strings.Builder
	for _, ev := range events {
		chain.WriteString(ev.EventHash + "\n")
	}
	sum := sha256.Sum256([]byte(chain.String()))
	return hex.EncodeToString(sum[:])
}
