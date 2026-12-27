package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// checkAgainstEvents compares what an evidence bundle says with the audit events in it. Only those are signed, so whoever
// changes another file can make its hash fit again, but not its event.
func checkAgainstEvents(entries map[string][]byte) (problems []string) {
	fail := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	var meta struct {
		RecordingFileIncluded bool               `json:"recording_file_included"`
		Session               pam.PAMSession     `json:"session"`
		Grant                 *pam.AccessRequest `json:"grant"`
	}
	var commands []pam.SessionCommand
	var notes []pam.SessionNote
	for name, into := range map[string]any{"session-metadata.json": &meta, "commands.json": &commands, "session-notes.json": &notes} {
		if err := json.Unmarshal(entries[name], into); err != nil {
			fail("%s cannot be read: %v", name, err)
		}
	}
	events, err := bundleEvents(entries["audit-events.jsonl"])
	if err != nil {
		fail("audit-events.jsonl cannot be read: %v", err)
	}
	if len(problems) > 0 {
		return problems
	}

	ses := meta.Session
	problems = checkFiles(entries, events, ses.ID)
	started := false
	logged := map[int]audit.Event{}
	added := map[string]audit.Event{}
	hashes := map[string]bool{}
	for _, ev := range events {
		if ev.SessionID != ses.ID {
			continue
		}
		switch ev.Action {
		case "session.started", "session.failed": // a host can refuse to start a shell
			started = true
			if ev.GrantID != ses.GrantID || meta.Grant == nil || meta.Grant.ID != ses.GrantID {
				fail("the audit log says that request %q allowed this session, but session-metadata.json has another", ev.GrantID)
			}
			if ev.ActorEmail != ses.UserEmail || ev.TargetName != ses.TargetName {
				fail("the audit log says that %s started this session on %s, but session-metadata.json says %s on %s", ev.ActorEmail, ev.TargetName, ses.UserEmail, ses.TargetName)
			}
		case "session.command":
			logged[int(number(ev, "seq"))] = ev
		case "session.note_added":
			added[text(ev, "note_id")] = ev
		}
		// Someone can also have looked at the recording while the session was open. That event has the hash of what was there then.
		if hash := text(ev, "recording_sha256"); hash != "" && slices.Contains(sealed, ev.Action) {
			hashes[strings.ToLower(hash)] = true
		}
		if n := int(number(ev, "command_count")); n > len(commands) {
			fail("commands.json has %d commands, but there were %d", len(commands), n)
		}
	}
	if !started {
		fail("there is no audit event about the start of session %s", ses.ID)
	}

	for name := range entries {
		if name != "recording.cast" && name != "recording.guac" {
			continue
		}
		sum := sha256.Sum256(entries[name])
		if hash := hex.EncodeToString(sum[:]); len(hashes) == 0 && ses.Status == pam.SessionActive {
			break // the session was still open
		} else if len(hashes) == 0 {
			fail("no audit event says what the hash of %s was when the session ended", name)
		} else if len(hashes) > 1 || !hashes[hash] {
			fail("%s is not what was recorded: its SHA-256 is %s, and the audit log has another", name, hash)
		}
	}

	numbers := map[int]bool{}
	for _, c := range commands {
		numbers[c.Seq] = true
		ev, ok := logged[c.Seq]
		if !ok {
			fail("command %d is not in the audit log: %q", c.Seq, c.Command)
			continue
		}
		// Kubernetes requests are stored as they were, and commands in the way that the log prints them.
		if want := text(ev, "command"); c.Command != want && pam.PrintableCommand(c.Command) != want {
			fail("command %d is %q, but the audit log has %q", c.Seq, c.Command, want)
		}
		for detail, value := range map[string]bool{"redacted": c.Redacted, "flagged": c.Flagged} {
			if want, ok := ev.Details[detail].(bool); ok && want != value {
				fail("command %d: %s is %v, but the audit log has %v", c.Seq, detail, value, want)
			}
		}
	}
	for n, ev := range logged {
		if !numbers[n] {
			fail("command %d is missing from commands.json: %q", n, text(ev, "command"))
		}
		if n > 1 && logged[n-1].Seq == 0 {
			fail("the audit event about command %d is missing", n-1)
		}
	}

	for _, n := range notes {
		ev, ok := added[n.ID]
		hash := text(ev, "note_sha256")
		if !ok || ev.ActorEmail != n.AuthorEmail || int(number(ev, "note_length")) != len(n.Note) || hash != "" && hash != pam.NoteHash(n.Note) {
			fail("a note in session-notes.json does not match the audit log: %q by %s", n.Note, n.AuthorEmail)
		}
		delete(added, n.ID)
	}
	if len(added) > 0 {
		fail("%d notes are missing from session-notes.json", len(added))
	}

	if started && meta.Grant != nil {
		problems = append(problems, checkGrant(*meta.Grant, ses, events)...)
	}
	slices.Sort(problems)
	return problems
}

// checkFiles compares each file with the event about the export. That has the hash of all of them, and the number of the events
// before it, so nothing can be changed or left out.
func checkFiles(entries map[string][]byte, events []audit.Event, session string) (problems []string) {
	have := map[string]any{}
	for name, data := range entries {
		if name != "audit-events.jsonl" && name != "MANIFEST.sha256" { // their hashes cannot be in an event that is in one of them
			sum := sha256.Sum256(data)
			have[name] = hex.EncodeToString(sum[:])
		}
	}
	last := len(events) - 1
	if last < 0 || events[last].Action != "session.evidence_exported" || events[last].SessionID != session {
		return []string{"the last audit event is not the one about this export, so nothing proves what was in the bundle. Export the session again"}
	}
	exported, ok := events[last].Details["files"].(map[string]any)
	if !ok {
		return []string{"an earlier version of Sliprail made this bundle, and did not sign what was in it. Export the session again"}
	}
	if n := int(number(events[last], "audit_event_count")); n != last {
		problems = append(problems, fmt.Sprintf("audit-events.jsonl has %d events before the export, but there were %d", last, n))
	}
	chain := sha256.New()
	for _, ev := range events[:last] {
		fmt.Fprintln(chain, ev.EventHash)
	}
	switch text(events[last], "audit_events_sha256") {
	case hex.EncodeToString(chain.Sum(nil)):
	case "":
		problems = append(problems, "an earlier version of Sliprail made this bundle, and did not sign which audit events are in it. Export the session again")
	default:
		problems = append(problems, "audit-events.jsonl does not have the events that were exported")
	}
	for name, hash := range exported {
		if have[name] == nil {
			problems = append(problems, name+" is missing")
		} else if have[name] != hash {
			problems = append(problems, name+" is not what was exported")
		}
	}
	for name := range have {
		if exported[name] == nil {
			problems = append(problems, name+" was not in the bundle when it was exported")
		}
	}
	return problems
}

// checkGrant compares why someone had access, and who allowed it, with the audit log.
func checkGrant(grant pam.AccessRequest, ses pam.PAMSession, events []audit.Event) (problems []string) {
	fail := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	asked, emergency := false, false
	approved := map[string]bool{}
	reviewers := map[string]bool{}
	for _, ev := range events {
		if ev.GrantID != grant.ID || ev.Outcome != "success" {
			continue
		}
		switch ev.Action {
		case "access.requested", "access.break_glass_invoked":
			asked, emergency = true, ev.Action == "access.break_glass_invoked"
			// An email address can change between the request and the session. The ID of an account never does. The request keeps the old one.
			same := ev.ActorID != "" && ev.ActorID == grant.RequesterID && ev.ActorID == ses.UserID
			if ev.ActorEmail != grant.RequesterEmail || !same && ev.ActorEmail != ses.UserEmail {
				fail("the audit log says that %s asked for access, but session-metadata.json says %s", ev.ActorEmail, grant.RequesterEmail)
			}
			if ev.Reason != grant.Reason || ev.TicketRef != grant.TicketRef {
				fail("the request says %q (%s), but the audit log has %q (%s)", grant.Reason, grant.TicketRef, ev.Reason, ev.TicketRef)
			}
		case "access.approved", "access.approval_recorded":
			approved[ev.ActorEmail] = true
		case "access.break_glass_reviewed":
			reviewers[ev.ActorEmail] = true
		}
	}
	if !asked {
		fail("there is no audit event about request %s", grant.ID)
		return problems
	}
	if emergency != grant.IsBreakGlass {
		fail("session-metadata.json and the audit log do not agree on whether this was emergency access")
	}
	if by := grant.BreakGlassReviewedBy; by != "" && !reviewers[by] {
		fail("the audit log does not say that %s reviewed the emergency access", by)
	}
	for _, a := range grant.Approvals {
		if !approved[a.ReviewerEmail] {
			fail("the audit log does not say that %s approved the request", a.ReviewerEmail)
		}
	}
	return problems
}

func bundleEvents(raw []byte) (events []audit.Event, err error) {
	lines := bufio.NewScanner(bytes.NewReader(raw))
	lines.Buffer(nil, 4<<20)
	for lines.Scan() {
		if strings.TrimSpace(lines.Text()) == "" {
			continue
		}
		var record audit.SentinelRecord
		if err := json.Unmarshal(lines.Bytes(), &record); err != nil {
			return nil, err
		}
		ev, err := record.ToEvent()
		if err != nil {
			return nil, err
		}
		// Nothing else may be on the line, such as a second "Action", because the hash does not cover that.
		same := audit.ToSentinelRecord(ev)
		same.SchemaVersion, same.Product, same.ProductVersion = record.SchemaVersion, record.Product, record.ProductVersion
		var line bytes.Buffer
		enc := json.NewEncoder(&line)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(same); err != nil {
			return nil, err
		}
		if !bytes.Equal(bytes.TrimSpace(line.Bytes()), bytes.TrimSpace(lines.Bytes())) {
			return nil, fmt.Errorf("the line of event %d has something in it that its hash does not cover", ev.Seq)
		}
		// Only DetailsJSON is a part of the hash.
		ev.Details = nil
		if ev.DetailsJSON != "" {
			if err := json.Unmarshal([]byte(ev.DetailsJSON), &ev.Details); err != nil {
				return nil, err
			}
		}
		if len(record.Details)+len(ev.Details) > 0 && !reflect.DeepEqual(record.Details, ev.Details) {
			return nil, fmt.Errorf("the details of event %d are not the ones that its hash is for", ev.Seq)
		}
		events = append(events, ev)
	}
	return events, lines.Err()
}

// sealed are the events that say what the hash of the recording was when the session ended.
var sealed = []string{"session.ended", "session.expired", "session.killed", "session.failed", "session.recording_sealed", "session.recovered"}

func text(ev audit.Event, detail string) string {
	s, _ := ev.Details[detail].(string)
	return s
}

func number(ev audit.Event, detail string) float64 {
	n, _ := ev.Details[detail].(float64)
	return n
}
