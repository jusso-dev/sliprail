package sshproxy

import (
	"fmt"
	"strings"

	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// bundleFacts is what the summary in an evidence bundle says.
type bundleFacts struct {
	organisation, exportedBy string
	session                  pam.PAMSession
	grant                    pam.AccessRequest
	target                   pam.Target
	recording                bool // it is in the bundle
	unchanged                bool
	damaged                  bool // so much that nothing of it can be read
	tooLarge                 bool // for the bundle, so it must be downloaded on its own
	notes                    int
	files                    []string
}

var bundleFileNotes = map[string]string{
	"README.txt":            "this summary",
	"transcript.txt":        "what was on the screen, as text",
	"recording.cast":        "the recording of the terminal. asciinema can play it too",
	"recording.guac":        "the recording of the desktop. Apache Guacamole can play it too",
	"commands.json":         "each command, and the alerts about them",
	"session-notes.json":    "what reviewers have noted",
	"session-metadata.json": "the session, the request, its approvals, and the target",
	"audit-events.jsonl":    "every audit event about the session and the request, each with its hash",
	"MANIFEST.sha256":       "the SHA-256 of each of these files",
}

// readme says in plain words what is in an evidence bundle, for someone who does not use Sliprail.
func (f bundleFacts) readme() string {
	var b strings.Builder
	row := func(label, format string, values ...any) {
		for i, value := range values {
			if text, ok := value.(string); ok {
				values[i] = sanitiseTranscriptHeaderField(text)
			}
		}
		fmt.Fprintf(&b, "%-13s%s\n", label, fmt.Sprintf(format, values...))
	}
	at := func(text string) string {
		t, err := store.ParseTime(text)
		if err != nil || t.IsZero() {
			return "unknown"
		}
		return t.In(store.ReportZone).Format("2 Jan 2006 15:04:05 MST")
	}
	s, g := f.session, f.grant
	b.WriteString("Evidence about one session, exported from Sliprail\n\n")
	row("Exported:", "%s by %s, %s", at(store.FormatTime(store.NowUTC())), f.exportedBy, f.organisation)
	b.WriteString("\n")
	from := ""
	if s.ClientIP != "" {
		from = ", from " + s.ClientIP
	}
	row("Person:", "%s%s", s.UserEmail, from)
	row("Target:", "%s (%s, %s, tier %d)", s.TargetName, string(s.Protocol), string(f.target.Environment), f.target.EAMTier)
	row("Started:", "%s", at(s.StartedAt))
	if s.EndedAt == "" {
		row("Ended:", "not yet")
	} else {
		reason := ""
		if s.TerminationReason != "" {
			reason = ", " + s.TerminationReason
		}
		row("Ended:", "%s%s", at(s.EndedAt), reason)
	}
	row("Reason:", "%s", g.Reason)
	if g.TicketRef != "" {
		row("Ticket:", "%s", g.TicketRef)
	}
	switch {
	case g.IsBreakGlass && g.BreakGlassReviewedAt == "":
		row("Approved by:", "nobody, because this was emergency access. Nobody has reviewed it yet")
	case g.IsBreakGlass:
		row("Approved by:", "nobody, because this was emergency access")
		row("Reviewed by:", "%s, %s. %s", g.BreakGlassReviewedBy, at(g.BreakGlassReviewedAt), g.BreakGlassReviewNote)
	case len(g.Approvals) == 0:
		row("Approved by:", "nobody, because this target did not need it")
	}
	for i, a := range g.Approvals {
		label, note := "Approved by:", ""
		if i > 0 {
			label = ""
		}
		if a.Note != "" {
			note = ". " + a.Note
		}
		row(label, "%s, %s%s", a.ReviewerEmail, at(a.ApprovedAt), note)
	}
	alerts := fmt.Sprintf("%d alerts", s.FlaggedCommandCount)
	if s.FlaggedCommandCount == 1 {
		alerts = "1 alert"
	}
	row("Commands:", "%d, with %s", s.CommandCount, alerts)
	row("Notes:", "%d", f.notes)
	switch {
	case f.damaged:
		row("Recording:", "CHANGED OR DAMAGED, so it cannot be read, and is not in this bundle")
	case f.tooLarge && f.unchanged:
		row("Recording:", "unchanged since the session ended, but too large for this bundle. Download it in Sliprail")
		row("  SHA-256:", "%s", s.RecordingSHA256)
	case f.tooLarge:
		row("Recording:", "CHANGED after the session ended, and too large for this bundle")
	case !f.recording:
		row("Recording:", "not in this bundle")
	case s.EndedAt == "":
		row("Recording:", "not complete, because the session is still open")
	case f.unchanged:
		row("Recording:", "unchanged since the session ended")
	default:
		row("Recording:", "CHANGED after the session ended")
	}

	b.WriteString("\nFiles\n")
	for _, name := range f.files {
		fmt.Fprintf(&b, "  %-23s%s\n", name, bundleFileNotes[name])
	}
	b.WriteString(`
How to check them
  With Sliprail:     sliprail verify-bundle --file <this bundle>
  Without Sliprail:  sha256sum -c MANIFEST.sha256   (on a Mac: shasum -a 256 -c MANIFEST.sha256)
  The first way also compares every file, this one too, with the audit event that the server wrote when it made the bundle.
  With the signing key of the audit log, it also shows that those events come from this server. Without the key, compare
  them with the copy in your SIEM.

How to read the commands
  [REDACTED: ...]     The log leaves this line out, because it may be a password. The recording shows what was on the
                      screen at that time.
  [may have run]      A key was pressed that runs the line in some programs. Nothing showed whether it did.
  [another program    Something else wrote to the screen while someone edited this line, such as a job in the background. The
  may have written    shell may have run it without that text. Compare it with the recording.
  a part of this]
  [this is what ran]  The target showed the whole line only after Enter, so this corrects the entry before it.
`)
	return b.String()
}
