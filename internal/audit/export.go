package audit

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"github.com/jusso-dev/sliprail/internal/config"
)

// SentinelRecord represents the structured JSON export format aligned with Microsoft Sentinel
// custom log table SliprailAudit_CL (following Keyring's KeyringAudit_CL convention) and Wedgetail SIEM.
type SentinelRecord struct {
	TimeGenerated  string         `json:"TimeGenerated"`
	SchemaVersion  int            `json:"SchemaVersion"`
	Sequence       int64          `json:"Sequence"`
	EventId        string         `json:"EventId"`
	Action         string         `json:"Action"`
	Outcome        string         `json:"Outcome"`
	Severity       string         `json:"Severity"`
	ActorId        string         `json:"ActorId,omitempty"`
	ActorEmail     string         `json:"ActorEmail,omitempty"`
	ActorRole      string         `json:"ActorRole,omitempty"`
	TargetId       string         `json:"TargetId,omitempty"`
	TargetName     string         `json:"TargetName,omitempty"`
	SessionId      string         `json:"SessionId,omitempty"`
	GrantId        string         `json:"GrantId,omitempty"`
	ClientIp       string         `json:"ClientIp,omitempty"`
	Reason         string         `json:"Reason,omitempty"`
	TicketRef      string         `json:"TicketRef,omitempty"`
	Details        map[string]any `json:"Details,omitempty"`
	DetailsRawJSON string         `json:"DetailsRawJson"`
	PrevHash       string         `json:"PrevHash"`
	EventHash      string         `json:"EventHash"`
	HMACSignature  string         `json:"HmacSignature,omitempty"`
	Product        string         `json:"Product"`
	ProductVersion string         `json:"ProductVersion"`
}

// ToSentinelRecord maps an internal audit Event to the Sentinel/Wedgetail JSON schema.
func ToSentinelRecord(ev Event) SentinelRecord {
	rawDetails := ev.DetailsJSON
	if rawDetails == "" {
		rawDetails, _ = canonicaliseDetails(ev.Details)
	}
	return SentinelRecord{
		TimeGenerated:  ev.Timestamp,
		SchemaVersion:  1,
		Sequence:       ev.Seq,
		EventId:        ev.EventID,
		Action:         ev.Action,
		Outcome:        ev.Outcome,
		Severity:       ev.Severity,
		ActorId:        ev.ActorID,
		ActorEmail:     ev.ActorEmail,
		ActorRole:      ev.ActorRole,
		TargetId:       ev.TargetID,
		TargetName:     ev.TargetName,
		SessionId:      ev.SessionID,
		GrantId:        ev.GrantID,
		ClientIp:       ev.ClientIP,
		Reason:         ev.Reason,
		TicketRef:      ev.TicketRef,
		Details:        ev.Details,
		DetailsRawJSON: rawDetails,
		PrevHash:       ev.PrevHash,
		EventHash:      ev.EventHash,
		HMACSignature:  ev.HMACSig,
		Product:        "Sliprail",
		ProductVersion: config.Version,
	}
}

// ToEvent converts a SentinelRecord back into an Event for offline hash-chain verification.
func (r SentinelRecord) ToEvent() (Event, error) {
	detailsJSON := r.DetailsRawJSON
	if detailsJSON == "" {
		var err error
		detailsJSON, err = canonicaliseDetails(r.Details)
		if err != nil {
			return Event{}, err
		}
	}
	return Event{
		Seq:         r.Sequence,
		EventID:     r.EventId,
		Timestamp:   r.TimeGenerated,
		Action:      r.Action,
		Outcome:     r.Outcome,
		Severity:    r.Severity,
		ActorID:     r.ActorId,
		ActorEmail:  r.ActorEmail,
		ActorRole:   r.ActorRole,
		TargetID:    r.TargetId,
		TargetName:  r.TargetName,
		SessionID:   r.SessionId,
		GrantID:     r.GrantId,
		ClientIP:    r.ClientIp,
		Reason:      r.Reason,
		TicketRef:   r.TicketRef,
		Details:     r.Details,
		DetailsJSON: detailsJSON,
		PrevHash:    r.PrevHash,
		EventHash:   r.EventHash,
		HMACSig:     r.HMACSignature,
	}, nil
}

// ParseLine reads a line that ExportJSONL or an archive has. The hash of an event covers DetailsRawJson but not Details, and nothing says
// which of two fields with the same name counts. So the line must be exactly the one that belongs to the event that the hash is for.
// Otherwise someone could write something else into it, and the check would still pass.
func ParseLine(line []byte) (Event, error) {
	line = bytes.TrimSpace(line)
	var record SentinelRecord
	if err := json.Unmarshal(line, &record); err != nil {
		return Event{}, err
	}
	ev, err := record.ToEvent()
	if err != nil {
		return Event{}, err
	}
	ev.Details = nil
	ev = withDetails(ev)
	same := ToSentinelRecord(ev)
	same.SchemaVersion, same.Product, same.ProductVersion = record.SchemaVersion, record.Product, record.ProductVersion
	var want bytes.Buffer
	enc := json.NewEncoder(&want)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(same); err != nil {
		return Event{}, err
	}
	if !bytes.Equal(bytes.TrimSpace(want.Bytes()), line) {
		return Event{}, fmt.Errorf("the line of event %d is not as Sliprail wrote it: it has something in it that its hash does not cover, or another program has written the file again", ev.Seq)
	}
	return ev, nil
}

// ExportJSONL writes audit events in newline-delimited JSON format for Microsoft Sentinel and Wedgetail.
func ExportJSONL(w io.Writer, events []Event) error {
	line := jsonLines(w)
	for _, ev := range events {
		if err := line(ev); err != nil {
			return err
		}
	}
	return nil
}

// jsonLines returns a function that writes one event as a line.
func jsonLines(w io.Writer) func(Event) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return func(ev Event) error {
		if err := enc.Encode(ToSentinelRecord(ev)); err != nil {
			return fmt.Errorf("encode audit event seq %d: %w", ev.Seq, err)
		}
		return nil
	}
}

// ExportCEF writes audit events in ArcSight Common Event Format (CEF:0) for Sentinel CEF and Wedgetail SIEM.
func ExportCEF(w io.Writer, events []Event) error {
	for _, ev := range events {
		line := FormatCEF(ev)
		if _, err := io.WriteString(w, line+"\n"); err != nil {
			return fmt.Errorf("write CEF line seq %d: %w", ev.Seq, err)
		}
	}
	return nil
}

// ExportCSV writes audit events as RFC 4180 CSV with spreadsheet formula-injection neutralisation
// (OWASP CSV Injection defence for auditors inspecting exports in Excel or LibreOffice).
func ExportCSV(w io.Writer, events []Event) error {
	cw := csv.NewWriter(w)
	header := []string{
		"seq", "timestamp", "event_id", "action", "outcome", "severity",
		"actor_email", "actor_role", "target_name", "session_id", "grant_id",
		"client_ip", "ticket_ref", "reason", "details_json", "prev_hash", "event_hash",
	}
	if err := cw.Write(header); err != nil {
		return fmt.Errorf("write CSV header: %w", err)
	}
	for _, ev := range events {
		detailsRaw := ev.DetailsJSON
		if detailsRaw == "" {
			detailsRaw, _ = canonicaliseDetails(ev.Details)
		}
		row := []string{
			strconv.FormatInt(ev.Seq, 10),
			SanitiseCSVCell(ev.Timestamp),
			SanitiseCSVCell(ev.EventID),
			SanitiseCSVCell(ev.Action),
			SanitiseCSVCell(ev.Outcome),
			SanitiseCSVCell(ev.Severity),
			SanitiseCSVCell(ev.ActorEmail),
			SanitiseCSVCell(ev.ActorRole),
			SanitiseCSVCell(ev.TargetName),
			SanitiseCSVCell(ev.SessionID),
			SanitiseCSVCell(ev.GrantID),
			SanitiseCSVCell(ev.ClientIP),
			SanitiseCSVCell(ev.TicketRef),
			SanitiseCSVCell(ev.Reason),
			SanitiseCSVCell(detailsRaw),
			SanitiseCSVCell(ev.PrevHash),
			SanitiseCSVCell(ev.EventHash),
		}
		if err := cw.Write(row); err != nil {
			return fmt.Errorf("write CSV row seq %d: %w", ev.Seq, err)
		}
	}
	cw.Flush()
	return cw.Error()
}

// SanitiseCSVCell prefixes spreadsheet formula trigger characters (=, +, -, @, tab, CR, LF),
// including after any leading ASCII/Unicode whitespace or control characters, with a leading
// apostrophe so spreadsheet applications treat the cell strictly as text (OWASP CSV Injection defence).
func SanitiseCSVCell(s string) string {
	if s == "" {
		return ""
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r', '\n', '\v', '\f':
		return "'" + s
	}
	trimmed := strings.TrimLeftFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + s
		}
	}
	return s
}

// FormatCEF formats a single audit Event as a CEF:0 syslog message.
func FormatCEF(ev Event) string {
	sevNum := cefSeverity(ev.Severity)
	name := cefEscapeHeader(fmt.Sprintf("Sliprail %s (%s)", ev.Action, ev.Outcome))
	sigID := cefEscapeHeader(ev.Action)

	var ext []string
	addExt := func(k, v string) {
		if v == "" {
			return
		}
		ext = append(ext, fmt.Sprintf("%s=%s", k, cefEscapeExt(v)))
	}

	addExt("rt", ev.Timestamp)
	addExt("externalId", ev.EventID)
	addExt("cn1Label", "Sequence")
	addExt("cn1", fmt.Sprintf("%d", ev.Seq))
	addExt("outcome", ev.Outcome)
	addExt("suser", ev.ActorEmail)
	addExt("suid", ev.ActorID)
	addExt("spriv", ev.ActorRole)
	addExt("dhost", ev.TargetName)
	addExt("duid", ev.TargetID)
	addExt("src", ev.ClientIP)
	if ev.SessionID != "" {
		addExt("cs1Label", "SessionId")
		addExt("cs1", ev.SessionID)
	}
	if ev.GrantID != "" {
		addExt("cs2Label", "GrantId")
		addExt("cs2", ev.GrantID)
	}
	if ev.TicketRef != "" {
		addExt("cs3Label", "TicketRef")
		addExt("cs3", ev.TicketRef)
	}
	if ev.EventHash != "" {
		addExt("cs4Label", "EventHash")
		addExt("cs4", ev.EventHash)
	}
	if ev.PrevHash != "" {
		addExt("cs5Label", "PrevHash")
		addExt("cs5", ev.PrevHash)
	}
	addExt("reason", ev.Reason)

	return fmt.Sprintf("CEF:0|Sliprail|Sliprail|%s|%s|%s|%d|%s",
		cefEscapeHeader(config.Version),
		sigID,
		name,
		sevNum,
		strings.Join(ext, " "),
	)
}

func cefSeverity(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 10
	case "high":
		return 8
	case "medium":
		return 5
	case "low":
		return 3
	default:
		return 1
	}
}

func cefEscapeHeader(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '|':
			b.WriteString(`\|`)
		case r == '\r' || r == '\n':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			// Strip C0/DEL control bytes (NUL, BEL, ESC, etc.) to prevent syslog/SIEM control injection.
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func cefEscapeExt(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '=':
			b.WriteString(`\=`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\n':
			b.WriteString(`\n`)
		case r < 0x20 || r == 0x7f:
			// Strip remaining C0/DEL control bytes (NUL, BEL, ESC, etc.) to prevent SIEM terminal/syslog injection.
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
