package sshproxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// TranscriptMeta provides optional forensic context prepended to a plain-text session transcript.
type TranscriptMeta struct {
	SessionID         string
	TargetName        string
	Operator          string
	StartedAt         string
	EndedAt           string
	RecordingSHA256   string
	RecordingVerified bool
}

var (
	ansiDCSRe       = regexp.MustCompile(`\x1b[PX^_][\s\S]*?(?:\x1b\\|\x07)`)
	ansiOSCRe       = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiUntermOSCRe = regexp.MustCompile(`\x1b\][^\x07\x1b\n]*`)
	ansiCSIRe       = regexp.MustCompile(`(?:\x1b\[|\x{009b})[0-9;?]*[ -/]*[@-~]`)
	ansiCharsetRe   = regexp.MustCompile(`\x1b[()*+\-./][0-9A-Za-z]`)
	ansiEscRe       = regexp.MustCompile(`\x1b[@-Z\\-_]`)
)

// StripANSI removes terminal DCS/APC, OSC (terminated and unterminated), 7-bit/8-bit CSI,
// charset designator, C1 control, and 2-byte ESC control sequences and normalises line breaks
// and simple backspaces so recorded terminal streams become clean forensic text.
func StripANSI(raw string) string {
	cleaned := ansiDCSRe.ReplaceAllString(raw, "")
	cleaned = ansiOSCRe.ReplaceAllString(cleaned, "")
	cleaned = ansiUntermOSCRe.ReplaceAllString(cleaned, "")
	cleaned = ansiCSIRe.ReplaceAllString(cleaned, "")
	cleaned = ansiCharsetRe.ReplaceAllString(cleaned, "")
	cleaned = ansiEscRe.ReplaceAllString(cleaned, "")
	cleaned = strings.ReplaceAll(cleaned, "\r\n", "\n")

	var out []rune
	for _, r := range cleaned {
		switch r {
		case '\x08', '\x7f':
			if len(out) > 0 && out[len(out)-1] != '\n' {
				out = out[:len(out)-1]
			}
		case '\r':
			// Treat standalone CR as rewriting the current line only if followed by printable content;
			// dropping lone CR avoids ugly ^M artefacts in plain-text reports.
		case '\x00', '\x07', '\x1b':
			// Drop NUL, BEL, and stray ESC control bytes.
		default:
			// Preserve newline, tab, printable ASCII, and non-C1 Unicode runes (exclude C1 0x80..0x9f).
			if r == '\n' || r == '\t' || (r >= 0x20 && (r < 0x80 || r > 0x9f)) {
				out = append(out, r)
			}
		}
	}
	return string(out)
}

// RenderAsciicastTranscript converts an asciicast v2 stream into a clean, ANSI-stripped plain-text
// forensic transcript preserving timestamped markers (such as kill switches and policy blocks).
func RenderAsciicastTranscript(r io.Reader, meta TranscriptMeta) (string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var header asciicastHeader
	hasHeader := false
	var body strings.Builder

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if !hasHeader {
			if err := json.Unmarshal([]byte(line), &header); err != nil {
				return "", fmt.Errorf("parse asciicast header: %w", err)
			}
			hasHeader = true
			continue
		}
		var frame []json.RawMessage
		if err := json.Unmarshal([]byte(line), &frame); err != nil || len(frame) < 3 {
			continue
		}
		var elapsed float64
		var code, data string
		_ = json.Unmarshal(frame[0], &elapsed)
		_ = json.Unmarshal(frame[1], &code)
		_ = json.Unmarshal(frame[2], &data)

		switch code {
		case "o":
			body.WriteString(data)
		case "m":
			label := strings.TrimSpace(StripANSI(data))
			if label != "" {
				body.WriteString(fmt.Sprintf("\n[+%s MARKER] %s\n", formatElapsed(elapsed), label))
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("read asciicast stream: %w", err)
	}
	if !hasHeader {
		return "", fmt.Errorf("empty asciicast stream")
	}

	var out strings.Builder
	out.WriteString("Sliprail session transcript\n")
	if v := sanitiseTranscriptHeaderField(meta.SessionID); v != "" {
		fmt.Fprintf(&out, "Session ID:  %s\n", v)
	}
	if v := sanitiseTranscriptHeaderField(meta.TargetName); v != "" {
		fmt.Fprintf(&out, "Target:      %s\n", v)
	}
	if v := sanitiseTranscriptHeaderField(meta.Operator); v != "" {
		fmt.Fprintf(&out, "Operator:    %s\n", v)
	}
	if v := sanitiseTranscriptHeaderField(header.Title); v != "" {
		fmt.Fprintf(&out, "Title:       %s\n", v)
	}
	if v := sanitiseTranscriptHeaderField(meta.StartedAt); v != "" {
		fmt.Fprintf(&out, "Started:     %s\n", v)
	}
	if v := sanitiseTranscriptHeaderField(meta.EndedAt); v != "" {
		fmt.Fprintf(&out, "Ended:       %s\n", v)
	}
	if v := sanitiseTranscriptHeaderField(meta.RecordingSHA256); v != "" {
		state := "unchanged since the session ended"
		if meta.EndedAt == "" {
			state = "not complete, because the session is still open"
		} else if !meta.RecordingVerified {
			state = "CHANGED after the session ended"
		}
		fmt.Fprintf(&out, "Recording:   SHA-256 %s, %s\n", v, state)
	}
	out.WriteString("==========================================================\n\n")
	out.WriteString(StripANSI(body.String()))
	if !strings.HasSuffix(out.String(), "\n") {
		out.WriteByte('\n')
	}
	return out.String(), nil
}

func sanitiseTranscriptHeaderField(s string) string {
	clean := StripANSI(s)
	clean = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(clean)
	return strings.TrimSpace(clean)
}

func formatElapsed(sec float64) string {
	if sec < 0 {
		sec = 0
	}
	totalMS := int64(sec * 1000)
	mins := totalMS / 60000
	secs := (totalMS % 60000) / 1000
	ms := totalMS % 1000
	return fmt.Sprintf("%02d:%02d.%03d", mins, secs, ms)
}
