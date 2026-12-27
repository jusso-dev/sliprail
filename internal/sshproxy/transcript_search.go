package sshproxy

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
)

const (
	maxTranscriptSearchFiles    = 200
	maxTranscriptSearchBytes    = 256 << 20
	transcriptSearchPage        = 200
	maxTranscriptHitsPerSession = 5
	maxTranscriptSnippetRunes   = 220
	maxTranscriptLineBytes      = 64 * 1024
)

// TranscriptMatch represents a single matching line inside an ANSI-stripped asciicast v2 stream.
type TranscriptMatch struct {
	ElapsedSeconds float64 `json:"elapsed_seconds"`
	Snippet        string  `json:"snippet"`
	IsMarker       bool    `json:"is_marker,omitempty"`
}

// TranscriptSearchResult joins a matched terminal output line with its session metadata.
type TranscriptSearchResult struct {
	SessionID      string  `json:"session_id"`
	TargetName     string  `json:"target_name"`
	UserEmail      string  `json:"user_email"`
	Protocol       string  `json:"protocol"`
	StartedAt      string  `json:"started_at"`
	ElapsedSeconds float64 `json:"elapsed_seconds"`
	Snippet        string  `json:"snippet"`
	IsMarker       bool    `json:"is_marker,omitempty"`
	MatchCount     int     `json:"match_count"`
}

// SearchAsciicastTranscript scans an asciicast v2 stream for case-insensitive occurrences of query
// across ANSI-stripped terminal output and forensic markers, returning up to maxHits matches along
// with the total number of matching lines in the recording.
func SearchAsciicastTranscript(r io.Reader, query string, maxHits int) ([]TranscriptMatch, int, error) {
	needle := strings.ToLower(strings.TrimSpace(query))
	if needle == "" {
		return nil, 0, fmt.Errorf("search query is required")
	}
	if maxHits <= 0 {
		maxHits = maxTranscriptHitsPerSession
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	hasHeader := false
	var curLine strings.Builder
	var curElapsed float64
	lineStarted := false

	matches := make([]TranscriptMatch, 0, maxHits)
	totalMatches := 0

	flushLine := func(elapsed float64, isMarker bool) {
		raw := curLine.String()
		curLine.Reset()
		lineStarted = false
		clean := strings.TrimSpace(StripANSI(raw))
		if clean == "" {
			return
		}
		if strings.Contains(strings.ToLower(clean), needle) {
			totalMatches++
			if len(matches) < maxHits {
				matches = append(matches, TranscriptMatch{
					ElapsedSeconds: elapsed,
					Snippet:        extractSnippet(clean, needle, maxTranscriptSnippetRunes),
					IsMarker:       isMarker,
				})
			}
		}
	}

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if !hasHeader {
			var header asciicastHeader
			if err := json.Unmarshal([]byte(line), &header); err != nil {
				return nil, 0, fmt.Errorf("parse asciicast header: %w", err)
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
		case "m":
			if curLine.Len() > 0 {
				flushLine(curElapsed, false)
			}
			curLine.WriteString(data)
			flushLine(elapsed, true)
		case "o":
			// Split on newlines while keeping ANSI sequences intact across chunks on the same line.
			normalised := strings.ReplaceAll(data, "\r\n", "\n")
			parts := strings.Split(normalised, "\n")
			for i, part := range parts {
				if !lineStarted && part != "" {
					curElapsed = elapsed
					lineStarted = true
				}
				curLine.WriteString(part)
				if i < len(parts)-1 || curLine.Len() >= maxTranscriptLineBytes {
					flushLine(curElapsed, false)
				}
			}
		}
	}
	if curLine.Len() > 0 {
		flushLine(curElapsed, false)
	}
	if err := sc.Err(); err != nil {
		return matches, totalMatches, fmt.Errorf("read asciicast stream: %w", err)
	}
	if !hasHeader {
		return nil, 0, nil
	}
	return matches, totalMatches, nil
}

func extractSnippet(line, lowerNeedle string, maxRunes int) string {
	runes := []rune(line)
	if len(runes) <= maxRunes {
		return line
	}
	lowerLine := strings.ToLower(line)
	byteIdx := strings.Index(lowerLine, lowerNeedle)
	runeIdx := 0
	if byteIdx > 0 {
		runeIdx = len([]rune(lowerLine[:byteIdx]))
		if runeIdx > len(runes) {
			runeIdx = len(runes)
		}
	}
	start := runeIdx - maxRunes/3
	if start < 0 {
		start = 0
	}
	end := start + maxRunes
	if end > len(runes) {
		end = len(runes)
		start = end - maxRunes
		if start < 0 {
			start = 0
		}
	}
	var b strings.Builder
	if start > 0 {
		b.WriteString("...")
	}
	b.WriteString(string(runes[start:end]))
	if end < len(runes) {
		b.WriteString("...")
	}
	return b.String()
}

func pathWithinDir(dir, filePath string) bool {
	if strings.TrimSpace(dir) == "" || strings.TrimSpace(filePath) == "" {
		return false
	}
	absDir, err1 := filepath.Abs(dir)
	absFile, err2 := filepath.Abs(filePath)
	if err1 != nil || err2 != nil {
		return false
	}
	if realDir, err := filepath.EvalSymlinks(absDir); err == nil {
		absDir = realDir
	}
	if realFile, err := filepath.EvalSymlinks(absFile); err == nil {
		absFile = realFile
	} else if os.IsNotExist(err) {
		// If the target file is missing (for example a deleted recording), still canonicalise
		// its parent directory so OS-level symlinks (such as macOS /var -> /private/var) match absDir.
		if realParent, pErr := filepath.EvalSymlinks(filepath.Dir(absFile)); pErr == nil {
			absFile = filepath.Join(realParent, filepath.Base(absFile))
		}
	}
	rel, err := filepath.Rel(absDir, absFile)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (g *Gateway) handleSearchTranscripts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len([]rune(q)) < 2 {
		api.WriteError(w, http.StatusBadRequest, "search query q must be at least 2 characters")
		return
	}
	if len([]rune(q)) > 200 {
		api.WriteError(w, http.StatusBadRequest, "search query q cannot exceed 200 characters")
		return
	}
	userFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("user")))
	if len([]rune(userFilter)) > 128 {
		api.WriteError(w, http.StatusBadRequest, "user filter cannot exceed 128 characters")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 200)

	// A search reads a part of the recordings, from the newest to the oldest. The answer says where it stopped, so
	// that the next one can go on from there. Recordings are always read to their end.
	var (
		results                          = make([]TranscriptSearchResult, 0)
		sessionsScanned, sessionsMatched int
		bytesRead                        int64
		unreadable                       = make([]string, 0)
		searchedTo, before               = "", strings.TrimSpace(r.URL.Query().Get("before"))
		more                             bool
	)
	for done := false; !done; {
		sessions, err := g.pam.FindSessions(ctx, user, pam.SessionFilter{User: userFilter, Before: before, Limit: transcriptSearchPage})
		if err != nil {
			api.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, ses := range sessions {
			if ctx.Err() != nil {
				return
			}
			if sessionsScanned >= maxTranscriptSearchFiles || bytesRead >= maxTranscriptSearchBytes || len(results) >= limit {
				more = true
				break
			}
			before, searchedTo = ses.ID, ses.StartedAt
			if ses.RecordingPath == "" || strings.HasSuffix(strings.ToLower(ses.RecordingPath), ".guac") || !pathWithinDir(g.cfg.RecordingsDir, ses.RecordingPath) {
				continue
			}
			f, err := g.pam.OpenRecording(ses)
			if errors.Is(err, os.ErrNotExist) {
				continue // it was deleted at the end of its retention period
			}
			if err != nil {
				unreadable = append(unreadable, ses.ID)
				continue
			}
			sessionsScanned++
			counted := &countingReader{from: f}
			hits, totalInSession, err := SearchAsciicastTranscript(counted, q, maxTranscriptHitsPerSession)
			bytesRead += counted.n
			_ = f.Close()
			if err != nil {
				unreadable = append(unreadable, ses.ID)
			}
			if len(hits) == 0 {
				continue
			}
			sessionsMatched++
			for _, h := range hits {
				results = append(results, TranscriptSearchResult{
					SessionID:      ses.ID,
					TargetName:     ses.TargetName,
					UserEmail:      ses.UserEmail,
					Protocol:       string(ses.Protocol),
					StartedAt:      ses.StartedAt,
					ElapsedSeconds: h.ElapsedSeconds,
					Snippet:        h.Snippet,
					IsMarker:       h.IsMarker,
					MatchCount:     totalInSession,
				})
			}
		}
		done = more || len(sessions) < transcriptSearchPage
	}
	next := ""
	if more {
		next = before
	}

	if g.audit != nil {
		_, _ = g.audit.Record(ctx, audit.Entry{
			Action:     "sessions.transcript_search",
			Outcome:    "success",
			Severity:   "info",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			ClientIP:   auth.ClientIP(r),
			Details: map[string]any{
				"query":            q,
				"user_filter":      userFilter,
				"sessions_scanned": sessionsScanned,
				"sessions_matched": sessionsMatched,
				"results_returned": len(results),
			},
		})
	}

	api.WriteJSON(w, http.StatusOK, map[string]any{
		"query":            q,
		"sessions_scanned": sessionsScanned,
		"sessions_matched": sessionsMatched,
		"results":          results,
		"searched_to":      searchedTo, // when the oldest session that was looked at started
		"next":             next,       // for ?before=, or empty if there is nothing older
		"unreadable":       unreadable, // sessions whose recording could not be read, or not to its end
	})
}

// countingReader counts how much has been read.
type countingReader struct {
	from io.Reader
	n    int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.from.Read(p)
	c.n += int64(n)
	return n, err
}
