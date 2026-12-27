package sshproxy

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/recfile"
)

// ErrRecordingSizeCapExceeded is returned when an active session's output exceeds SLIPRAIL_MAX_RECORDING_BYTES.
var ErrRecordingSizeCapExceeded = errors.New("session recording byte limit exceeded")

const maxRecordingReadBytes int64 = 128 * 1024 * 1024

var (
	errRecordingNotRegular = recfile.ErrNotRegular
	errRecordingTooLarge   = errors.New("recording file exceeds maximum readable size")
)

func digestMatchesConstantTime(actualHex, expectedHex string) bool {
	expected := strings.ToLower(strings.TrimSpace(expectedHex))
	actual := strings.ToLower(strings.TrimSpace(actualHex))
	if expected == "" || actual == "" || len(actual) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) == 1
}

// readRecordingOf reads a recording into memory. If somebody has changed the file, it returns what comes before the change. That
// is what Sliprail recorded, but the recording as a whole does not count as verified.
func (g *Gateway) readRecordingOf(ses pam.PAMSession) (text []byte, verified bool, err error) {
	r, err := g.pam.OpenRecording(ses)
	if err != nil {
		return nil, false, err
	}
	defer r.Close()
	text, err = io.ReadAll(io.LimitReader(r, maxRecordingReadBytes+1))
	changed := changedAfter(int64(len(text)), err)
	if err != nil && !changed {
		return nil, false, err
	}
	if int64(len(text)) > maxRecordingReadBytes {
		return nil, false, fmt.Errorf("%w (> %d byte limit)", errRecordingTooLarge, maxRecordingReadBytes)
	}
	sum := sha256.Sum256(text)
	return text, !changed && digestMatchesConstantTime(hex.EncodeToString(sum[:]), ses.RecordingSHA256), nil
}

// changedAfter reports whether a recording can be read up to a change in the file.
func changedAfter(size int64, err error) bool { return size > 0 && errors.Is(err, recfile.ErrChanged) }

// Recorder writes an asciicast v2 session recording (.cast) and computes its SHA-256 digest on the fly.
type Recorder struct {
	mu        sync.Mutex
	file      *recfile.Writer
	path      string
	hasher    hash.Hash
	bytesOut  int64
	maxBytes  int64
	startedAt time.Time
	closed    bool
	cols      int
	rows      int
}

type asciicastHeader struct {
	Version   int               `json:"version"`
	Width     int               `json:"width"`
	Height    int               `json:"height"`
	Timestamp int64             `json:"timestamp"`
	Title     string            `json:"title,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
}

// NewRecorder creates a new asciicast v2 file inside recordingsDir for sessionID without a size cap.
func NewRecorder(recordingsDir, sessionID, title string, width, height int) (*Recorder, error) {
	return NewRecorderWithLimit(recordingsDir, sessionID, title, width, height, 0)
}

func isSafeRecordingSessionID(id string) bool {
	if len(id) == 0 || len(id) > 128 || strings.Contains(id, "..") {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// NewRecorderWithLimit creates a new asciicast v2 file inside recordingsDir with an optional maxBytes cap (0 = unlimited).
func NewRecorderWithLimit(recordingsDir, sessionID, title string, width, height int, maxBytes int64) (*Recorder, error) {
	return newRecorder(recordingsDir, sessionID, title, width, height, maxBytes, nil)
}

// StartRecording starts the recording of a session. It is encrypted, unless that is turned off. The second result is its sealed
// key, which belongs in the database together with the session.
func StartRecording(svc *pam.Service, recordingsDir, sessionID, title string, width, height int, maxBytes int64) (*Recorder, string, error) {
	key, sealed, err := svc.NewRecordingKey(sessionID)
	if err != nil {
		return nil, "", err
	}
	r, err := newRecorder(recordingsDir, sessionID, title, width, height, maxBytes, key)
	return r, sealed, err
}

func newRecorder(recordingsDir, sessionID, title string, width, height int, maxBytes int64, key []byte) (*Recorder, error) {
	if !isSafeRecordingSessionID(sessionID) {
		return nil, fmt.Errorf("invalid session id for recording: %q", sessionID)
	}
	if dirInfo, lErr := os.Lstat(recordingsDir); lErr == nil {
		if !dirInfo.IsDir() {
			return nil, fmt.Errorf("recordings directory %q is not a real directory", recordingsDir)
		}
	} else if !os.IsNotExist(lErr) {
		return nil, fmt.Errorf("inspect recordings directory: %w", lErr)
	}
	if err := os.MkdirAll(recordingsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create recordings directory: %w", err)
	}
	if width <= 0 {
		width = 120
	}
	if height <= 0 {
		height = 34
	}
	path := filepath.Join(recordingsDir, sessionID+".cast")
	f, err := recfile.Create(path, key)
	if err != nil {
		return nil, fmt.Errorf("open recording file: %w", err)
	}

	now := time.Now().UTC()
	r := &Recorder{
		file:      f,
		path:      path,
		hasher:    sha256.New(),
		maxBytes:  maxBytes,
		startedAt: now,
		cols:      width,
		rows:      height,
	}

	hdr := asciicastHeader{
		Version:   2,
		Width:     width,
		Height:    height,
		Timestamp: now.Unix(),
		Title:     title,
		Env: map[string]string{
			"TERM":  "xterm-256color",
			"SHELL": "/bin/sh",
		},
	}
	hdrLine, err := json.Marshal(hdr)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("marshal asciicast header: %w", err)
	}
	if err := r.writeLine(append(hdrLine, '\n'), false); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return r, nil
}

// WriteOutput records terminal output bytes at the current elapsed timestamp.
// Returns ErrRecordingSizeCapExceeded if the configured byte cap would be exceeded.
func (r *Recorder) WriteOutput(data []byte) error {
	if r == nil || len(data) == 0 {
		return nil
	}
	return r.writeEvent("o", string(data), true)
}

// maxRecordedSide is the largest terminal that the console can draw.
const maxRecordedSide = 1000

// WriteResize records that the terminal has a new size. Without it, a full-screen program such as vim would
// be drawn in the wrong places when the recording is played.
func (r *Recorder) WriteResize(cols, rows int) error {
	if r == nil || cols < 1 || rows < 1 || cols > maxRecordedSide || rows > maxRecordedSide {
		return nil
	}
	r.mu.Lock()
	same := cols == r.cols && rows == r.rows
	r.cols, r.rows = cols, rows
	r.mu.Unlock()
	if same {
		return nil
	}
	return r.writeEvent("r", fmt.Sprintf("%dx%d", cols, rows), true)
}

// WriteMarker writes an asciicast v2 marker event (such as kill-switch, cap-reached, or expiry notices).
// Forensic markers are always permitted even if output hit the recording byte cap.
func (r *Recorder) WriteMarker(label string) error {
	if r == nil {
		return nil
	}
	return r.writeEvent("m", label, false)
}

func (r *Recorder) writeEvent(code, data string, enforceCap bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	elapsed := time.Since(r.startedAt).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	frame := []any{roundMillis(elapsed), code, data}
	encoded, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	return r.writeLine(append(encoded, '\n'), enforceCap)
}

func (r *Recorder) writeLine(line []byte, enforceCap bool) error {
	if enforceCap && r.maxBytes > 0 && r.bytesOut+int64(len(line)) > r.maxBytes {
		return ErrRecordingSizeCapExceeded
	}
	n, err := r.file.Write(line)
	if n > 0 {
		// Always hash and account for bytes written to disk, even on partial write errors,
		// so the sealed digest remains exact.
		_, _ = r.hasher.Write(line[:n])
		r.bytesOut += int64(n)
	}
	if err != nil {
		return fmt.Errorf("write recording: %w", err)
	}
	return nil
}

// BytesWritten returns the total recorded bytes written so far.
func (r *Recorder) BytesWritten() int64 {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bytesOut
}

// Path returns where the recording is stored. Sessions save it when they start, so that a recording cut
// short by a crash can still be found and sealed.
func (r *Recorder) Path() string {
	if r == nil {
		return ""
	}
	return r.path
}

// ElapsedSeconds returns seconds elapsed since recording began.
func (r *Recorder) ElapsedSeconds() float64 {
	if r == nil {
		return 0
	}
	return roundMillis(time.Since(r.startedAt).Seconds())
}

// Close flushes, closes, and seals the recording, returning path, SHA-256 hex digest, and byte length.
func (r *Recorder) Close() (path string, sha256Hex string, totalBytes int64, err error) {
	if r == nil {
		return "", "", 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return r.path, hex.EncodeToString(r.hasher.Sum(nil)), r.bytesOut, nil
	}
	r.closed = true
	err = r.file.Close()
	return r.path, hex.EncodeToString(r.hasher.Sum(nil)), r.bytesOut, err
}

// VerifyRecording checks a recording against the hash that it had when the session ended. It takes the result of opening the
// recording, and closes it.
func VerifyRecording(r *recfile.Reader, err error, expectedSHA256 string) (bool, string, error) {
	if err != nil {
		return false, "", err
	}
	defer r.Close()
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return false, "", err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	return digestMatchesConstantTime(actual, expectedSHA256), actual, nil
}

func roundMillis(sec float64) float64 {
	return float64(int64(sec*1000)) / 1000.0
}
