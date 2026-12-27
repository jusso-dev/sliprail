package rdp_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/rdp"
	"github.com/jusso-dev/sliprail/internal/store"
)

// recordingGuacd stands in for guacd. It makes a recording of the given size, and sends its name.
func recordingGuacd(t *testing.T, size int64) (addr string, recording chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	recording = make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		_, _ = rdp.ReadGuacInstruction(r)
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction(append([]string{"args"}, guacdArgs...)...))
		for {
			instr, err := rdp.ReadGuacInstruction(r)
			if err != nil {
				return
			}
			if instr[0] == "connect" {
				startRecording(guacdArgs, instr)
				path := filepath.Join(instr[6], instr[7])
				if size > 0 {
					_ = os.Truncate(path, size)
				}
				recording <- path
				break
			}
		}
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("ready", "$one"))
		_, _ = io.Copy(io.Discard, r)
	}()
	return ln.Addr().String(), recording
}

func (r *rdpRig) openDesktop(t *testing.T) (*websocket.Conn, pam.PAMSession) {
	t.Helper()
	ws, _, err := websocket.Dial(context.Background(), r.url, &websocket.DialOptions{HTTPHeader: r.header})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ws.CloseNow() })
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		sessions, err := r.pam.ListSessions(context.Background(), nil, string(pam.SessionActive))
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("the session did not start: %v", err)
		}
		if len(sessions) == 1 {
			return ws, sessions[0]
		}
	}
}

// The server is killed during a remote desktop session. When it starts again, it must seal and encrypt the recording.
func TestCrashDuringARemoteDesktop(t *testing.T) {
	ctx := context.Background()
	addr, recording := recordingGuacd(t, 0)
	rig := newRDPRig(t, addr)
	_, ses := rig.openDesktop(t)
	path := <-recording

	// The database as a new process finds it after kill -9.
	st, err := store.Open(filepath.Join(filepath.Dir(filepath.Dir(path)), "rdp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := audit.NewLogger(st, nil)
	svc := pam.NewService(st, log, false, make([]byte, 32))
	svc.SetRecordingsDir(filepath.Dir(path))
	if n, err := svc.RecoverOrphanedSessions(ctx); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	after, err := svc.GetSession(ctx, ses.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err == nil && strings.Contains(string(raw), "sync") {
		t.Errorf("the recording is still there in plain text: %s", filepath.Base(path))
	}
	if after.RecordingPath == "" || after.RecordingSHA256 == "" {
		t.Errorf("the session has no recording: path %q, sha256 %q, has_recording %v", after.RecordingPath, after.RecordingSHA256, after.HasRecording)
	}
	n := 0
	if err := svc.EncryptEarlierRecordings(ctx, func(string, error) { n++ }); err != nil || n == 0 && after.RecordingKey == "" {
		t.Errorf("encrypt-recordings does not find it either: %d, %v", n, err)
	}
}

// Encrypting a long recording takes a while, and a server that stops does not wait for it. So its hash must be in the audit log first.
func TestHashIsLoggedBeforeTheRecordingIsEncrypted(t *testing.T) {
	ctx := context.Background()
	addr, recording := recordingGuacd(t, 100<<20)
	rig := newRDPRig(t, addr)
	ws, ses := rig.openDesktop(t)
	<-recording
	_ = ws.CloseNow()
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		now, err := rig.pam.GetSession(ctx, ses.ID) // before the events
		if err != nil || time.Now().After(deadline) {
			t.Fatal("timeout", err)
		}
		if now.RecordingKey == "" {
			continue
		}
		events, err := rig.audit.Query(ctx, audit.QueryFilter{Action: "session.recording_sealed", SessionID: ses.ID, Limit: 5}, true)
		if err != nil || len(events) != 1 || events[0].Details["recording_sha256"] != now.RecordingSHA256 {
			t.Errorf("the recording is encrypted, but the audit log does not have its hash yet: %v %v", events, err)
		}
		return
	}
}
