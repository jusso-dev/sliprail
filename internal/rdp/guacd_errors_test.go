package rdp_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/rdp"
)

// guacd says why a desktop did not open in words for its own log, and then keeps the connection open. The person at the desktop must
// read what to do, the session must end at once, and nobody may take it for one that went well.
func TestErrorsOfGuacdAreExplainedAndEndTheSession(t *testing.T) {
	for _, tc := range []struct {
		text, code string // as guacd 1.6.0 sends them
		says       string
		status     pam.SessionStatus
		action     string
	}{
		{"Authentication failure (invalid credentials?)", "769", "did not accept the username or the password", pam.SessionFailed, "session.failed"},
		{"SSL/TLS connection failed (untrusted/self-signed certificate?)", "519", "certificate of the server is not trusted", pam.SessionFailed, "session.failed"},
		{"DNS lookup failed (incorrect hostname?)", "519", "name of the server was not found", pam.SessionFailed, "session.failed"},
		{"Server refused connection (wrong security type?)", "519", "check the host and the port", pam.SessionFailed, "session.failed"},
		{"Server refused connection.", "520", "too many open", pam.SessionFailed, "session.failed"},
		{"Aborted. See logs.", "520", "check the log of guacd", pam.SessionFailed, "session.failed"},
		{"Logged off.", "523", "signed out on the server", pam.SessionEnded, "session.ended"},
	} {
		t.Run(tc.text, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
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
						_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("ready", "$refused")+rdp.EncodeGuacInstruction("error", tc.text, tc.code))
					}
				}
			}()

			rig := newRDPRig(t, ln.Addr().String())
			ws, _, err := websocket.Dial(ctx, rig.url, &websocket.DialOptions{HTTPHeader: rig.header})
			if err != nil {
				t.Fatal(err)
			}
			defer ws.CloseNow()
			var got strings.Builder
			for {
				_, data, err := ws.Read(ctx)
				if err != nil {
					break
				}
				got.Write(data)
			}
			if ctx.Err() != nil || !strings.Contains(got.String(), tc.says) || strings.Contains(got.String(), tc.text) || strings.Count(got.String(), "5.error,") != 1 {
				t.Fatalf("expected one error that says %q and then the end, got %q, %v", tc.says, got.String(), ctx.Err())
			}

			var sessions []pam.PAMSession
			for len(sessions) == 0 || sessions[0].Status == pam.SessionActive || sessions[0].RecordingSHA256 == "" {
				if sessions, err = rig.pam.ListSessions(ctx, nil, ""); err != nil {
					t.Fatalf("the session did not end: %+v, %v", sessions, err)
				}
				time.Sleep(50 * time.Millisecond)
			}
			if ses := sessions[0]; ses.Status != tc.status || !strings.Contains(ses.TerminationReason, tc.says) {
				t.Fatalf("got the status %s because of %q", ses.Status, ses.TerminationReason)
			}
			var events []audit.Event
			for len(events) == 0 && ctx.Err() == nil {
				events, _ = rig.audit.Query(ctx, audit.QueryFilter{Action: tc.action, Limit: 5}, true)
				time.Sleep(20 * time.Millisecond)
			}
			if len(events) != 1 || !strings.Contains(fmt.Sprint(events[0].Details), tc.text+" "+tc.code) || (events[0].Outcome == "success") != (tc.status == pam.SessionEnded) {
				t.Fatalf("the audit log should have what guacd said, got %+v", events)
			}
		})
	}
}
