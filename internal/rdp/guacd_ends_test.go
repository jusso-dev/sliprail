package rdp_test

import (
	"bufio"
	"context"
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

// A desktop can also end on the other side: someone signs out in Windows, or guacd stops. The person must read what happened, and the
// session must end then, not when they leave the page.
func TestDesktopEndsOnTheOtherSide(t *testing.T) {
	for name, tc := range map[string]struct {
		last         string // what guacd sends last
		closes       bool   // and whether it closes the connection then
		says, action string
		status       pam.SessionStatus
	}{
		"signed out":              {rdp.EncodeGuacInstruction("disconnect"), false, "The desktop was closed on the server", "session.ended", pam.SessionEnded},
		"signed out, and closed":  {rdp.EncodeGuacInstruction("disconnect"), true, "The desktop was closed on the server", "session.ended", pam.SessionEnded},
		"guacd stops":             {rdp.EncodeGuacInstruction("sync", "1"), true, "Sliprail lost the connection to guacd", "session.failed", pam.SessionFailed},
		"guacd stops in a letter": {"4.sy", true, "Sliprail lost the connection to guacd", "session.failed", pam.SessionFailed},
	} {
		t.Run(name, func(t *testing.T) {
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
						_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("ready", "$ends"))
						time.Sleep(300 * time.Millisecond)
						_, _ = io.WriteString(conn, tc.last)
						if tc.closes {
							return
						}
					}
				}
			}()

			rig := newRDPRig(t, ln.Addr().String())
			ws, _, err := websocket.Dial(ctx, rig.url, &websocket.DialOptions{HTTPHeader: rig.header})
			if err != nil {
				t.Fatal(err)
			}
			defer ws.CloseNow()
			started := time.Now()
			var got strings.Builder
			for {
				_, data, err := ws.Read(ctx)
				if err != nil {
					break
				}
				got.Write(data)
			}
			if took := time.Since(started); !strings.Contains(got.String(), tc.says) || took > 5*time.Second {
				t.Fatalf("after %v, the person reads %q", took, got.String())
			}
			var sessions []pam.PAMSession
			for len(sessions) == 0 || sessions[0].Status == pam.SessionActive || sessions[0].RecordingSHA256 == "" {
				if sessions, err = rig.pam.ListSessions(ctx, nil, ""); err != nil {
					t.Fatalf("the session did not end: %+v, %v", sessions, err)
				}
				time.Sleep(50 * time.Millisecond)
			}
			if ses := sessions[0]; ses.Status != tc.status || !strings.Contains(ses.TerminationReason, tc.says) {
				t.Errorf("got the status %s because of %q", ses.Status, ses.TerminationReason)
			}
			var events []audit.Event
			for len(events) == 0 && ctx.Err() == nil {
				events, _ = rig.audit.Query(ctx, audit.QueryFilter{Action: tc.action, Limit: 5}, true)
				time.Sleep(20 * time.Millisecond)
			}
			if len(events) != 1 {
				t.Errorf("the audit log has %d of these events", len(events))
			}
		})
	}
}
