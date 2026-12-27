package rdp_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/rdp"
)

// Someone selects "End session". The browser tells guacd, and guacd can hang up before the browser does. That is an ordinary end.
func TestAPersonWhoLeavesADesktopIsNoFailure(t *testing.T) {
	for name, answer := range map[string]string{"guacd hangs up": "", "guacd says goodbye too": rdp.EncodeGuacInstruction("disconnect")} {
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
					switch instr[0] {
					case "connect":
						startRecording(guacdArgs, instr)
						_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("ready", "$leaves"))
					case "disconnect":
						_, _ = io.WriteString(conn, answer)
						return
					}
				}
			}()

			rig := newRDPRig(t, ln.Addr().String())
			ws, _, err := websocket.Dial(ctx, rig.url, &websocket.DialOptions{HTTPHeader: rig.header})
			if err != nil {
				t.Fatal(err)
			}
			defer ws.CloseNow()
			if _, _, err := ws.Read(ctx); err != nil {
				t.Fatal(err)
			}
			if err := ws.Write(ctx, websocket.MessageText, []byte(rdp.EncodeGuacInstruction("disconnect"))); err != nil {
				t.Fatal(err)
			}
			for err == nil { // the browser is slow to hang up
				_, _, err = ws.Read(ctx)
			}
			var sessions []pam.PAMSession
			for len(sessions) == 0 || sessions[0].Status == pam.SessionActive || sessions[0].RecordingSHA256 == "" {
				if sessions, err = rig.pam.ListSessions(ctx, nil, ""); err != nil {
					t.Fatalf("the session did not end: %+v, %v", sessions, err)
				}
				time.Sleep(50 * time.Millisecond)
			}
			if ses := sessions[0]; ses.Status != pam.SessionEnded || ses.TerminationReason != "" {
				t.Errorf("got the status %s because of %q", ses.Status, ses.TerminationReason)
			}
			var events []audit.Event
			for len(events) == 0 && ctx.Err() == nil {
				events, _ = rig.audit.Query(ctx, audit.QueryFilter{Action: "session.ended", Limit: 5}, true)
				time.Sleep(20 * time.Millisecond)
			}
			if len(events) != 1 {
				t.Errorf("the audit log has %d of these events", len(events))
			}
		})
	}
}
