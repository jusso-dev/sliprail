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

	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/rdp"
)

// How long the kill switch, and the end of a session, leave a recording without a hash.
func TestKilledDesktopHasNoHashYet(t *testing.T) {
	ctx := context.Background()
	addr, _ := lateGuacd(t, 0)
	rig := newRDPRig(t, addr)
	ws, ses := rig.openDesktop(t)
	defer ws.CloseNow()
	start := time.Now()
	if _, err := rig.pam.KillSession(ctx, rig.admin, "", ses.ID, "Stop"); err != nil {
		t.Fatal(err)
	}
	answered := time.Since(start)
	var without time.Duration
	for time.Since(start) < 25*time.Second {
		now, err := rig.pam.GetSession(ctx, ses.ID)
		if err != nil {
			t.Fatal(err)
		}
		if now.RecordingSHA256 != "" {
			break
		}
		if now.Status == pam.SessionKilled {
			without = time.Since(start)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("the kill switch answered after %v. The session was killed, but without a hash, for %v", answered.Round(time.Millisecond), without.Round(time.Millisecond))
}

// Somebody closes a desktop and opens it again at once, as when they reload the page. The target allows one session at a time.
func TestDesktopIsOpenedAgainAtOnce(t *testing.T) {
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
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
						_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("ready", "$one"))
					}
				}
			}()
		}
	}()
	rig := newRDPRig(t, ln.Addr().String())
	ws, ses := rig.openDesktop(t)
	_ = ws.CloseNow()
	target, err := rig.pam.GetTarget(ctx, ses.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	if _, err := rig.pam.UpdateTarget(ctx, rig.admin, "", target.ID, pam.TargetInput{Name: target.Name, Protocol: target.Protocol, Hostname: target.Hostname, Port: target.Port, Environment: target.Environment,
		EAMTier: target.EAMTier, CredentialID: target.CredentialID, ExclusiveSession: &yes}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // the browser has gone, and guacd too
	start := time.Now()
	for time.Since(start) < 15*time.Second {
		again, _, err := websocket.Dial(ctx, rig.url, &websocket.DialOptions{HTTPHeader: rig.header})
		if err == nil {
			readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, data, _ := again.Read(readCtx)
			cancel()
			_ = again.CloseNow()
			if strings.Contains(string(data), "ready") {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("the same person was refused for another %v", took.Round(100*time.Millisecond))
	}
}
