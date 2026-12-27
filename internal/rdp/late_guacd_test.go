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

	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/rdp"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
)

// lateGuacd stands in for a guacd that writes on for a second after the connection to it was closed. The real ones did that for 0.05
// to more than 3.8 seconds: 1.5.5 in 15 of 15 sessions, and 1.6.0 in 10 of 15.
func lateGuacd(t *testing.T, size int64) (addr string, done chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	done = make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		_, _ = rdp.ReadGuacInstruction(r)
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction(append([]string{"args"}, guacdArgs...)...))
		path := ""
		for path == "" {
			instr, err := rdp.ReadGuacInstruction(r)
			if err != nil {
				return
			}
			if instr[0] == "connect" {
				startRecording(guacdArgs, instr)
				path = filepath.Join(instr[6], instr[7])
			}
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Error(err)
			return
		}
		if size > 0 {
			_ = f.Truncate(size)
		}
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("ready", "$one"))
		_, _ = io.Copy(io.Discard, r) // until Sliprail closes the connection
		for range 20 {
			time.Sleep(50 * time.Millisecond)
			_, _ = io.WriteString(f, "4.sync,8.12345678;")
		}
		_ = f.Close()
		done <- path
	}()
	return ln.Addr().String(), done
}

func TestGuacdWritesOnAfterTheEnd(t *testing.T) {
	for name, c := range map[string]struct {
		size    int64
		encrypt bool
	}{"small, encrypted": {0, true}, "300 MB, encrypted": {300 << 20, true}, "small, SLIPRAIL_ENCRYPT_RECORDINGS=false": {0, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			addr, done := lateGuacd(t, c.size)
			rig := newRDPRig(t, addr)
			rig.pam.EncryptRecordings(c.encrypt)
			ws, ses := rig.openDesktop(t)
			_ = ws.CloseNow()
			path := <-done
			var now pam.PAMSession
			for deadline := time.Now().Add(25 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
				now, _ = rig.pam.GetSession(ctx, ses.ID)
				if now.Status != pam.SessionActive && (now.RecordingKey != "" || !c.encrypt) {
					break
				}
			}
			if _, err := os.Stat(path); err == nil && c.encrypt {
				err := rig.pam.EncryptFinishedRecording(ctx, ses.ID)
				t.Errorf("the plain recording stays for good (%s): %v", filepath.Base(path), err)
			}
			r, err := rig.pam.OpenRecording(now)
			ok, got, err := sshproxy.VerifyRecording(r, err, now.RecordingSHA256)
			if err != nil || !ok {
				t.Errorf("an honest recording counts as changed: the audit log has %.12s, the file %.12s, %v", now.RecordingSHA256, got, err)
			}
			if r, err := rig.pam.OpenRecording(now); err == nil && c.size == 0 {
				text, _ := io.ReadAll(r)
				_ = r.Close()
				t.Logf("guacd wrote 20 more instructions, and the recording has %d of them", strings.Count(string(text), "12345678"))
			}
		})
	}
}
