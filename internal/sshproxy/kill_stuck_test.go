package sshproxy_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/pam"
)

// stuckHost starts a host that never reads its input, and can print without stopping.
// It reports how many bytes it printed, and when its connection was closed.
func stuckHost(t *testing.T, print bool) (host string, port int, printed *atomic.Int64, closed chan struct{}) {
	t.Helper()
	printed, closed = &atomic.Int64{}, make(chan struct{})
	host, port = startHost(t, func(ch ssh.Channel, req *ssh.Request) {
		_ = req.Reply(true, nil)
		if print {
			go func() {
				line := strings.Repeat("y\r\n", 1000)
				for {
					n, err := io.WriteString(ch, line)
					printed.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
		for {
			if _, err := ch.SendRequest("still-there@test", true, nil); err != nil {
				close(closed)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	return host, port, printed, closed
}

// waitUntilStill waits until a counter has started and then stopped moving, which means the pipe is full.
func waitUntilStill(t *testing.T, count *atomic.Int64) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for last, still := int64(0), 0; still < 15; time.Sleep(20 * time.Millisecond) {
		if now := count.Load(); now != last || now == 0 {
			last, still = now, 0
		} else {
			still++
		}
		if time.Now().After(deadline) {
			t.Fatal("the connection never filled up")
		}
	}
}

// killNow uses the kill switch and requires the host's connection to close promptly.
func (n *nativeSSH) killNow(closed <-chan struct{}) {
	n.Helper()
	sessions, err := n.pam.ListSessions(context.Background(), nil, string(pam.SessionActive))
	if err != nil || len(sessions) != 1 {
		n.Fatalf("expected one live session, got %d, %v", len(sessions), err)
	}
	go func() { _, _ = n.pam.KillSession(context.Background(), n.admin, "", sessions[0].ID, "Stop now") }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		n.Fatal("the host was still connected 3 seconds after the kill switch was used")
	}
	if ses := n.sealedSession(); ses.Status != pam.SessionKilled {
		n.Fatalf("expected a killed session, got %+v", ses)
	}
}

func TestKillSwitchCutsTheHostOffWhenSomeoneStopsReading(t *testing.T) {
	flood := strings.Repeat("x", 32<<10)

	t.Run("native terminal, host not reading", func(t *testing.T) {
		host, port, _, closed := stuckHost(t, false)
		n := newNativeSSH(t, host, port, nil)
		shell, err := n.dial().NewSession()
		if err != nil {
			t.Fatal(err)
		}
		stdin, _ := shell.StdinPipe()
		if err := shell.Shell(); err != nil {
			t.Fatal(err)
		}
		sent := &atomic.Int64{}
		go func() {
			for {
				w, err := io.WriteString(stdin, flood)
				sent.Add(int64(w))
				if err != nil {
					return
				}
			}
		}()
		waitUntilStill(t, sent)
		n.killNow(closed)
	})

	t.Run("native terminal, client not reading", func(t *testing.T) {
		host, port, printed, closed := stuckHost(t, true)
		n := newNativeSSH(t, host, port, nil)
		shell, err := n.dial().NewSession()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = shell.StdoutPipe() // never read
		_, _ = shell.StdinPipe()  // held open, as a terminal would
		if err := shell.Shell(); err != nil {
			t.Fatal(err)
		}
		waitUntilStill(t, printed)
		n.killNow(closed)
	})

	for name, print := range map[string]bool{"browser terminal, host not reading": false, "browser terminal, client not reading": true} {
		t.Run(name, func(t *testing.T) {
			host, port, printed, closed := stuckHost(t, print)
			n := newNativeSSH(t, host, port, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(n.api, "http")+"/api/v1/sessions/connect/ssh?grant_id="+n.grant.ID,
				&websocket.DialOptions{HTTPHeader: http.Header{"Cookie": []string{n.cookie.Name + "=" + n.cookie.Value}}})
			if err != nil {
				t.Fatal(err)
			}
			defer ws.CloseNow()
			if print {
				waitUntilStill(t, printed)
			} else {
				sent := &atomic.Int64{}
				go func() {
					for wsjson.Write(ctx, ws, map[string]string{"type": "input", "data": flood}) == nil {
						sent.Add(1)
					}
				}()
				waitUntilStill(t, sent)
			}
			n.killNow(closed)
		})
	}
}
