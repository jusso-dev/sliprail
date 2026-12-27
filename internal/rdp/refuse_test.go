package rdp_test

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// A page cannot read the answer to a WebSocket request that was refused, so the reason comes as a Guacamole error.
func TestBrowserIsToldWhyADesktopCannotOpen(t *testing.T) {
	rig := newRDPRig(t, "")
	u, err := url.Parse(rig.url)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	header := rig.header.Clone()
	header.Set("Origin", "http://"+u.Host)
	ws, _, err := websocket.Dial(ctx, rig.url, &websocket.DialOptions{HTTPHeader: header, Subprotocols: []string{"guacamole"}})
	if err != nil {
		t.Fatalf("the browser gets no reason: %v", err)
	}
	defer ws.CloseNow()
	_, raw, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw); !strings.HasPrefix(got, "5.error,") || !strings.Contains(got, "Remote desktop is not set up on this server.") {
		t.Fatalf("got %q", got)
	}

	header.Set("Origin", "http://another.example")
	if ws, _, err := websocket.Dial(ctx, rig.url, &websocket.DialOptions{HTTPHeader: header, Subprotocols: []string{"guacamole"}}); err == nil {
		ws.CloseNow()
		t.Fatal("a page of another site can open the connection")
	}
}
