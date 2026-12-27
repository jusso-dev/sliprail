package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
)

// RefuseConnection answers a request for a terminal or a desktop that cannot start. A page cannot read the answer to a
// WebSocket request that was refused. So for a browser it opens the connection, only to send the frame with the reason.
// The options must be the ones of the real connection, because they keep out pages of other sites.
func RefuseConnection(w http.ResponseWriter, r *http.Request, status int, message string, opts *websocket.AcceptOptions, frame string) {
	// Every browser names the page in Origin. Chrome leaves Sec-Fetch-Mode out of these requests.
	if r.Header.Get("Origin") == "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		WriteError(w, status, message)
		return
	}
	conn, err := websocket.Accept(w, r, opts)
	if err != nil {
		return // it has answered already
	}
	defer conn.CloseNow()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
	defer cancel()
	_ = conn.Write(ctx, websocket.MessageText, []byte(frame))
	_ = conn.Close(websocket.StatusPolicyViolation, "refused")
}
