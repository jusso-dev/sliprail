package k8sproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
)

// Kubernetes multiplexes exec and attach over one WebSocket. The first byte of each message is a channel.
const (
	channelStdin  = 0
	channelStdout = 1
	channelStderr = 2
	channelResize = 4
	channelClose  = 255 // followed by the number of the channel that has ended, from v5 on

	maxExecMessage  = 4 << 20
	maxStdinMessage = 32 << 10
	ctrlC           = 0x03
)

// recordableProtocols are the exec protocols Sliprail can read. kubectl has used them since version 1.31.
var recordableProtocols = []string{"v5.channel.k8s.io", "v4.channel.k8s.io"}

const (
	oldKubectlReason = "this connection cannot be recorded; use kubectl 1.31 or later for exec and attach"
	// Every kubectl asks for an upgraded connection, so something on the way has taken that out.
	noUpgradeReason = "a proxy in front of Sliprail does not pass on WebSocket connections, which exec and attach need; ask an administrator to look at deploy/nginx/sliprail.conf"
)

// execProtocols returns the recordable protocols the client offered, or none if it is not opening a WebSocket.
func execProtocols(r *http.Request) []string {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return nil
	}
	var offered []string
	for _, header := range r.Header.Values("Sec-Websocket-Protocol") {
		for _, p := range strings.Split(header, ",") {
			if p = strings.TrimSpace(p); slices.Contains(recordableProtocols, p) {
				offered = append(offered, p)
			}
		}
	}
	return offered
}

// execFailure is kept briefly because kubectl answers any refused WebSocket by retrying with the older
// protocol, which would replace the cluster's real reason with one about kubectl's version.
type execFailure struct {
	at      time.Time
	code    int
	message string
}

const execFailureMemory = 10 * time.Second

// execRecording is one exec or attach. It is a session of its own, with its own recording, so that it
// can be played back, watched, and killed like an SSH session.
type execRecording struct {
	svc         *Service
	parent      *session
	id          string
	clientIP    string
	terminal    bool
	commands    bool // without a terminal, the input is a list of commands
	recorder    *sshproxy.Recorder
	broadcaster *sshproxy.SessionBroadcaster
	guard       *sshproxy.CommandGuard
	client      *websocket.Conn // client and cluster are guarded by mu until run starts
	cluster     *websocket.Conn
	ctx         context.Context
	cancel      context.CancelFunc
	clusterCtx  context.Context // ends first, so that the client can still be told why
	cutCluster  context.CancelFunc
	lastInput   atomic.Int64

	ending  *sshproxy.Ending
	mu      sync.Mutex
	status  pam.SessionStatus
	endedBy string
	reason  string
}

func (s *Service) handleExec(w http.ResponseWriter, r *http.Request, ses *session, grant pam.AccessRequest, target pam.Target,
	info requestInfo, protocols []string, clientIP, decodedPath, rawPath string, header http.Header) {
	fail := func(code int, reason, message string) {
		ses.rememberExecFailure(code, message)
		writeStatus(w, code, reason, message)
	}
	id := uuid.NewString()
	meta := sshproxy.LiveSessionMeta{SessionID: id, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name,
		UserEmail: ses.user.Email, ExpiresAt: grant.ExpiresAt}
	// The kubeconfig session already holds any exclusive lock on the target.
	if _, ok := s.registry.TryAcquireSessionSlot(meta, false, s.cfg.MaxConcurrentSessions, s.cfg.MaxUserSessions); !ok {
		fail(http.StatusTooManyRequests, "TooManyRequests", "Sliprail: concurrent session limit reached; close another session first")
		return
	}
	defer s.registry.ReleaseSessionSlot(target.ID, id)

	recorder, recordingKey, err := sshproxy.StartRecording(s.pam, s.cfg.RecordingsDir, id, fmt.Sprintf("%s: %s", target.Name, pam.PrintableCommand(info.String())), 120, 34, s.cfg.MaxRecordingBytes)
	if err != nil {
		log.Printf("kubernetes proxy: could not start a recording: %v", err)
		fail(http.StatusInternalServerError, "InternalError", "Sliprail could not start a recording, so the connection was not opened")
		return
	}
	if _, err := s.pam.CreateSession(r.Context(), pam.PAMSession{
		ID: id, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: target.Protocol,
		UserID: ses.user.ID, UserEmail: ses.user.Email, ClientIP: clientIP, Status: pam.SessionActive, ExpiresAt: grant.ExpiresAt,
		RecordingPath: recorder.Path(),
		RecordingKey:  recordingKey,
	}); err != nil {
		_, _, _, _ = recorder.Close()
		_ = os.Remove(recorder.Path())
		fail(http.StatusInternalServerError, "InternalError", "Sliprail could not record this session, so it was not opened")
		return
	}

	// The cluster gets the options as Sliprail read them, so that both agree on what was asked for.
	query := r.URL.Query()
	e := &execRecording{
		svc: s, parent: ses, id: id, clientIP: clientIP, recorder: recorder,
		terminal:    kubeBool(query, "tty"),
		commands:    readsCommands(info.command),
		broadcaster: sshproxy.NewSessionBroadcaster(),
		status:      pam.SessionEnded,
		ending:      sshproxy.NewEnding(),
	}
	e.guard = sshproxy.NewCommandGuard(s.pam, s.audit, recorder, e.identity(), target.EAMTier)
	e.ctx, e.cancel = context.WithCancel(ses.ctx)
	defer e.cancel()
	e.clusterCtx, e.cutCluster = context.WithCancel(e.ctx)
	defer e.cutCluster()
	e.guard.OnFailure(func() {
		e.end(pam.SessionKilled, "system:policy", notLogged)
	})
	e.lastInput.Store(time.Now().UnixNano())
	e.record("session.started", "", map[string]any{"command": pam.PrintableCommand(info.String()), "terminal": e.terminal, "parent_session_id": ses.id})
	s.registry.RegisterObservable(meta, e.broadcaster, func(by, reason string, expired bool) {
		status := pam.SessionKilled
		if expired {
			status = pam.SessionExpired
		}
		e.end(status, by, reason)
	})
	defer e.seal()
	if _, _, err := s.pam.ValidateActiveGrant(context.Background(), grant.ID, ses.user.ID); err != nil {
		// Access ended while the session was being set up, before the kill switch could find it.
		e.end(pam.SessionKilled, "system:grant", "Access ended while connecting: "+err.Error())
		fail(http.StatusForbidden, "Forbidden", "Sliprail: "+err.Error())
		return
	}

	if blocked, err := e.guard.Command(info.String()); err != nil || blocked != nil {
		message := "Sliprail could not check this command, so it was not run"
		if blocked != nil {
			message = "Sliprail: " + blocked.String()
			e.end(pam.SessionKilled, "system:policy", blocked.String())
		} else {
			e.end(pam.SessionFailed, "system:policy", message)
		}
		fail(http.StatusForbidden, "Forbidden", message)
		return
	}

	upstream := *ses.upstream
	upstream.Path, upstream.RawPath, upstream.RawQuery = decodedPath, rawPath, query.Encode()
	cluster, res, err := websocket.Dial(e.clusterCtx, upstream.String(), &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: ses.transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		HTTPHeader: header, Subprotocols: protocols,
	})
	if err != nil {
		code, message := describeRefusal(res, err)
		e.end(pam.SessionFailed, "cluster", message)
		fail(code, http.StatusText(code), message)
		return
	}
	defer cluster.CloseNow()
	cluster.SetReadLimit(maxExecMessage)
	client, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{cluster.Subprotocol()}})
	if err != nil {
		e.end(pam.SessionFailed, ses.user.Email, "The client connection could not be opened")
		return
	}
	defer client.CloseNow()
	client.SetReadLimit(maxExecMessage)
	e.mu.Lock()
	e.client, e.cluster = client, cluster
	e.mu.Unlock()
	e.run()
}

// describeRefusal turns a failed upgrade into the cluster's own explanation where there is one.
func describeRefusal(res *http.Response, err error) (int, string) {
	if res == nil || res.StatusCode < 400 || !errors.Is(err, websocket.ErrBadStatus) {
		log.Printf("kubernetes proxy: exec: %v", err)
		return http.StatusBadGateway, "Sliprail could not open the connection to the cluster"
	}
	var status struct {
		Message string `json:"message"`
	}
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1024))
	if json.Unmarshal(body, &status) == nil && status.Message != "" {
		return res.StatusCode, status.Message
	}
	return res.StatusCode, fmt.Sprintf("the cluster refused the connection: %s", http.StatusText(res.StatusCode))
}

// kubeBool reads a query option the way the Kubernetes API does: any value other than 0 or false means yes.
func kubeBool(q url.Values, name string) bool {
	return q.Has(name) && q.Get(name) != "0" && !strings.EqualFold(q.Get(name), "false")
}

var shells = []string{"sh", "bash", "ash", "dash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "pwsh", "su"}

// readsCommands reports whether a command without a terminal is likely to run its input as commands. It finds a
// shell behind another program too, such as "env sh". The input of every other command is still recorded, and
// still checked against the rules that end a session.
func readsCommands(command []string) bool {
	for i, arg := range command {
		if !slices.Contains(shells, path.Base(arg)) {
			continue
		}
		for j, option := range command[i+1:] {
			if !strings.HasPrefix(option, "-") {
				break
			}
			if !strings.HasPrefix(option, "--") && strings.Contains(option, "c") {
				// The commands are in the next argument, and the input is data unless they start another shell.
				words := strings.FieldsFunc(strings.Join(command[i+1+j+1:], " "), func(r rune) bool {
					return !unicode.IsLetter(r) && r != '_' && r != '-'
				})
				return slices.ContainsFunc(words, func(w string) bool { return slices.Contains(shells, w) })
			}
		}
		return true
	}
	return len(command) == 0 // attach joins whatever the container runs, which is often a shell
}

func (e *execRecording) run() {
	stopIdle := e.watchIdle()
	defer stopIdle()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		e.copyFromClient()
	}()
	e.copyFromCluster()
	e.ending.Wait()
	e.cancel()
	wg.Wait()
}

func (e *execRecording) copyFromClient() {
	for {
		kind, msg, err := e.client.Read(e.ctx)
		if err != nil {
			// The client left. Tell the cluster, so that it stops the command. An unfinished line is dropped:
			// half a command must not run because a connection failed.
			_ = e.cluster.Close(websocket.StatusNormalClosure, "")
			return
		}
		if kind != websocket.MessageBinary || len(msg) == 0 {
			e.end(pam.SessionFailed, "system:recorder", "The client sent data that Sliprail cannot record")
			return
		}
		ok := true
		switch {
		case msg[0] == channelStdin:
			e.lastInput.Store(time.Now().UnixNano())
			e.parent.touch()
			ok = e.input(msg[1:])
		case msg[0] == channelClose && len(msg) > 1 && msg[1] == channelStdin:
			ok = e.endOfInput() && e.toCluster(msg)
		case msg[0] == channelResize:
			var size struct{ Width, Height int }
			if json.Unmarshal(msg[1:], &size) == nil {
				e.guard.Resize(size.Width, size.Height)
				_ = e.recorder.WriteResize(size.Width, size.Height)
				e.broadcaster.Resize(size.Width, size.Height)
			}
			ok = e.toCluster(msg)
		case msg[0] == channelClose:
			ok = e.toCluster(msg)
		}
		if !ok {
			return
		}
	}
}

// input logs and checks what the client sends to the command, then passes on what may go now.
func (e *execRecording) input(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	if e.terminal {
		blocked, err := e.guard.Input(data, func(keys []byte) error {
			if !e.stdin(keys) {
				return io.ErrClosedPipe
			}
			return nil
		})
		if errors.Is(err, sshproxy.ErrNotSent) {
			return false // the cluster has gone
		}
		if blocked != nil {
			_ = e.toCluster([]byte{channelStdin, ctrlC})
		}
		return e.allowed(blocked, err)
	}
	if err := e.recorder.WriteInput(data); err != nil {
		e.recordingFailed(err)
		return false
	}
	if e.commands {
		ready, blocked, err := e.guard.Script(data)
		return e.stdin(ready) && e.allowed(blocked, err)
	}
	return e.allowed(e.guard.Data(data)) && e.stdin(data)
}

// endOfInput checks and sends a last line that had no line break.
func (e *execRecording) endOfInput() bool {
	if e.terminal || !e.commands {
		return true
	}
	ready, blocked, err := e.guard.EndScript()
	return e.allowed(blocked, err) && e.stdin(ready)
}

// notLogged is why a session ends if a command cannot be saved.
const notLogged = "Commands could not be checked and logged, so the session was ended"

func (e *execRecording) allowed(blocked *sshproxy.BlockedCommand, err error) bool {
	if err != nil {
		log.Printf("kubernetes proxy: session %s: %v", e.id, err)
		e.end(pam.SessionKilled, "system:policy", notLogged)
		return false
	}
	if blocked != nil {
		e.end(pam.SessionKilled, "system:policy", blocked.String())
		return false
	}
	return true
}

func (e *execRecording) stdin(data []byte) bool {
	for part := range slices.Chunk(data, maxStdinMessage) {
		if !e.toCluster(append([]byte{channelStdin}, part...)) {
			return false
		}
	}
	return true
}

func (e *execRecording) toCluster(msg []byte) bool {
	return e.cluster.Write(e.clusterCtx, websocket.MessageBinary, msg) == nil
}

func (e *execRecording) copyFromCluster() {
	for {
		kind, msg, err := e.cluster.Read(e.clusterCtx)
		if err != nil {
			code := websocket.CloseStatus(err)
			if code == -1 {
				code = websocket.StatusGoingAway
			}
			if e.clusterCtx.Err() == nil {
				_ = e.client.Close(code, "")
			}
			return
		}
		if len(msg) > 1 && (msg[0] == channelStdout || msg[0] == channelStderr) {
			if !e.terminal {
				e.parent.touch() // a long export or log tail is work in progress, not an unattended terminal
			}
			// Record first. Output that could not be recorded must not reach the operator.
			if err := e.recordOutput(msg[1:]); err != nil {
				e.recordingFailed(err)
				return
			}
		}
		if err := e.client.Write(e.ctx, kind, msg); err != nil {
			return
		}
	}
}

func (e *execRecording) recordOutput(data []byte) error {
	e.guard.ObserveOutput(data)
	if !e.terminal {
		// Without a terminal, lines end in \n alone and playback would drift to the right.
		data = []byte(strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n", "\r\n"))
	}
	if err := e.recorder.WriteOutput(data); err != nil {
		return err
	}
	e.broadcaster.PublishOutput(data)
	return nil
}

func (e *execRecording) recordingFailed(err error) {
	if errors.Is(err, sshproxy.ErrRecordingSizeCapExceeded) {
		_ = e.recorder.WriteMarker("RECORDING LIMIT REACHED")
		e.record("session.recording_cap_reached", "The recording reached its size limit", nil)
		e.end(pam.SessionKilled, "system:recorder", "The recording reached its size limit")
		return
	}
	log.Printf("kubernetes proxy: recording failed: %v", err)
	e.end(pam.SessionKilled, "system:recorder", "The session could not be recorded")
}

// watchIdle ends an unattended terminal. Commands without a terminal are left to finish.
func (e *execRecording) watchIdle() (stop func()) {
	limit := e.parent.idleAfter
	if limit <= 0 || !e.terminal {
		return func() {}
	}
	ticker := time.NewTicker(max(limit/20, 10*time.Millisecond))
	go func() {
		for {
			select {
			case <-e.ctx.Done():
				return
			case <-ticker.C:
				if time.Since(time.Unix(0, e.lastInput.Load())) >= limit {
					e.end(pam.SessionEnded, "system:idle", fmt.Sprintf("No input for %s", limit))
					return
				}
			}
		}
	}()
	return ticker.Stop
}

// end records why the session finished and closes both connections. Only the first call counts.
func (e *execRecording) end(status pam.SessionStatus, by, reason string) {
	var notice []byte
	e.ending.Run(func() {
		e.mu.Lock()
		e.status, e.endedBy, e.reason = status, by, reason
		cluster := e.cluster
		e.mu.Unlock()
		e.cutCluster()
		if cluster != nil {
			// Cancelling alone closes the connection only while something is reading from it.
			go func() { _ = cluster.CloseNow() }()
		}
		if status == pam.SessionKilled || status == pam.SessionExpired {
			notice = []byte(sshproxy.TerminationNotice(by, reason))
			_ = e.recorder.WriteOutput(notice)
			_ = e.recorder.WriteMarker(fmt.Sprintf("%s: %s", status, reason))
			e.broadcaster.PublishOutput(notice)
		}
	}, func() {
		e.mu.Lock()
		client := e.client
		e.mu.Unlock()
		if notice != nil && client != nil {
			_ = client.Write(e.ctx, websocket.MessageBinary, append([]byte{channelStderr}, notice...))
		}
	}, e.cancel)
}

// seal finishes the recording once both connections have closed.
func (e *execRecording) seal() {
	if e.parent.ctx.Err() != nil {
		e.end(pam.SessionEnded, "system:kubeconfig", "The kubeconfig session ended")
	}
	e.end(pam.SessionEnded, "", "")
	e.mu.Lock()
	status, by, reason := e.status, e.endedBy, e.reason
	e.mu.Unlock()
	e.broadcaster.Close(string(status), reason)
	e.guard.Finish()
	recPath, digest, size, err := e.recorder.Close()
	if err != nil {
		log.Printf("warning: could not seal recording %s: %v", e.id, err)
	}
	if err := e.svc.pam.FinalizeSession(context.Background(), e.id, status, recPath, digest, size, e.guard.Count(), by, reason); err != nil {
		log.Printf("warning: could not finalise session %s: %v", e.id, err)
	}
	e.svc.registry.Unregister(e.id)
	action := "session.ended"
	if status == pam.SessionExpired {
		action = "session.expired"
	}
	e.record(action, reason, map[string]any{"status": string(status), "terminated_by": by, "command_count": e.guard.Count(),
		"recording_sha256": digest, "recording_bytes": size})
}

func (e *execRecording) identity() audit.Entry {
	u, t := e.parent.user, e.parent.target
	return audit.Entry{ActorID: u.ID, ActorEmail: u.Email, ActorRole: string(u.Role), TargetID: t.ID, TargetName: t.Name,
		SessionID: e.id, GrantID: e.parent.grantID, ClientIP: e.clientIP}
}

func (e *execRecording) record(action, reason string, details map[string]any) {
	if e.svc.audit == nil {
		return
	}
	entry := e.identity()
	entry.Action, entry.Outcome, entry.Reason = action, "success", reason
	if details == nil {
		details = map[string]any{}
	}
	details["protocol"] = string(pam.ProtocolKubernetes)
	entry.Details = details
	if action == "session.ended" || action == "session.expired" {
		e.svc.audit.RecordAfterwards(entry)
		return
	}
	if _, err := e.svc.audit.Record(context.Background(), entry); err != nil {
		log.Printf("warning: could not record %s: %v", action, err)
	}
}

// touch restarts the kubeconfig session's idle timer.
func (ses *session) touch() {
	ses.mu.Lock()
	defer ses.mu.Unlock()
	if ses.idleTimer != nil && !ses.ended {
		ses.idleTimer.Reset(ses.idleAfter)
	}
}

func (ses *session) rememberExecFailure(code int, message string) {
	ses.mu.Lock()
	defer ses.mu.Unlock()
	ses.execFailed = execFailure{at: time.Now(), code: code, message: message}
}

func (ses *session) recentExecFailure() (execFailure, bool) {
	ses.mu.Lock()
	defer ses.mu.Unlock()
	return ses.execFailed, time.Since(ses.execFailed.at) < execFailureMemory
}
