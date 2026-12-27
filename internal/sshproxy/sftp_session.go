package sshproxy

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const sftpSubsystem = "sftp"

// sftpFinishTimeout is how long one side may take to finish after the other has.
const sftpFinishTimeout = 5 * time.Second

// Error lets a blocked command end a session that reports problems as errors.
func (b *BlockedCommand) Error() string { return b.String() }

// sftpSession logs the file transfers of one session.
type sftpSession struct {
	guard  *CommandGuard
	show   func(text string) error // adds text to the recording, for anyone watching or replaying it
	active func()
}

func (s *sftpSession) Active() { s.active() }

func (s *sftpSession) Operation(operation string) error {
	if err := s.show("sftp> " + operation + "\r\n"); err != nil {
		return err
	}
	blocked, err := s.guard.Command("sftp " + operation)
	if err != nil {
		return err
	}
	if blocked != nil {
		return blocked
	}
	return nil
}

func (s *sftpSession) Refused(operation, reason string) error {
	if err := s.show("Refused: " + reason + "\r\n"); err != nil {
		return err
	}
	return s.guard.record("session.file_refused", "refused", "medium", reason, map[string]any{"command": "sftp " + operation})
}

func (s *sftpSession) Failed(operation, reason string) error {
	reason = strings.Join(strings.Fields(sanitiseTerminalText(reason)), " ")
	return s.show(fmt.Sprintf("Failed on the host: %s: %.200s\r\n", operation, reason))
}

func (s *sftpSession) Transferred(t transferredFile) error {
	direction, verb := "download", "Downloaded"
	if t.Upload {
		direction, verb = "upload", "Uploaded"
	}
	details := map[string]any{"direction": direction, "path": t.Path, "bytes": t.Bytes, "sha256": t.SHA256}
	summary := fmt.Sprintf("%s %s (%d bytes)", verb, quotePath(t.Path), t.Bytes)
	if t.Interrupted {
		details["interrupted"] = true
		summary += ", interrupted before the file was closed"
	}
	if t.FailedParts > 0 {
		details["failed_writes"] = t.FailedParts
		summary += fmt.Sprintf(", but the host refused %d writes", t.FailedParts)
	}
	hashNote := "SHA-256 " + t.SHA256
	if t.SHA256 == "" {
		hashNote = "no hash, because it was not sent in order from the start"
	}
	if err := s.show(summary + "\r\n" + hashNote + "\r\n"); err != nil {
		return err
	}
	return s.guard.record("session.file_transferred", "success", "info", summary, details)
}

// relayFiles runs a file transfer session and returns once every file has been logged.
func relayFiles(relay *sftpRelay, client ssh.Channel, clientConn, host io.Closer, ending *Ending, stop func(error)) {
	hostDone := make(chan struct{})
	go func() {
		// A host normally finishes as soon as the client has. Do not wait for one that does not.
		<-relay.clientDone
		select {
		case <-hostDone:
		case <-time.After(sftpFinishTimeout):
			_ = host.Close()
		}
	}()
	relay.Run(stop)
	close(hostDone)
	_ = host.Close()
	ending.Wait()

	code := 1
	if relay.clientLeft.Load() {
		code = 0
	}
	sendExitStatus(client, code)
	_ = client.Close()
	select {
	case <-relay.clientDone:
	case <-time.After(sftpFinishTimeout):
		_ = clientConn.Close()
	}
	if err := relay.Finish(sftpFinishTimeout); err != nil {
		stop(err)
	}
}

// subsystemName reads the name from an SSH subsystem request.
func subsystemName(payload []byte) string {
	var msg struct{ Name string }
	if err := ssh.Unmarshal(payload, &msg); err != nil {
		return ""
	}
	return msg.Name
}

// sendExitStatus tells a native client how the remote program ended. Without it, ssh and scp report failure.
func sendExitStatus(ch ssh.Channel, code int) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
}

// exitCode turns the result of a remote shell into an exit status.
func exitCode(err error) int {
	var exit *ssh.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.ExitStatus()
	}
	return 255
}
