package sshproxy

import (
	"context"
	"fmt"
	"maps"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// startStage is a step on the way to a session.
type startStage string

const (
	stageCertificate startStage = "certificate"
	stageCredential  startStage = "credential"
	stageSignIn      startStage = "sign_in"
	stageSession     startStage = "session"
	stageTerminal    startStage = "terminal"
	stageRecording   startStage = "recording"
	stageDatabase    startStage = "database"
	stageShell       startStage = "remote_shell"
	stageFiles       startStage = "remote_sftp"
)

// notStarted logs why a session did not start, and returns a sentence for the person who wanted it. The error itself goes only to the
// audit log, because it says things about this server, such as where it keeps the recordings.
func (g *Gateway) notStarted(session audit.Entry, stage startStage, err error, details map[string]any) string {
	severity := "medium"
	if stage == stageRecording || stage == stageDatabase { // then nobody can start one
		severity = "high"
	}
	if g.audit != nil {
		session.Action, session.Outcome, session.Severity = "session.failed", "failed", severity
		session.Details = map[string]any{"stage": string(stage), "error": err.Error()}
		maps.Copy(session.Details, details)
		_, _ = g.audit.Record(context.Background(), session)
	}
	if store.DiskFull(err) {
		return store.DiskFullMessage
	}
	host := session.TargetName
	switch stage {
	case stageCertificate:
		return "Sliprail could not make an SSH certificate for this session. Ask an administrator to check SSH certificates under Credentials."
	case stageCredential:
		return "The credential of this target does not work for SSH. Ask an administrator to check it under Credentials."
	case stageSession:
		return host + " accepted the sign-in, but opened no session. It may allow only a few at a time. Ask an administrator to check its SSH settings."
	case stageTerminal:
		return host + " does not give this account a terminal. Ask an administrator to check PermitTTY in its SSH settings."
	case stageRecording:
		return "This session could not be recorded, so it was not started. Ask an administrator to check the disk and the recordings folder of Sliprail."
	case stageDatabase:
		return "Sliprail could not save this session, so it was not started. Ask an administrator to check the disk of Sliprail."
	case stageFiles:
		return host + " does not offer file transfer over SFTP. Ask an administrator to check the sftp subsystem in its SSH settings."
	case stageShell:
		return host + " did not start a shell for this account. Ask an administrator to check the account there."
	}
	return "The session on " + host + " did not start. An administrator can see why in the audit log."
}

func noHostKey(target pam.Target) string {
	return target.Name + " cannot be used yet, because its host key is not saved. Ask an administrator to edit it under Targets."
}

// What someone reads who connects with a ticket that does not work, or without one.
const (
	ticketRefused = "This ticket does not work. A ticket opens one session, within two minutes. For a new one, open Requests in Sliprail and select \"Use my SSH client\"."
	ticketNeeded  = "You need a ticket to connect. Open Requests in Sliprail, select \"Use my SSH client\", and run the command that it shows."
)

// noSlot says why there is no room for another session.
func noSlot(target pam.Target, conflict *SlotConflict) string {
	switch conflict.Kind {
	case SlotConflictExclusiveTarget:
		return fmt.Sprintf("%s allows one session at a time, and %s is using it now.", target.Name, conflict.Holder.UserEmail)
	case SlotConflictUserLimit:
		return fmt.Sprintf("You have %d open sessions, and the limit is %d. End one before you open another.", conflict.CurrentCount, conflict.Limit)
	}
	return fmt.Sprintf("All %d sessions that this server allows are in use. Try again when one has ended.", conflict.Limit)
}
