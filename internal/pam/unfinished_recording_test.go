package pam_test

import (
	"context"
	"testing"

	"github.com/jusso-dev/sliprail/internal/pam"
)

// The kill switch says at once that a session was killed. The hash of its recording follows once guacd has finished, which takes 2 to
// 20 seconds now. If the server stops in between, nothing takes the hash later.
func TestServerStopsAfterTheKillSwitch(t *testing.T) {
	ctx := context.Background()
	e := newRecordingEnv(t)
	e.session("desk", pam.SessionActive)
	if _, err := e.svc.KillSession(ctx, e.person, "", "desk", "Stop"); err != nil {
		t.Fatal(err)
	}
	// The server starts again.
	if _, err := e.svc.RecoverOrphanedSessions(ctx); err != nil {
		t.Fatal(err)
	}
	e.svc.EncryptRecordings(true)
	e.svc.EncryptInterrupted(ctx)
	ses, err := e.svc.GetSession(ctx, "desk")
	if err != nil {
		t.Fatal(err)
	}
	if ses.RecordingSHA256 == "" {
		t.Errorf("the recording of a killed session has no hash, and never gets one: status %s, encrypted %v", ses.Status, ses.RecordingKey != "")
	}
}
