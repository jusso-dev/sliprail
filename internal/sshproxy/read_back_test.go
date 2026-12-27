package sshproxy_test

import (
	"context"
	"io"

	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
)

// readBack returns the text of a recording, which is encrypted on the disk, and whether it has the hash from the end of the session.
func readBack(svc *pam.Service, sessionID string) (text string, verified bool, err error) {
	ses, err := svc.GetSession(context.Background(), sessionID)
	if err != nil {
		return "", false, err
	}
	r, err := svc.OpenRecording(ses)
	if err != nil {
		return "", false, err
	}
	defer r.Close()
	raw, err := io.ReadAll(r)
	if err != nil {
		return "", false, err
	}
	r, err = svc.OpenRecording(ses)
	verified, _, err = sshproxy.VerifyRecording(r, err, ses.RecordingSHA256)
	return string(raw), verified, err
}
