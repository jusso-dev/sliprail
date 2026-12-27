package compliance

import (
	"context"
	"errors"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
)

// reuseChecks is how long the console may show that a recording is unchanged without reading it again. Reading
// thousands of recordings takes a while, and people open the page often. A report never reuses a check.
const reuseChecks = time.Hour

// recordingChecks remembers which recordings matched their hash. Only good results are kept, so a problem is looked
// at again every time.
type recordingChecks struct {
	mu   sync.Mutex
	good map[string]checkedRecording // by path
}

type checkedRecording struct {
	sha256   string
	size     int64
	modified time.Time
	at       time.Time
}

func (c *recordingChecks) isRecent(path, sha256 string, info os.FileInfo, reuse time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	was, ok := c.good[path]
	return ok && time.Since(was.at) < reuse && was.sha256 == sha256 && was.size == info.Size() && was.modified.Equal(info.ModTime())
}

func (c *recordingChecks) add(path, sha256 string, info os.FileInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.good == nil {
		c.good = map[string]checkedRecording{}
	}
	c.good[path] = checkedRecording{sha256: sha256, size: info.Size(), modified: info.ModTime(), at: time.Now()}
}

func (c *recordingChecks) forgetOld() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for path, was := range c.good {
		if time.Since(was.at) >= reuseChecks {
			delete(c.good, path)
		}
	}
}

// unchangedRecordings returns the IDs of the sessions whose recording still matches the hash from when it ended. It
// reads several at once. A check that is younger than reuse counts if the file looks the same.
func (s *Service) unchangedRecordings(ctx context.Context, sessions []pam.PAMSession, reuse time.Duration) (map[string]bool, error) {
	s.checks.forgetOld()
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		unchanged = map[string]bool{}
		todo      = make(chan pam.PAMSession)
	)
	for range min(8, runtime.GOMAXPROCS(0)) {
		wg.Go(func() {
			for ses := range todo {
				if s.isUnchanged(ses, reuse) {
					mu.Lock()
					unchanged[ses.ID] = true
					mu.Unlock()
				}
			}
		})
	}
	for _, ses := range sessions {
		if !ses.HasRecording || ses.Status == pam.SessionActive {
			continue
		}
		select {
		case todo <- ses:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(todo)
	wg.Wait()
	return unchanged, ctx.Err()
}

func (s *Service) isUnchanged(ses pam.PAMSession, reuse time.Duration) bool {
	if !recordingPathContained(s.cfg.RecordingsDir, ses.RecordingPath) {
		return false
	}
	info, err := os.Lstat(ses.RecordingPath)
	if errors.Is(err, os.ErrNotExist) { // it may have been encrypted since the list was read
		if now, e := s.pam.GetSession(context.Background(), ses.ID); e == nil && now.RecordingPath != ses.RecordingPath && recordingPathContained(s.cfg.RecordingsDir, now.RecordingPath) {
			ses = now
			info, err = os.Lstat(ses.RecordingPath)
		}
	}
	if err != nil {
		return false
	}
	if s.checks.isRecent(ses.RecordingPath, ses.RecordingSHA256, info, reuse) {
		return true
	}
	recording, err := s.pam.OpenRecording(ses)
	ok, _, err := sshproxy.VerifyRecording(recording, err, ses.RecordingSHA256)
	if err != nil || !ok {
		return false
	}
	s.checks.add(ses.RecordingPath, ses.RecordingSHA256, info)
	return true
}
