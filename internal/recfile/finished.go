package recfile

import (
	"os"
	"time"
)

const (
	quietFor     = 2 * time.Second  // how long a file must stay the same before it counts as finished
	quietAtMost  = 20 * time.Second // guacd gives up after 15 seconds itself
	quietLookout = 50 * time.Millisecond
)

// WhenFinished calls read once another program has finished a file, and again if the file has changed meanwhile. guacd writes a
// recording on for some seconds after its connection has gone, and does not say when it is done. A hash that is taken too early
// would make an honest recording look changed.
func WhenFinished(path string, read func() error) error {
	started := time.Now()
	for {
		before := waitUntilQuiet(path, started.Add(quietAtMost))
		err := read()
		after, statErr := os.Lstat(path)
		if before == nil || statErr != nil || same(before, after) || time.Since(started) > quietAtMost {
			return err
		}
	}
}

func waitUntilQuiet(path string, limit time.Time) (last os.FileInfo) {
	for since := time.Now(); time.Since(since) < quietFor && time.Now().Before(limit); time.Sleep(quietLookout) {
		info, err := os.Lstat(path)
		if err != nil {
			return nil
		}
		if last != nil && !same(last, info) {
			since = time.Now()
		}
		last = info
	}
	return last
}

func same(a, b os.FileInfo) bool { return a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) }
