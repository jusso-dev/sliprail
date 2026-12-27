package recfile

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWhenFinished(t *testing.T) {
	write := func(t *testing.T, path, text string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := f.WriteString(text); err != nil {
			t.Error(err)
		}
		_ = f.Close()
	}
	for name, c := range map[string]struct {
		pauses []time.Duration // before each further piece
		slow   time.Duration   // how long reading takes
		reads  int
	}{
		"finished already":             {reads: 1},
		"some more pieces":             {pauses: []time.Duration{100 * time.Millisecond, 900 * time.Millisecond, 1500 * time.Millisecond}, reads: 1},
		"another one while it is read": {pauses: []time.Duration{2500 * time.Millisecond}, slow: time.Second, reads: 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "x.guac")
			write(t, path, "start;")
			want := "start;"
			for range c.pauses {
				want += "more;"
			}
			go func() {
				for _, pause := range c.pauses {
					time.Sleep(pause)
					write(t, path, "more;")
				}
			}()
			var got string
			reads := 0
			if err := WhenFinished(path, func() error {
				raw, err := os.ReadFile(path)
				got, reads = string(raw), reads+1
				time.Sleep(c.slow)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if got != want || reads != c.reads {
				t.Errorf("got %q after %d reads, want %q after %d", got, reads, want, c.reads)
			}
		})
	}
	started := time.Now()
	if err := WhenFinished(filepath.Join(t.TempDir(), "none"), func() error { return os.ErrNotExist }); err == nil || time.Since(started) > time.Second {
		t.Errorf("a missing file: %v after %v", err, time.Since(started))
	}
}
