package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// integrity remembers the last check of the database file. The check reads the whole file, so it must not run for every request.
type integrity struct {
	mu      sync.Mutex
	running chan struct{} // closed when the check that runs now has ended
	known   bool
	err     error
	at      time.Time
}

// retryAfter is how long a check that could not finish counts. It says nothing about the file, so it must not raise an alarm for long.
const retryAfter = time.Minute

// ErrDamaged reports that SQLite found the database file damaged.
var ErrDamaged = errors.New("the database file is damaged")

// Integrity says whether the database file is damaged. It gives the result of an earlier check that is not older than maxAge. Otherwise it
// starts one, and waits for it as long as ctx allows. If that is not long enough, known is false, or the result is the one before.
func (s *Store) Integrity(ctx context.Context, maxAge time.Duration) (known bool, err error) {
	i := s.integrity
	i.mu.Lock()
	if i.err != nil && !errors.Is(i.err, ErrDamaged) {
		maxAge = min(maxAge, retryAfter)
	}
	if i.known && time.Since(i.at) < maxAge {
		defer i.mu.Unlock()
		return true, i.err
	}
	if i.running == nil {
		i.running = make(chan struct{})
		go s.checkIntegrity(i.running)
	}
	running := i.running
	i.mu.Unlock()

	select {
	case <-running:
	case <-ctx.Done():
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.known, i.err
}

func (s *Store) checkIntegrity(done chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	var result string
	err := s.Reader().QueryRowContext(ctx, `PRAGMA quick_check(1)`).Scan(&result)
	switch {
	case err != nil:
		err = fmt.Errorf("check the database file: %w", err)
	case !strings.EqualFold(strings.TrimSpace(result), "ok"):
		err = fmt.Errorf("%w: %s", ErrDamaged, result)
	}
	i := s.integrity
	i.mu.Lock()
	i.known, i.err, i.at, i.running = true, err, time.Now(), nil
	i.mu.Unlock()
	close(done)
}
