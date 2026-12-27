package auth_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
)

func TestLoginRateLimiterSlidingWindowAndMemoryEviction(t *testing.T) {
	lim := auth.NewLoginRateLimiter(3, 100*time.Millisecond)
	lim.SetMaxKeys(5)

	// 1. Standard sliding-window threshold enforcement and Reset.
	for i := 0; i < 3; i++ {
		if ok, _ := lim.Allow("203.0.113.1"); !ok {
			t.Fatalf("expected attempt %d allowed before threshold", i)
		}
		lim.RecordFailure("203.0.113.1")
	}
	if ok, retry := lim.Allow("203.0.113.1"); ok || retry < time.Second {
		t.Fatalf("expected 4th attempt blocked with retry>=1s, got ok=%v retry=%v", ok, retry)
	}
	lim.Reset("203.0.113.1")
	if ok, _ := lim.Allow("203.0.113.1"); !ok {
		t.Fatalf("expected Reset to clear rate-limit state")
	}

	// 2. High-cardinality spray (50 unique keys against maxKeys=5) MUST stay strictly <= 5 keys!
	for i := 0; i < 50; i++ {
		lim.RecordFailure(fmt.Sprintf("spray-%d@attacker.invalid", i))
	}
	if got := lim.TrackedKeyCount(); got > 5 {
		t.Fatalf("rate limiter leaked keys past cap: got %d > 5", got)
	}

	// 3. After window expiry, expired keys are swept cleanly on the next RecordFailure.
	time.Sleep(120 * time.Millisecond)
	lim.RecordFailure("fresh-key")
	if got := lim.TrackedKeyCount(); got != 1 {
		t.Fatalf("expected expired keys swept leaving only fresh-key, got %d", got)
	}
}
