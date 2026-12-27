package auth

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

const defaultMaxRateLimiterKeys = 10000

// LoginRateLimiter enforces sliding-window brute-force protection per client IP and per account email
// with bounded memory eviction to resist high-cardinality credential-stuffing or IP spray floods.
type LoginRateLimiter struct {
	mu          sync.Mutex
	maxAttempts int
	maxKeys     int
	window      time.Duration
	attempts    map[string][]time.Time
}

// NewLoginRateLimiter constructs a sliding-window limiter allowing maxAttempts failures within window.
func NewLoginRateLimiter(maxAttempts int, window time.Duration) *LoginRateLimiter {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	return &LoginRateLimiter{
		maxAttempts: maxAttempts,
		maxKeys:     defaultMaxRateLimiterKeys,
		window:      window,
		attempts:    make(map[string][]time.Time),
	}
}

// SetMaxKeys overrides the tracked-key ceiling (primarily for deterministic memory-bound tests).
func (l *LoginRateLimiter) SetMaxKeys(n int) {
	if l == nil || n <= 0 {
		return
	}
	l.mu.Lock()
	l.maxKeys = n
	l.mu.Unlock()
}

// TrackedKeyCount returns the number of active keys currently retained in memory.
func (l *LoginRateLimiter) TrackedKeyCount() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.attempts)
}

// Allow returns whether the key is currently below the failure threshold, plus a suggested retry delay.
func (l *LoginRateLimiter) Allow(key string) (bool, time.Duration) {
	if l == nil || key == "" {
		return true, 0
	}
	key = limitKey(key)
	now := time.Now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	kept := pruneOld(l.attempts[key], cutoff)
	if len(kept) == 0 {
		delete(l.attempts, key)
		return true, 0
	}
	l.attempts[key] = kept

	if len(kept) >= l.maxAttempts {
		retryAfter := kept[0].Add(l.window).Sub(now)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return false, retryAfter
	}
	return true, 0
}

// RecordFailure records a failed authentication attempt for key.
func (l *LoginRateLimiter) RecordFailure(key string) {
	if l == nil || key == "" {
		return
	}
	key = limitKey(key)
	now := time.Now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	if _, exists := l.attempts[key]; !exists && l.maxKeys > 0 && len(l.attempts) >= l.maxKeys {
		l.evictExpiredLocked(cutoff)
		if len(l.attempts) >= l.maxKeys {
			l.evictOldestKeyLocked()
		}
	}

	kept := pruneOld(l.attempts[key], cutoff)
	kept = append(kept, now)
	// Bound per-key slice length so blocked flooders cannot grow individual slices without limit.
	maxSlice := l.maxAttempts * 2
	if len(kept) > maxSlice {
		kept = append([]time.Time(nil), kept[len(kept)-maxSlice:]...)
	}
	l.attempts[key] = kept
}

func (l *LoginRateLimiter) evictExpiredLocked(cutoff time.Time) {
	for k, ts := range l.attempts {
		kept := pruneOld(ts, cutoff)
		if len(kept) == 0 {
			delete(l.attempts, k)
		} else {
			l.attempts[k] = kept
		}
	}
}

func (l *LoginRateLimiter) evictOldestKeyLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, ts := range l.attempts {
		if len(ts) == 0 {
			delete(l.attempts, k)
			return
		}
		last := ts[len(ts)-1]
		if first || last.Before(oldestTime) {
			first = false
			oldestKey = k
			oldestTime = last
		}
	}
	if oldestKey != "" {
		delete(l.attempts, oldestKey)
	}
}

// Reset clears failure history for key after a successful sign-in.
func (l *LoginRateLimiter) Reset(key string) {
	if l == nil || key == "" {
		return
	}
	key = limitKey(key)
	l.mu.Lock()
	delete(l.attempts, key)
	l.mu.Unlock()
}

func pruneOld(ts []time.Time, cutoff time.Time) []time.Time {
	if len(ts) == 0 {
		return nil
	}
	idx := 0
	for idx < len(ts) && ts[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return ts
	}
	if idx >= len(ts) {
		return nil
	}
	return append([]time.Time(nil), ts[idx:]...)
}

// limitKey is what a limit counts. Names have at most 320 bytes, because anyone can send very long ones.
func limitKey(key string) string {
	key = AddressKey(key)
	const longest = 320
	if len(key) > longest {
		return strings.Clone(key[:longest])
	}
	return key
}

// AddressKey returns the network of an IPv6 address, because one connection has very many of those. Anything else stays the same.
func AddressKey(address string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil || ip.Unmap().Is4() {
		return address
	}
	return netip.PrefixFrom(ip.WithZone(""), 64).Masked().String()
}

// NetworkKey returns what usually belongs to one customer of an internet provider: 65,536 networks of the size that AddressKey counts.
// The logs count by it, so that nobody can fill them from all of these.
func NetworkKey(address string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil || ip.Unmap().Is4() {
		return address
	}
	return netip.PrefixFrom(ip.WithZone(""), 48).Masked().String()
}
