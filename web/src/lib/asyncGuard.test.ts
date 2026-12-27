import { describe, expect, it, vi } from 'vitest';
import { createLatestRequestTracker, createTimerRegistry } from './asyncGuard';

describe('createLatestRequestTracker', () => {
  it('only treats the most recent token as latest', () => {
    const tracker = createLatestRequestTracker();
    const first = tracker.next();
    expect(tracker.isLatest(first)).toBe(true);

    const second = tracker.next();
    expect(tracker.isLatest(first)).toBe(false);
    expect(tracker.isLatest(second)).toBe(true);
  });

  it('invalidates in-flight tokens on unmount or persona switch', () => {
    const tracker = createLatestRequestTracker();
    const tok = tracker.next();
    expect(tracker.isLatest(tok)).toBe(true);

    tracker.invalidate();
    expect(tracker.isLatest(tok)).toBe(false);

    // Re-arming after invalidate issues a fresh valid token.
    const fresh = tracker.next();
    expect(tracker.isLatest(tok)).toBe(false);
    expect(tracker.isLatest(fresh)).toBe(true);
  });
});

describe('createTimerRegistry', () => {
  it('replaces an existing timer under the same key and clears all timers on cleanup', () => {
    vi.useFakeTimers();
    try {
      const timers = createTimerRegistry();
      const first = vi.fn();
      const second = vi.fn();
      const other = vi.fn();

      timers.schedule('copy', first, 1000);
      vi.advanceTimersByTime(600);
      timers.schedule('copy', second, 1000);
      timers.schedule('other', other, 2000);

      // Original 1000ms mark passes: first must NOT fire because it was replaced.
      vi.advanceTimersByTime(500);
      expect(first).not.toHaveBeenCalled();
      expect(second).not.toHaveBeenCalled();

      // Replaced timer fires at its own 1000ms deadline.
      vi.advanceTimersByTime(500);
      expect(second).toHaveBeenCalledTimes(1);
      expect(other).not.toHaveBeenCalled();

      // clearAll cancels pending timers before unmount.
      timers.clearAll();
      vi.advanceTimersByTime(5000);
      expect(other).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });
});
