export interface LatestRequestTracker {
  next: () => number;
  isLatest: (token: number) => boolean;
  invalidate: () => void;
}

/**
 * Tracks monotonic request tokens so out-of-order async responses or callbacks
 * completing after unmount / persona switch are safely ignored.
 */
export function createLatestRequestTracker(): LatestRequestTracker {
  let current = 0;
  let active = true;
  return {
    next() {
      active = true;
      current += 1;
      return current;
    },
    isLatest(token: number) {
      return active && token === current;
    },
    invalidate() {
      active = false;
      current += 1;
    },
  };
}

export interface TimerRegistry {
  schedule: (key: string, fn: () => void, ms: number) => void;
  clear: (key: string) => void;
  clearAll: () => void;
}

/**
 * Manages keyed one-shot timers so repeated triggers replace prior timers cleanly
 * and component unmount clears every pending timeout without leaking callbacks.
 */
export function createTimerRegistry(
  setTimer: (fn: () => void, ms: number) => ReturnType<typeof setTimeout> = (fn, ms) => setTimeout(fn, ms),
  clearTimer: (id: ReturnType<typeof setTimeout>) => void = (id) => clearTimeout(id)
): TimerRegistry {
  const handles = new Map<string, ReturnType<typeof setTimeout>>();

  const clear = (key: string) => {
    const existing = handles.get(key);
    if (existing !== undefined) {
      clearTimer(existing);
      handles.delete(key);
    }
  };

  return {
    schedule(key: string, fn: () => void, ms: number) {
      clear(key);
      const id = setTimer(() => {
        handles.delete(key);
        fn();
      }, ms);
      handles.set(key, id);
    },
    clear,
    clearAll() {
      for (const id of handles.values()) {
        clearTimer(id);
      }
      handles.clear();
    },
  };
}
