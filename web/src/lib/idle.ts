import { useEffect, useRef, useState } from 'react';

const ACTIVITY_EVENTS = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart'] as const;
const SHARED_ACTIVITY_KEY = 'sliprail:last-activity';
const WARNING_MS = 60_000;
const HEARTBEAT_MS = 30_000;

/** Seconds left before sign-out once inside the final minute, 0 when time is up, otherwise null. */
export function idleSecondsLeft(lastActivityMs: number, nowMs: number, timeoutMs: number): number | null {
  const left = timeoutMs - (nowMs - lastActivityMs);
  if (left <= 0) return 0;
  return left <= WARNING_MS ? Math.ceil(left / 1000) : null;
}

/**
 * Whether to tell the server about recent activity. Typing in a live terminal sends no HTTP
 * requests, so without this the server would treat a busy operator as idle.
 */
export function heartbeatDue(lastActivityMs: number, lastHeartbeatMs: number, nowMs: number): boolean {
  return lastActivityMs > lastHeartbeatMs && nowMs - lastHeartbeatMs >= HEARTBEAT_MS;
}

function readSharedActivity(): number {
  try {
    return Number(window.localStorage.getItem(SHARED_ACTIVITY_KEY)) || 0;
  } catch {
    return 0;
  }
}

function shareActivity(atMs: number) {
  try {
    window.localStorage.setItem(SHARED_ACTIVITY_KEY, String(atMs));
  } catch {
    // Storage can be blocked. This tab then tracks only its own activity.
  }
}

interface IdleOptions {
  enabled: boolean;
  timeoutSeconds: number;
  onHeartbeat: () => void;
  onExpire: () => void;
}

/**
 * Tracks activity across every open console tab and signs out when all of them are idle.
 * Returns the seconds left during the final minute, otherwise null.
 */
export function useIdleSignOut({ enabled, timeoutSeconds, onHeartbeat, onExpire }: IdleOptions): number | null {
  const [secondsLeft, setSecondsLeft] = useState<number | null>(null);
  const callbacks = useRef({ onHeartbeat, onExpire });
  callbacks.current = { onHeartbeat, onExpire };

  useEffect(() => {
    if (!enabled || timeoutSeconds <= 0) {
      setSecondsLeft(null);
      return;
    }
    const timeoutMs = timeoutSeconds * 1000;
    let lastActivity = Date.now();
    let lastHeartbeat = lastActivity;
    let expired = false;
    shareActivity(lastActivity);

    const secondsRemaining = (now: number) =>
      idleSecondsLeft(Math.max(lastActivity, readSharedActivity()), now, timeoutMs);
    const onActivity = () => {
      const now = Date.now();
      // After the computer wakes, the first mouse movement can arrive before the next tick.
      // It must not count as activity if the time had already run out.
      if (now - lastActivity > WARNING_MS && secondsRemaining(now) === 0) {
        tick();
        return;
      }
      lastActivity = now;
    };
    const tick = () => {
      if (expired) return;
      const now = Date.now();
      if (lastActivity > readSharedActivity()) shareActivity(lastActivity);
      const left = secondsRemaining(now);
      setSecondsLeft(left);
      if (left === 0) {
        expired = true;
        callbacks.current.onExpire();
      } else if (heartbeatDue(lastActivity, lastHeartbeat, now)) {
        lastHeartbeat = now;
        callbacks.current.onHeartbeat();
      }
    };

    // Capture phase, because the terminal and remote desktop views stop these events from bubbling.
    ACTIVITY_EVENTS.forEach((name) => window.addEventListener(name, onActivity, { capture: true, passive: true }));
    const timer = window.setInterval(tick, 1000);
    return () => {
      window.clearInterval(timer);
      ACTIVITY_EVENTS.forEach((name) => window.removeEventListener(name, onActivity, { capture: true }));
    };
  }, [enabled, timeoutSeconds]);

  return secondsLeft;
}
