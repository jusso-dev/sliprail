import { describe, expect, it } from 'vitest';
import { heartbeatDue, idleSecondsLeft } from './idle';

const MINUTE = 60_000;
const timeout = 15 * MINUTE;

describe('idle sign-out timing', () => {
  it('warns only during the final minute', () => {
    expect(idleSecondsLeft(0, 14 * MINUTE - 1, timeout)).toBeNull();
    expect(idleSecondsLeft(0, 14 * MINUTE, timeout)).toBe(60);
    expect(idleSecondsLeft(0, 15 * MINUTE - 1, timeout)).toBe(1);
  });

  it('expires at the limit, including after the computer has been asleep', () => {
    expect(idleSecondsLeft(0, timeout, timeout)).toBe(0);
    expect(idleSecondsLeft(0, 8 * 60 * MINUTE, timeout)).toBe(0);
  });

  it('sends a heartbeat only after new activity, and at most every 30 seconds', () => {
    expect(heartbeatDue(10_000, 0, 29_999)).toBe(false);
    expect(heartbeatDue(10_000, 0, 30_000)).toBe(true);
    // No activity since the last heartbeat: an idle tab must stay quiet.
    expect(heartbeatDue(10_000, 30_000, 5 * MINUTE)).toBe(false);
  });
});
