import { describe, expect, it } from 'vitest';
import {
  buildSpectatorWebSocketURL,
  buildSSHWebSocketURL,
  clampTerminalFontSize,
  endedBecause,
  isGrantExpiringSoon,
  TERMINAL_DEFAULT_FONT_SIZE,
} from './terminal';

describe('terminal helpers', () => {
  it('clamps terminal font sizes cleanly within safe bounds', () => {
    expect(clampTerminalFontSize(6)).toBe(10);
    expect(clampTerminalFontSize(30)).toBe(22);
    expect(clampTerminalFontSize(15)).toBe(15);
    expect(clampTerminalFontSize(Number.NaN)).toBe(TERMINAL_DEFAULT_FONT_SIZE);
  });

  it('builds ws/wss SSH and Spectator URLs with clamped PTY dimensions and URL encoding', () => {
    expect(
      buildSSHWebSocketURL({ protocol: 'https:', host: 'pam.acme.au' }, 'grant/123', 999, 5),
    ).toBe('wss://pam.acme.au/api/v1/sessions/connect/ssh?grant_id=grant%2F123&cols=300&rows=12');

    expect(
      buildSSHWebSocketURL({ protocol: 'http:', host: 'localhost:8080' }, 'g-1', 120, 34),
    ).toBe('ws://localhost:8080/api/v1/sessions/connect/ssh?grant_id=g-1&cols=120&rows=34');

    expect(
      buildSpectatorWebSocketURL({ protocol: 'https:', host: 'pam.acme.au' }, 'ses 42'),
    ).toBe('wss://pam.acme.au/api/v1/sessions/ses%2042/watch');
  });

  it('detects expiring-soon grants accurately without triggering on expired or invalid dates', () => {
    const now = Date.parse('2026-12-26T00:00:00.000Z');
    expect(isGrantExpiringSoon('2026-12-26T00:01:30.000Z', now, 120)).toBe(true);
    expect(isGrantExpiringSoon('2026-12-26T00:05:00.000Z', now, 120)).toBe(false);
    expect(isGrantExpiringSoon('2026-12-25T23:59:00.000Z', now, 120)).toBe(false);
    expect(isGrantExpiringSoon('', now, 120)).toBe(false);
  });

  it('says why a session ended', () => {
    expect(endedBecause('killed', 'Unexpected data export')).toBe('This session was ended early. Reason: Unexpected data export');
    expect(endedBecause('killed', ' ')).toBe('This session was ended early.');
    expect(endedBecause('expired', 'The approved time ended')).toBe('This session has ended. The approved time ended.');
    expect(endedBecause()).toBe('This session has ended.');
  });
});
