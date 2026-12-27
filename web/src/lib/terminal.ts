export const TERMINAL_MIN_FONT_SIZE = 10;
export const TERMINAL_MAX_FONT_SIZE = 22;
export const TERMINAL_DEFAULT_FONT_SIZE = 13.5;
export const TERMINAL_HEARTBEAT_MS = 25_000;

/** The colours of a terminal. The background is the token --color-terminal. */
export const TERMINAL_THEME = { background: '#0c1416', foreground: '#e2e8f0', cursor: '#2dd4bf', selectionBackground: '#134e4a' };
export const TERMINAL_FONT = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';

/**
 * Clamps browser xterm.js font size cleanly within [10, 22] px at 0.5px resolution.
 */
export function clampTerminalFontSize(size: number): number {
  if (!Number.isFinite(size)) return TERMINAL_DEFAULT_FONT_SIZE;
  const clamped = Math.max(TERMINAL_MIN_FONT_SIZE, Math.min(TERMINAL_MAX_FONT_SIZE, size));
  return Number(clamped.toFixed(1));
}

/**
 * Builds the WebSocket URL for an audited browser SSH session with clamped initial PTY dimensions.
 */
export function buildSSHWebSocketURL(
  loc: { protocol: string; host: string },
  grantId: string,
  cols: number,
  rows: number,
): string {
  const proto = loc.protocol === 'https:' ? 'wss:' : 'ws:';
  const safeCols = Math.max(40, Math.min(300, Math.floor(Number.isFinite(cols) ? cols : 120)));
  const safeRows = Math.max(12, Math.min(120, Math.floor(Number.isFinite(rows) ? rows : 34)));
  return `${proto}//${loc.host}/api/v1/sessions/connect/ssh?grant_id=${encodeURIComponent(grantId)}&cols=${safeCols}&rows=${safeRows}`;
}

/**
 * Builds the WebSocket URL for a read-only live spectator shadow stream.
 */
export function buildSpectatorWebSocketURL(
  loc: { protocol: string; host: string },
  sessionId: string,
): string {
  const proto = loc.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${loc.host}/api/v1/sessions/${encodeURIComponent(sessionId)}/watch`;
}

/**
 * Returns true when an active JIT grant has strictly positive time remaining at or under thresholdSec.
 */
export function isGrantExpiringSoon(
  expiresAt: string | undefined,
  nowMs: number,
  thresholdSec: number = 120,
): boolean {
  if (!expiresAt) return false;
  const expMs = Date.parse(expiresAt);
  if (!Number.isFinite(expMs)) return false;
  const secondsLeft = Math.floor((expMs - nowMs) / 1000);
  return secondsLeft > 0 && secondsLeft <= thresholdSec;
}

/** Why a session ended, in a sentence. The server sends the status as a code. */
export function endedBecause(status?: string, reason?: string): string {
  const because = reason?.trim();
  if (status === 'killed') return because ? `This session was ended early. Reason: ${because}` : 'This session was ended early.';
  return because ? `This session has ended. ${because}.` : 'This session has ended.';
}
