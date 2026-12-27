/**
 * Format a cryptographic SHA-256 hex digest as a compact UI preview while keeping
 * short or empty inputs safe.
 */
export function formatDigestPreview(sha256: string | undefined, prefixLen = 12): string {
  const clean = (sha256 ?? '').trim();
  if (!clean) return '';
  if (clean.length <= prefixLen) return clean;
  return `${clean.slice(0, prefixLen)}...`;
}

/**
 * Build the formula-safe session command CSV export URL with optional flagged-only filter.
 */
export function buildSessionCommandsExportURL(sessionId: string, flaggedOnly: boolean): string {
  const base = `/api/v1/sessions/${encodeURIComponent(sessionId)}/commands/export`;
  return flaggedOnly ? `${base}?flagged=1` : base;
}
