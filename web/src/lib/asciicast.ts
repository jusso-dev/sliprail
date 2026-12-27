export interface AsciicastHeader {
  version: number;
  width: number;
  height: number;
  timestamp?: number;
  title?: string;
}

export interface AsciicastFrame {
  time: number;
  code: 'o' | 'i' | 'm' | string;
  data: string;
}

export interface ParsedAsciicast {
  header: AsciicastHeader;
  frames: AsciicastFrame[];
  duration: number;
}

/**
 * Parses an asciicast v2 (.cast) text stream into header metadata and timed terminal frames.
 */
export function parseAsciicastV2(raw: string): ParsedAsciicast {
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  if (lines.length === 0) {
    throw new Error('Recording file is empty');
  }

  const header = JSON.parse(lines[0]) as AsciicastHeader;
  if (header.version !== 2) {
    throw new Error(`Unsupported asciicast version: ${String(header.version)}`);
  }

  const frames: AsciicastFrame[] = [];
  let maxTime = 0;

  for (let i = 1; i < lines.length; i++) {
    let tuple: unknown;
    try {
      tuple = JSON.parse(lines[i]);
    } catch {
      // Gracefully ignore truncated trailing lines from crash-recovered recordings.
      continue;
    }
    if (!Array.isArray(tuple) || tuple.length < 3) continue;
    const t = typeof tuple[0] === 'number' && Number.isFinite(tuple[0]) ? Math.max(0, tuple[0]) : 0;
    const code = String(tuple[1]);
    const data = String(tuple[2]);
    frames.push({ time: t, code, data });
    if (t > maxTime) maxTime = t;
  }

  const width =
    typeof header.width === 'number' && Number.isFinite(header.width) && header.width > 0
      ? Math.min(500, Math.max(20, Math.round(header.width)))
      : 120;
  const height =
    typeof header.height === 'number' && Number.isFinite(header.height) && header.height > 0
      ? Math.min(200, Math.max(5, Math.round(header.height)))
      : 34;

  return {
    header: {
      version: 2,
      width,
      height,
      timestamp: header.timestamp,
      title: header.title,
    },
    frames,
    duration: maxTime,
  };
}

export function formatRemaining(expiresAt?: string, nowMs = Date.now()): string {
  if (!expiresAt) return 'n/a';
  const diffSec = Math.floor((new Date(expiresAt).getTime() - nowMs) / 1000);
  if (Number.isNaN(diffSec)) return 'n/a';
  if (diffSec <= 0) return 'Expired';
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  if (mins >= 60) {
    const hrs = Math.floor(mins / 60);
    return `${hrs}h ${mins % 60}m`;
  }
  return `${mins}m ${secs.toString().padStart(2, '0')}s`;
}

/** A place in a recording. Short recordings need tenths, or several commands would show the same time. */
export function formatSeconds(sec: number, tenths = false): string {
  const t = Math.max(0, tenths ? Math.floor(sec * 10) / 10 : Math.floor(sec));
  const rest = t % 60;
  return `${String(Math.floor(t / 60)).padStart(2, '0')}:${tenths ? rest.toFixed(1).padStart(4, '0') : String(rest).padStart(2, '0')}`;
}

export interface AsciicastMarker {
  time: number;
  label: string;
}

export interface CastSearchHit {
  time: number;
  snippet: string;
  isMarker: boolean;
}

const ANSI_DCS_RE = /\x1b[PX^_][\s\S]*?(?:\x1b\\|\x07)/g;
const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const ANSI_CSI_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;
const ANSI_CHARSET_RE = /\x1b[()*+\-./][0-9A-Za-z]/g;
const ANSI_ESC_RE = /\x1b[@-Z\\-_]/g;

/**
 * Strips ANSI terminal control sequences and non-printable control bytes from recorded output.
 */
export function stripANSI(raw: string): string {
  const stripped = raw
    .replace(ANSI_DCS_RE, '')
    .replace(ANSI_OSC_RE, '')
    .replace(ANSI_CSI_RE, '')
    .replace(ANSI_CHARSET_RE, '')
    .replace(ANSI_ESC_RE, '')
    .replace(/\r\n/g, '\n');

  const out: string[] = [];
  for (const ch of stripped) {
    const code = ch.codePointAt(0) ?? 0;
    if (ch === '\b' || code === 0x7f) {
      if (out.length > 0 && out[out.length - 1] !== '\n') {
        out.pop();
      }
    } else if (ch === '\r' || code === 0x00 || code === 0x07) {
      continue;
    } else if (ch === '\n' || ch === '\t' || code >= 0x20) {
      out.push(ch);
    }
  }
  return out.join('');
}

/**
 * Extracts all recorded forensic marker ('m') events from a parsed asciicast v2 recording.
 */
export function extractCastMarkers(cast: ParsedAsciicast): AsciicastMarker[] {
  const markers: AsciicastMarker[] = [];
  for (const frame of cast.frames) {
    if (frame.code !== 'm') continue;
    const label = stripANSI(frame.data).trim();
    if (label) {
      markers.push({ time: frame.time, label });
    }
  }
  return markers;
}

/**
 * Searches ANSI-stripped terminal output lines and forensic markers inside a parsed recording.
 */
export function searchCastOutput(cast: ParsedAsciicast, query: string, maxHits = 50): CastSearchHit[] {
  const needle = query.trim().toLowerCase();
  if (needle.length < 2) return [];

  const hits: CastSearchHit[] = [];
  let lineBuf = '';
  let lineStart = 0;
  let lineStarted = false;

  const flush = (time: number, isMarker: boolean) => {
    const clean = stripANSI(lineBuf).trim();
    lineBuf = '';
    lineStarted = false;
    if (!clean) return;
    if (clean.toLowerCase().includes(needle) && hits.length < maxHits) {
      const snippet = clean.length > 180 ? `${clean.slice(0, 177)}...` : clean;
      hits.push({ time, snippet, isMarker });
    }
  };

  for (const frame of cast.frames) {
    if (hits.length >= maxHits) break;
    if (frame.code === 'm') {
      if (lineBuf.length > 0) flush(lineStart, false);
      lineBuf = frame.data;
      flush(frame.time, true);
    } else if (frame.code === 'o') {
      const parts = frame.data.replace(/\r\n/g, '\n').split('\n');
      for (let i = 0; i < parts.length; i++) {
        if (!lineStarted && parts[i].length > 0) {
          lineStart = frame.time;
          lineStarted = true;
        }
        lineBuf += parts[i];
        if (i < parts.length - 1) {
          flush(lineStart, false);
        }
      }
    }
  }
  if (lineBuf.length > 0 && hits.length < maxHits) {
    flush(lineStart, false);
  }
  return hits;
}

/**
 * Builds a shareable timestamped URL that opens directly into session playback at the specified second.
 */
export function buildPlaybackDeepLink(origin: string, sessionId: string, seconds: number): string {
  const params = new URLSearchParams();
  params.set('tab', 'sessions');
  params.set('playback', sessionId);
  const clamped = Math.max(0, Math.round(seconds * 10) / 10);
  if (clamped > 0) {
    params.set('t', String(clamped));
  }
  return `${origin.replace(/\/$/, '')}/?${params.toString()}`;
}

/**
 * Parses a playback deep link query string (?tab=sessions&playback=<id>&t=<seconds>).
 */
export function parsePlaybackDeepLink(search: string): { sessionId: string; seekSeconds?: number } | null {
  try {
    const params = new URLSearchParams(search);
    const sessionId = params.get('playback')?.trim();
    if (!sessionId) return null;
    const rawT = params.get('t');
    const parsedT = rawT !== null ? Number(rawT) : NaN;
    return {
      sessionId,
      seekSeconds: Number.isFinite(parsedT) && parsedT >= 0 ? parsedT : undefined,
    };
  } catch {
    return null;
  }
}
