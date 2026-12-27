import { describe, expect, it } from 'vitest';
import {
  buildPlaybackDeepLink,
  extractCastMarkers,
  formatRemaining,
  formatSeconds,
  parseAsciicastV2,
  parsePlaybackDeepLink,
  searchCastOutput,
  stripANSI,
} from './asciicast';

describe('parseAsciicastV2', () => {
  it('parses valid asciicast v2 headers and output frames', () => {
    const sample = [
      JSON.stringify({ version: 2, width: 120, height: 34, timestamp: 1766640000, title: 'Sliprail PAM' }),
      JSON.stringify([0.125, 'o', 'opsadmin@syd-bastion:~$ ']),
      JSON.stringify([1.5, 'o', 'whoami\r\nopsadmin\r\n']),
      JSON.stringify([2.75, 'm', 'killed: change freeze']),
    ].join('\n');

    const parsed = parseAsciicastV2(sample);
    expect(parsed.header.version).toBe(2);
    expect(parsed.header.width).toBe(120);
    expect(parsed.frames).toHaveLength(3);
    expect(parsed.duration).toBe(2.75);
    expect(parsed.frames[1].data).toContain('opsadmin');
    expect(parsed.frames[2].code).toBe('m');
  });

  it('handles CRLF line endings, blank lines, fallback dimensions, and clamps negative timestamps', () => {
    const sample = [
      JSON.stringify({ version: 2 }),
      '',
      JSON.stringify([-2.5, 'o', 'boot']),
      JSON.stringify([1.2, 'i']), // malformed short tuple skipped
      JSON.stringify([4.25, 'o', 'done']),
      '',
    ].join('\r\n');

    const parsed = parseAsciicastV2(sample);
    expect(parsed.header.width).toBe(120);
    expect(parsed.header.height).toBe(34);
    expect(parsed.frames).toHaveLength(2);
    expect(parsed.frames[0].time).toBe(0);
    expect(parsed.duration).toBe(4.25);
  });

  it('rejects empty recordings and unsupported versions', () => {
    expect(() => parseAsciicastV2('')).toThrow(/empty/i);
    expect(() => parseAsciicastV2('   \n\r\n  ')).toThrow(/empty/i);
    expect(() => parseAsciicastV2(JSON.stringify({ version: 1 }))).toThrow(/Unsupported/i);
  });

  it('skips truncated crash-recovered trailing frame lines and clamps extreme dimensions', () => {
    const sample = [
      JSON.stringify({ version: 2, width: 9999, height: -5 }),
      JSON.stringify([0.5, 'o', 'healthy output\r\n']),
      '[1.2, "o", "truncated-json-after-power-cut',
    ].join('\n');

    const parsed = parseAsciicastV2(sample);
    expect(parsed.header.width).toBe(500);
    expect(parsed.header.height).toBe(34);
    expect(parsed.frames).toHaveLength(1);
    expect(parsed.frames[0].data).toBe('healthy output\r\n');
  });
});

describe('time helpers', () => {
  it('formats remaining TTL cleanly across hours, minutes, expiry, and invalid input', () => {
    const now = Date.UTC(2026, 11, 25, 4, 0, 0);
    const in12Min = new Date(now + 12 * 60 * 1000 + 5000).toISOString();
    const in2Hrs = new Date(now + (2 * 60 + 15) * 60 * 1000).toISOString();
    expect(formatRemaining(in12Min, now)).toBe('12m 05s');
    expect(formatRemaining(in2Hrs, now)).toBe('2h 15m');
    expect(formatRemaining(new Date(now - 5000).toISOString(), now)).toBe('Expired');
    expect(formatRemaining(undefined, now)).toBe('n/a');
    expect(formatRemaining('not-a-timestamp', now)).toBe('n/a');
  });

  it('formats playback seconds as mm:ss and clamps negatives', () => {
    expect(formatSeconds(0)).toBe('00:00');
    expect(formatSeconds(-12)).toBe('00:00');
    expect(formatSeconds(65.9)).toBe('01:05');
    expect(formatSeconds(3605)).toBe('60:05');
    expect(formatSeconds(3.47, true)).toBe('00:03.4');
    expect(formatSeconds(62.3, true)).toBe('01:02.3');
  });
});

describe('forensic playback helpers', () => {
  it('strips ANSI CSI, OSC, DCS, charset sequences, and backspaces', () => {
    expect(stripANSI('\x1b(B\x1b[1;33m[SLIPRAIL NOTICE]\x1b[0m ok\x08!\r\n')).toBe('[SLIPRAIL NOTICE] o!\n');
    expect(stripANSI('\x1b]0;title\x07\x1bP+q12\x1b\\clean')).toBe('clean');
  });

  it('extracts forensic markers and searches across ANSI-split output frames', () => {
    const sample = [
      JSON.stringify({ version: 2, width: 100, height: 30 }),
      JSON.stringify([0.1, 'm', 'Legal notice shown (ISM-0408)']),
      JSON.stringify([1.2, 'o', '\x1b[32mcat /et']),
      JSON.stringify([1.4, 'o', 'c/sha\x1b[0mdow\r\npermission denied\r\n']),
      JSON.stringify([2.5, 'm', 'POLICY KILL on /etc/shadow']),
    ].join('\n');

    const parsed = parseAsciicastV2(sample);
    const markers = extractCastMarkers(parsed);
    expect(markers).toHaveLength(2);
    expect(markers[0].label).toContain('ISM-0408');
    expect(markers[1].time).toBe(2.5);

    const hits = searchCastOutput(parsed, 'etc/shadow');
    expect(hits).toHaveLength(2);
    expect(hits[0].isMarker).toBe(false);
    expect(hits[0].time).toBe(1.2);
    expect(hits[1].isMarker).toBe(true);
    expect(hits[1].time).toBe(2.5);

    expect(searchCastOutput(parsed, 'a')).toEqual([]);
  });

  it('builds and parses timestamped playback deep links', () => {
    const url = buildPlaybackDeepLink('https://pam.acme.internal/', 'sess-42', 83.46);
    expect(url).toBe('https://pam.acme.internal/?tab=sessions&playback=sess-42&t=83.5');
    const parsed = parsePlaybackDeepLink(new URL(url).search);
    expect(parsed).toEqual({ sessionId: 'sess-42', seekSeconds: 83.5 });
    expect(parsePlaybackDeepLink('?tab=sessions')).toBeNull();
  });
});
