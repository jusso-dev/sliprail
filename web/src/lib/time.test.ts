import { afterEach, describe, expect, it } from 'vitest';
import { formatDateTime, parseLocalDateTime, setTimeZone, timeZone, timeZoneLabel } from './time';

afterEach(() => setTimeZone('Australia/Sydney'));

describe('organisation time zone', () => {
  it('shows the same moment in the chosen zone, whatever the computer uses', () => {
    const iso = '2026-12-25T13:30:00.000Z';
    expect(formatDateTime(iso)).toBe('26 Dec 2026, 00:30:00');
    setTimeZone('Australia/Perth');
    expect(formatDateTime(iso)).toBe('25 Dec 2026, 21:30:00');
    setTimeZone('Australia/Adelaide');
    expect(formatDateTime(iso)).toBe('26 Dec 2026, 00:00:00');
  });

  it('handles missing and invalid dates', () => {
    expect(formatDateTime(undefined)).toBe('-');
    expect(formatDateTime('bad-date')).toBe('bad-date');
  });

  it('ignores a zone the browser does not know', () => {
    setTimeZone('Mars/Olympus');
    setTimeZone(undefined);
    expect(timeZone()).toBe('Australia/Sydney');
    expect(timeZoneLabel()).not.toBe('');
  });

  it('reads a typed time in the organisation zone, including around daylight saving', () => {
    const iso = (value: string) => parseLocalDateTime(value).toISOString();
    expect(iso('2026-12-26T09:00')).toBe('2026-12-25T22:00:00.000Z'); // UTC+11
    expect(iso('2026-07-01T09:00')).toBe('2026-06-30T23:00:00.000Z'); // UTC+10
    expect(iso('2026-10-04T01:59')).toBe('2026-10-03T15:59:00.000Z'); // the minute before clocks go forward
    expect(iso('2026-10-04T03:00')).toBe('2026-10-03T16:00:00.000Z'); // the minute after
    setTimeZone('Australia/Perth');
    expect(iso('2026-12-26T09:00')).toBe('2026-12-26T01:00:00.000Z');
    expect(Number.isNaN(parseLocalDateTime('soon').getTime())).toBe(true);
  });
});
