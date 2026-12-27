/** Everyone sees times in the organisation's zone, so that two people reading the same record agree on when. */
let zone = 'Australia/Sydney';

export const TIME_ZONES = [
  'Australia/Sydney',
  'Australia/Melbourne',
  'Australia/Brisbane',
  'Australia/Hobart',
  'Australia/Adelaide',
  'Australia/Darwin',
  'Australia/Perth',
  'UTC',
];

export function setTimeZone(name: string | undefined): void {
  if (!name) return;
  try {
    new Intl.DateTimeFormat('en-AU', { timeZone: name });
    zone = name;
  } catch {
    // An unknown name would make every date fail to show, so keep the current zone.
  }
}

export const timeZone = () => zone;

/** For example "AEDT", or "GMT+8" where a browser has no short name. */
export function timeZoneLabel(at = new Date()): string {
  const parts = new Intl.DateTimeFormat('en-AU', { timeZone: zone, timeZoneName: 'short' }).formatToParts(at);
  return parts.find((p) => p.type === 'timeZoneName')?.value ?? zone;
}

export function formatDateTime(iso?: string): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('en-AU', {
    timeZone: zone,
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  });
}

/** How far the organisation's zone is ahead of UTC at a moment, in milliseconds. */
function offsetAt(ms: number): number {
  const parts = new Intl.DateTimeFormat('en-AU', {
    timeZone: zone,
    year: 'numeric',
    month: 'numeric',
    day: 'numeric',
    hour: 'numeric',
    minute: 'numeric',
    second: 'numeric',
    hourCycle: 'h23',
  }).formatToParts(ms);
  const get = (type: string) => Number(parts.find((p) => p.type === type)?.value);
  return Date.UTC(get('year'), get('month') - 1, get('day'), get('hour'), get('minute'), get('second')) - Math.floor(ms / 1000) * 1000;
}

/** Reads the value of a date and time field as a time in the organisation's zone. */
export function parseLocalDateTime(value: string): Date {
  const asUTC = Date.parse(`${value}Z`);
  if (Number.isNaN(asUTC)) return new Date(NaN);
  // The first guess can land on the other side of a daylight saving change, so check it once more.
  const guess = asUTC - offsetAt(asUTC);
  return new Date(asUTC - offsetAt(guess));
}
