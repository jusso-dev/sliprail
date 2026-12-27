import { describe, expect, it } from 'vitest';
import { computeChartBarPercent, formatLatency, shortDayLabel } from './analytics';

describe('analytics helpers', () => {
  it('formats approval latency cleanly across seconds, minutes, and hours', () => {
    expect(formatLatency(0)).toBe('-');
    expect(formatLatency(-5)).toBe('-');
    expect(formatLatency(Number.NaN)).toBe('-');
    expect(formatLatency(42.4)).toBe('42s');
    expect(formatLatency(60)).toBe('1m');
    expect(formatLatency(125)).toBe('2m 5s');
    expect(formatLatency(3600)).toBe('1h');
    expect(formatLatency(5400)).toBe('1h 30m');
  });

  it('formats ISO YYYY-MM-DD dates in Australian DD/MM format', () => {
    expect(shortDayLabel('2026-12-25')).toBe('25/12');
    expect(shortDayLabel('2026-01-09')).toBe('09/01');
    expect(shortDayLabel('invalid')).toBe('invalid');
  });

  it('clamps bar chart percentages safely for zero and peak values', () => {
    expect(computeChartBarPercent(0, 10)).toBe(0); // a day with no activity must not draw a bar
    expect(computeChartBarPercent(1, 50)).toBe(12);
    expect(computeChartBarPercent(5, 10)).toBe(50);
    expect(computeChartBarPercent(20, 10)).toBe(100);
  });
});
