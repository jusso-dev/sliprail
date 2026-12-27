import { describe, expect, it } from 'vitest';
import { fontSizeFor, parseGrid } from './terminalGrid';

describe('terminal grid', () => {
  it('reads the size in a recording, and ignores nonsense', () => {
    expect(parseGrid('132x43')).toEqual({ cols: 132, rows: 43 });
    for (const bad of ['', '0x10', '10x0', '5000x10', '1e3x4', '80 x 24', '-1x5']) expect(parseGrid(bad)).toBeNull();
  });

  it('fills the width, and stays readable', () => {
    expect(fontSizeFor({ cols: 100, rows: 30 }, 900, null, 0.6)).toBe(15);
    expect(fontSizeFor({ cols: 130, rows: 90 }, 900, null, 0.6)).toBe(11.5);
    expect(fontSizeFor({ cols: 300, rows: 30 }, 900, null, 0.6)).toBe(10);
    expect(fontSizeFor({ cols: 20, rows: 5 }, 900, null, 0.6)).toBe(16);
  });

  it('fits the whole screen when it is given the height', () => {
    expect(fontSizeFor({ cols: 100, rows: 50 }, 1900, 900, 0.6)).toBe(15);
    expect(fontSizeFor({ cols: 80, rows: 24 }, 1900, 1000, 0.6)).toBe(32);
  });
});
