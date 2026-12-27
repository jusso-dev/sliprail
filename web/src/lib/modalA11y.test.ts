import { describe, expect, it } from 'vitest';
import { computeFocusTrapTargetIndex } from './modalA11y';

describe('modal focus trap index calculation', () => {
  it('returns null when no focusable controls exist', () => {
    expect(computeFocusTrapTargetIndex(0, -1, false)).toBeNull();
    expect(computeFocusTrapTargetIndex(0, 0, true)).toBeNull();
  });

  it('wraps Tab from last control to first and lets middle controls advance natively', () => {
    expect(computeFocusTrapTargetIndex(3, 0, false)).toBeNull();
    expect(computeFocusTrapTargetIndex(3, 1, false)).toBeNull();
    expect(computeFocusTrapTargetIndex(3, 2, false)).toBe(0);
    // Focus escaped outside dialog (-1) -> pull back to first element.
    expect(computeFocusTrapTargetIndex(3, -1, false)).toBe(0);
  });

  it('wraps Shift+Tab from first control or outside focus to last control', () => {
    expect(computeFocusTrapTargetIndex(3, 2, true)).toBeNull();
    expect(computeFocusTrapTargetIndex(3, 1, true)).toBeNull();
    expect(computeFocusTrapTargetIndex(3, 0, true)).toBe(2);
    expect(computeFocusTrapTargetIndex(3, -1, true)).toBe(2);
  });

  it('keeps single-control modals pinned to index 0 in both directions', () => {
    expect(computeFocusTrapTargetIndex(1, 0, false)).toBe(0);
    expect(computeFocusTrapTargetIndex(1, 0, true)).toBe(0);
  });
});
