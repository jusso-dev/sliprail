import { describe, expect, it } from 'vitest';
import { diskNotice } from './disk';

describe('disk notice', () => {
  it('says how much is left', () => {
    expect(diskNotice({ free_bytes: 1.5 * 2 ** 30, full: false }, true)).toContain('only 1.5 GB left');
    expect(diskNotice({ free_bytes: 90 * 2 ** 20 + 5, full: false }, true)).toContain('only 90 MB left');
  });
  it('tells an administrator to act, and others whom to ask', () => {
    expect(diskNotice({ free_bytes: 0, full: true }, true)).toContain('Free some space now.');
    expect(diskNotice({ free_bytes: 0, full: true }, false)).toContain('Ask an administrator');
  });
});
