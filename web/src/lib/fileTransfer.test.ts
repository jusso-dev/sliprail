import { describe, expect, it } from 'vitest';
import { applyFileTransfer, readFileTransfer } from './fileTransfer';

describe('file transfer setting', () => {
  it('is off unless the target clearly allows it', () => {
    expect(readFileTransfer(undefined)).toBe('off');
    expect(readFileTransfer({ file_transfer: 'everything' })).toBe('off');
    expect(readFileTransfer({ file_transfer: 'toString' })).toBe('off');
    expect(readFileTransfer({ file_transfer: 'download' })).toBe('download');
  });

  it('leaves other metadata alone', () => {
    const existing = { region: 'australiaeast', file_transfer: 'both' };
    expect(applyFileTransfer(existing, 'off')).toEqual({ region: 'australiaeast' });
    expect(applyFileTransfer(existing, 'upload')).toEqual({ region: 'australiaeast', file_transfer: 'upload' });
    expect(existing.file_transfer).toBe('both');
  });
});
