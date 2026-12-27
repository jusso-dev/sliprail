import { describe, expect, it } from 'vitest';
import {
  buildSessionCommandsExportURL,
  formatDigestPreview,
} from './sessions';

describe('sessions helpers', () => {
  it('formats SHA-256 digest previews and builds command CSV export URLs', () => {
    expect(formatDigestPreview('abcdef1234567890')).toBe('abcdef123456...');
    expect(formatDigestPreview('')).toBe('');
    expect(formatDigestPreview('short', 12)).toBe('short');
    expect(buildSessionCommandsExportURL('ses/1', false)).toBe('/api/v1/sessions/ses%2F1/commands/export');
    expect(buildSessionCommandsExportURL('ses-1', true)).toBe('/api/v1/sessions/ses-1/commands/export?flagged=1');
  });
});
