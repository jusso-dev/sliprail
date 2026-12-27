import { describe, expect, it } from 'vitest';
import { buildAuditArchiveURL, buildAuditExportURL, validateArchiveDateRange } from './audit';

describe('audit export and archive helpers', () => {
  it('builds filtered audit export URLs cleanly without blank params', () => {
    expect(buildAuditExportURL('jsonl', {})).toBe('/api/v1/audit/export?format=jsonl');
    expect(
      buildAuditExportURL('cef', {
        action: 'access.break_glass_invoked',
        severity: 'critical',
        actor: '  alice@acme.au ',
        q: '',
      })
    ).toBe('/api/v1/audit/export?format=cef&action=access.break_glass_invoked&actor=alice%40acme.au&severity=critical');
  });

  it('builds full and time-bounded signed audit archive URLs and validates inverted bounds', () => {
    expect(buildAuditArchiveURL('', '')).toBe('/api/v1/audit/archive');
    expect(buildAuditArchiveURL('2026-10-01', '')).toBe('/api/v1/audit/archive?since=2026-10-01');
    expect(buildAuditArchiveURL('2026-10-01', '2026-12-31')).toBe(
      '/api/v1/audit/archive?since=2026-10-01&until=2026-12-31'
    );
    expect(validateArchiveDateRange('2026-10-01', '2026-12-31')).toBe('');
    expect(validateArchiveDateRange('2026-12-31', '2026-10-01')).not.toBe('');
  });
});
