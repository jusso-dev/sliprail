import { describe, expect, it } from 'vitest';
import { readParam, withParam } from './address';

describe('the address', () => {
  it('keeps a filter and leaves out the usual value', () => {
    expect(withParam('?tab=sessions', 'status', 'killed', 'all')).toBe('?tab=sessions&status=killed');
    expect(withParam('?tab=sessions&status=killed', 'status', 'all', 'all')).toBe('?tab=sessions');
    expect(withParam('?status=killed', 'status', 'all', 'all')).toBe('');
  });

  it('ignores a value that does not exist', () => {
    const views = ['list', 'rules'] as const;
    expect(readParam('?view=rules', 'view', 'list', views)).toBe('rules');
    expect(readParam('?view=<script>', 'view', 'list', views)).toBe('list');
    expect(readParam('', 'view', 'list', views)).toBe('list');
  });
});
