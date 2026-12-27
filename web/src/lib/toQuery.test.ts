import { describe, expect, it } from 'vitest';
import { toQuery } from './api';

describe('what a list asks the server for', () => {
  it('leaves out filters that are not set, and writes the others safely', () => {
    expect(toQuery({})).toBe('');
    expect(toQuery({ status: '', alerts: false, q: undefined })).toBe('');
    expect(toQuery({ q: '100% of a&b', alerts: true, limit: 200 })).toBe('?q=100%25+of+a%26b&alerts=1&limit=200');
  });
});
