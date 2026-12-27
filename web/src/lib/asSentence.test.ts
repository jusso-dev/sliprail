import { describe, expect, it } from 'vitest';
import { asSentence } from './api';

describe('errors from the server', () => {
  it('become sentences, and names of settings stay as they are', () => {
    expect(asSentence('this target is paused')).toBe('This target is paused.');
    expect(asSentence('allowed_cidrs cannot exceed 128 entries')).toBe('allowed_cidrs cannot exceed 128 entries.');
    expect(asSentence('Too many attempts. Try again later.')).toBe('Too many attempts. Try again later.');
    expect(asSentence('')).toBe('');
  });
});
