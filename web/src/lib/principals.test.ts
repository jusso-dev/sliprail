import { describe, expect, it } from 'vitest';
import { describePrincipals } from './principals';

describe('describePrincipals', () => {
  it('names people, domains, and groups', () => {
    expect(describePrincipals('')).toBe('');
    expect(describePrincipals('sam@acme.au')).toBe('sam@acme.au');
    expect(describePrincipals('sam@acme.au, *@sre.acme.au, group:database admins')).toBe(
      'sam@acme.au, anyone at sre.acme.au or the group database admins',
    );
  });
});
