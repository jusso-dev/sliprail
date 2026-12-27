import { describe, expect, it } from 'vitest';
import { describeImportChange, hostKeyFile } from './targets-import';

describe('describeImportChange', () => {
  it('shows what is lost', () => {
    expect(
      describeImportChange({ name: 'syd-db-01', approvals_ended: 1, settings: { credential_id: ['abc', ''], 'metadata.allow_exec': ['', 'true'], allowed_principals: ['sam@example.com.au', ''] } }, [{ id: 'abc', name: 'syd-db-01 postgres' }]),
    ).toEqual(['allowed principals: sam@example.com.au to nothing', 'credential: syd-db-01 postgres to nothing', 'allow exec: nothing to true']);
  });
});

describe('hostKeyFile', () => {
  it('names the file to compare with', () => {
    expect(hostKeyFile('ssh-ed25519')).toBe('/etc/ssh/ssh_host_ed25519_key.pub');
    expect(hostKeyFile('ecdsa-sha2-nistp256')).toBe('/etc/ssh/ssh_host_ecdsa_key.pub');
    expect(hostKeyFile('ssh-rsa')).toBe('/etc/ssh/ssh_host_rsa_key.pub');
  });
});
