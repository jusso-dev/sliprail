import { describe, expect, it } from 'vitest';
import { buildSSHCABootstrapScript } from './sshca';

describe('buildSSHCABootstrapScript', () => {
  it('renders a safe single-quoted heredoc bootstrap snippet with sshd -t validation', () => {
    const pub = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterial sliprail-ca';
    const fp = 'SHA256:TestFingerprint123';
    const script = buildSSHCABootstrapScript(pub, fp);

    expect(script).toContain(pub);
    expect(script).toContain(fp);
    expect(script).toContain("<<'EOF'");
    expect(script).toContain('TrustedUserCAKeys /etc/ssh/sliprail_ca.pub');
    expect(script).toContain('sudo sshd -t');
    // A host that already trusts another key keeps it, and the script says whether it worked.
    expect(script).toContain('Add the line in /etc/ssh/sliprail_ca.pub to ${file:-the file that TrustedUserCAKeys names}.');
    expect(script).toContain('This host does not trust Sliprail yet.');
    // OpenSSH 10 writes the names of settings with capitals, and older versions do not.
    expect(script).toContain('tolower($1)');
  });
});
