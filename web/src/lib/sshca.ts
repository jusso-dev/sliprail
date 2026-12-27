// Builds the script that makes a Linux host trust Sliprail's SSH certificates.
export function buildSSHCABootstrapScript(publicKey: string, fingerprint: string): string {
  const cleanKey = publicKey.trim();
  const cleanFP = fingerprint.trim();
  return [
    `# Make this host trust SSH certificates that Sliprail signs (key fingerprint: ${cleanFP})`,
    `# Run it once on each Linux host.`,
    `sudo install -m 0644 /dev/stdin /etc/ssh/sliprail_ca.pub <<'EOF'`,
    cleanKey,
    `EOF`,
    `ca_file() { sudo sshd -T -C user=root,host=localhost,addr=127.0.0.1 | awk 'tolower($1) == "trustedusercakeys" && $2 != "none" { print $2 }'; }`,
    `if [ -z "$(ca_file)" ] && [ -d /etc/ssh/sshd_config.d ]; then`,
    `  echo 'TrustedUserCAKeys /etc/ssh/sliprail_ca.pub' | sudo tee /etc/ssh/sshd_config.d/90-sliprail-ca.conf >/dev/null`,
    `fi`,
    `# Older systems do not read that folder, so there the line goes to the top of the main file.`,
    `if [ -z "$(ca_file)" ]; then`,
    `  sudo sed -i '1i TrustedUserCAKeys /etc/ssh/sliprail_ca.pub' /etc/ssh/sshd_config`,
    `fi`,
    `# The service is called ssh on Debian and Ubuntu, and sshd elsewhere.`,
    `sudo sshd -t && { sudo systemctl try-reload-or-restart ssh 2>/dev/null || sudo systemctl try-reload-or-restart sshd; }`,
    `file=$(ca_file)`,
    `if [ -n "$file" ] && sudo grep -qFf /etc/ssh/sliprail_ca.pub "$file"; then`,
    `  echo 'Done. This host trusts Sliprail.'`,
    `else`,
    `  echo "This host does not trust Sliprail yet. Add the line in /etc/ssh/sliprail_ca.pub to \${file:-the file that TrustedUserCAKeys names}." >&2`,
    `fi`,
  ].join('\n');
}
