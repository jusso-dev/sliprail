import type { TargetImportChange } from '../types';

/** One line for each setting that an import changes. An empty value is spelled out, because it often means a loss. */
export function describeImportChange(change: TargetImportChange, credentials: readonly { id: string; name: string }[]): string[] {
  const show = (value: string) => (value === '' ? 'nothing' : (credentials.find((c) => c.id === value)?.name ?? value));
  return Object.entries(change.settings)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, [before, after]]) => `${name.replace(/^metadata\./, '').replace(/_id$/, '').replaceAll('_', ' ')}: ${show(before)} to ${show(after)}`);
}

/** The kind of host key, as in the name of its file on the server. */
export function hostKeyFile(keyType: string): string {
  const kind = keyType.includes('ed25519') ? 'ed25519' : keyType.includes('ecdsa') ? 'ecdsa' : 'rsa';
  return `/etc/ssh/ssh_host_${kind}_key.pub`;
}
