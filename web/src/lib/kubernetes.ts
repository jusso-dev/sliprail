/** Kubernetes settings that Sliprail keeps in a target's metadata. */
export interface KubernetesSettings {
  namespace: string;
  group: string;
  caCertificate: string;
  allowExec: boolean;
}

export function readKubernetesSettings(metadata: Record<string, string> | undefined): KubernetesSettings {
  return {
    namespace: metadata?.namespace ?? '',
    group: metadata?.impersonate_group ?? '',
    caCertificate: metadata?.ca_certificate ?? '',
    allowExec: metadata?.allow_exec === 'true',
  };
}

/** Accepts a pasted PEM certificate or the base64 value from a kubeconfig, and returns the base64 form. */
export function normaliseCACertificate(raw: string): string {
  const value = raw.trim();
  return value.startsWith('-----BEGIN') ? btoa(`${value}\n`) : value.replace(/\s+/g, '');
}

/** Updates the Kubernetes settings and leaves every other metadata entry alone. */
export function applyKubernetesSettings(
  existing: Record<string, string> | undefined,
  settings: KubernetesSettings,
): Record<string, string> {
  const next: Record<string, string> = { ...existing };
  const assign = (key: string, value: string) => {
    if (value) next[key] = value;
    else delete next[key];
  };
  assign('namespace', settings.namespace.trim());
  assign('impersonate_group', settings.group.trim());
  assign('ca_certificate', normaliseCACertificate(settings.caCertificate));
  assign('allow_exec', settings.allowExec ? 'true' : '');
  return next;
}
