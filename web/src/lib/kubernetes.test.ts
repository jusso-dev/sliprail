import { describe, expect, it } from 'vitest';
import { applyKubernetesSettings, normaliseCACertificate, readKubernetesSettings } from './kubernetes';

const pem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----';

describe('Kubernetes target settings', () => {
  it('keeps metadata it does not manage', () => {
    const existing = { region: 'australiaeast', namespace: 'payments', allow_exec: 'true' };
    const settings = { ...readKubernetesSettings(existing), allowExec: false };
    expect(applyKubernetesSettings(existing, settings)).toEqual({ region: 'australiaeast', namespace: 'payments' });
  });

  it('accepts a pasted certificate or kubeconfig data', () => {
    expect(atob(normaliseCACertificate(pem))).toBe(`${pem}\n`);
    expect(normaliseCACertificate(' TUlJ\n Qg== ')).toBe('TUlJQg==');
    expect(normaliseCACertificate('  ')).toBe('');
  });

  it('survives an edit without changes', () => {
    const existing = applyKubernetesSettings(undefined, {
      namespace: ' web ',
      group: 'platform-operators',
      caCertificate: pem,
      allowExec: true,
    });
    expect(applyKubernetesSettings(existing, readKubernetesSettings(existing))).toEqual(existing);
    expect(existing.namespace).toBe('web');
  });
});
