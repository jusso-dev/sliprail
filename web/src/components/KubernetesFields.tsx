import type { KubernetesSettings } from '../lib/kubernetes';

const LABEL = 'field-label';
const INPUT = 'field w-full';

interface KubernetesFieldsProps {
  value: KubernetesSettings;
  onChange: (next: KubernetesSettings) => void;
}

export function KubernetesFields({ value, onChange }: KubernetesFieldsProps) {
  const set = (patch: Partial<KubernetesSettings>) => onChange({ ...value, ...patch });
  return (
    <fieldset className="grid gap-4 sm:col-span-2 sm:grid-cols-2">
      <div>
        <label htmlFor="k8s-namespace" className={LABEL}>
          Default namespace
        </label>
        <input
          id="k8s-namespace"
          value={value.namespace}
          onChange={(e) => set({ namespace: e.target.value })}
          placeholder="default"
          className={INPUT}
        />
      </div>
      <div>
        <label htmlFor="k8s-group" className={LABEL}>
          Group to impersonate
        </label>
        <input
          id="k8s-group"
          value={value.group}
          onChange={(e) => set({ group: e.target.value })}
          placeholder="sliprail-jit-admin"
          className={INPUT}
        />
        <p className="mt-1 text-xs text-slate-500">The cluster&apos;s RBAC for this group decides what operators can do.</p>
      </div>
      <div className="sm:col-span-2">
        <label htmlFor="k8s-ca" className={LABEL}>
          Cluster CA certificate
        </label>
        <textarea
          id="k8s-ca"
          rows={3}
          value={value.caCertificate}
          onChange={(e) => set({ caCertificate: e.target.value })}
          placeholder="Paste the PEM certificate, or certificate-authority-data from a kubeconfig"
          className={`${INPUT} h-auto py-2 font-mono text-xs`}
        />
        <p className="mt-1 text-xs text-slate-500">Leave blank only if the cluster uses a publicly trusted certificate.</p>
      </div>
      <label className="sm:col-span-2 flex items-start gap-2 text-sm text-slate-800">
        <input
          type="checkbox"
          checked={value.allowExec}
          onChange={(e) => set({ allowExec: e.target.checked })}
          className="mt-0.5"
        />
        <span>
          Allow connections that cannot be recorded. This covers port forwarding, and exec from kubectl older
          than 1.31. Sliprail logs that they were used, but not what happened. Exec from newer versions is always recorded.
        </span>
      </label>
    </fieldset>
  );
}
