import { useEffect, useRef, useState } from 'react';
import { Check, Copy, Download, MoreHorizontal, Plus } from 'lucide-react';
import { DialogTitle } from './DialogTitle';
import { Menu } from './Menu';
import { Notice, SearchField } from './Notice';
import { PageHeader } from './PageHeader';
import { StatusBadge } from './Badges';
import { Tabs } from './Tabs';
import { useUrlState } from '../lib/address';
import { api } from '../lib/api';
import { createTimerRegistry } from '../lib/asyncGuard';
import { formatDateTime } from '../lib/time';
import { AllowedHostsField } from './AllowedHostsField';
import { useModalDialog } from '../lib/modalA11y';
import { buildSSHCABootstrapScript } from '../lib/sshca';
import { countStaleCredentials, credentialAgeDays, filterCredentials, isCredentialStale, kindLabels, providerLabels } from '../lib/vault';
import type { CredentialKind, CredentialMetadata, IssuedSSHCertRecord, ProviderType, SSHCAPublicInfo, User } from '../types';
import { useActionDialog } from './ActionDialog';

interface VaultViewProps {
  user: User;
  credentials: CredentialMetadata[];
  credentialMaxAgeDays: number;
  onRefresh: () => void;
}

export function VaultView({ user, credentials, credentialMaxAgeDays, onRefresh }: VaultViewProps) {
  const dialog = useActionDialog();
  const [view, setView] = useUrlState<'credentials' | 'certificates'>('view', 'credentials', ['credentials', 'certificates']);
  const [searchQuery, setSearchQuery] = useUrlState<string>('q', '');
  const [providerFilter, setProviderFilter] = useUrlState<'all' | ProviderType>('kept', 'all');
  const [due, setDue] = useUrlState<'any' | 'yes'>('due', 'any', ['any', 'yes']);
  const [showCreate, setShowCreate] = useState(false);
  const [showGenerate, setShowGenerate] = useState(false);
  const [genName, setGenName] = useState('');
  const [genUser, setGenUser] = useState('opsadmin');
  const [genDesc, setGenDesc] = useState('');
  const [genHosts, setGenHosts] = useState('');
  const [genBusy, setGenBusy] = useState(false);
  const [genResult, setGenResult] = useState<{
    credential: CredentialMetadata;
    authorized_line: string;
    algorithm: string;
  } | null>(null);
  const [copiedPubKey, setCopiedPubKey] = useState(false);
  const [sshCA, setSSHCA] = useState<SSHCAPublicInfo | null>(null);
  const [issuedCerts, setIssuedCerts] = useState<IssuedSSHCertRecord[]>([]);
  const [certsFailed, setCertsFailed] = useState(false);
  const [caBusy, setCABusy] = useState(false);
  const [copiedCA, setCopiedCA] = useState(false);
  const [copiedScript, setCopiedScript] = useState(false);
  const [rotateTarget, setRotateTarget] = useState<CredentialMetadata | null>(null);
  const [notice, setNotice] = useState('');
  const [testingCredId, setTestingCredId] = useState<string | null>(null);
  const [credTestResult, setCredTestResult] = useState<{
    credential_name: string;
    provider: string;
    ok: boolean;
    latency_ms: number;
    summary: string;
    error?: string;
    fingerprint?: string;
  } | null>(null);
  const [error, setError] = useState('');
  const timersRef = useRef(createTimerRegistry());
  const modalRef = useModalDialog(showGenerate || showCreate || Boolean(rotateTarget), () => {
    setShowGenerate(false);
    setShowCreate(false);
    setRotateTarget(null);
  });

  useEffect(() => {
    const timers = timersRef.current;
    return () => timers.clearAll();
  }, []);

  useEffect(() => {
    let cancelled = false;
    void api
      .getSSHCAPublicKey()
      .then((res) => {
        if (!cancelled) setSSHCA(res.ssh_ca);
      })
      .catch(() => {});
    void api
      .listSSHCACertificates(25)
      .then((res) => {
        if (!cancelled) setIssuedCerts(res.certificates);
      })
      .catch(() => {
        if (!cancelled) setCertsFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!showGenerate && !showCreate && !rotateTarget) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setShowGenerate(false);
        setShowCreate(false);
        setRotateTarget(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [showGenerate, showCreate, rotateTarget]);

  const handleInitOrRotateCA = async (rotate: boolean) => {
    const choice = await dialog.openDialog({
      title: rotate ? 'Replace the signing key?' : 'Turn on SSH certificates?',
      description: rotate
        ? 'Hosts that trust the current key will refuse new SSH certificates until you install the new public key on each of them.'
        : 'Sliprail makes a signing key. Nothing changes on your hosts until you run the setup script on them.',
      confirmLabel: rotate ? 'Replace key' : 'Turn on',
      tone: rotate ? 'warning' : 'default',
      checkbox: {
        label: 'Some of my hosts are in FIPS mode, so use an ECDSA key. All other hosts accept it too.',
        defaultChecked: sshCA?.algorithm?.startsWith('ecdsa-') ?? false,
      },
    });
    if (!choice) return;
    const keyType = choice.checked ? 'ecdsa' : 'ed25519';
    setCABusy(true);
    setError('');
    try {
      const res = rotate ? await api.rotateSSHCA(keyType) : await api.initSSHCA(keyType);
      setSSHCA(res.ssh_ca);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update SSH certificates');
    } finally {
      setCABusy(false);
    }
  };

  const handleCopyCA = async () => {
    if (!sshCA?.public_key) return;
    try {
      await navigator.clipboard.writeText(sshCA.public_key);
      setCopiedCA(true);
      timersRef.current.schedule('copy-ca', () => setCopiedCA(false), 2000);
    } catch {
      // ignore non-HTTPS clipboard failure
    }
  };

  const handleCopyCAScript = async () => {
    if (!sshCA?.public_key) return;
    const script = buildSSHCABootstrapScript(sshCA.public_key, sshCA.fingerprint ?? '');
    try {
      await navigator.clipboard.writeText(script);
      setCopiedScript(true);
      timersRef.current.schedule('copy-script', () => setCopiedScript(false), 2000);
    } catch {
      // ignore non-HTTPS clipboard failure
    }
  };

  const handleRevokeCertSerial = async (cert: IssuedSSHCertRecord) => {
    const reason = await dialog.prompt({
      title: `Revoke certificate ${cert.serial}?`,
      description: `This adds the certificate that ${cert.actor_email} used as ${cert.principal} to the revocation list. Hosts refuse it once you install the updated list on them.`,
      label: 'Reason',
      placeholder: 'Why this certificate must stop working',
      required: true,
      maxLength: 500,
      confirmLabel: 'Revoke certificate',
      tone: 'danger',
    });
    if (reason === null) return;
    setError('');
    try {
      await api.revokeSSHCACertSerial({ serial: cert.serial, key_id: cert.key_id, reason });
      const certsRes = await api.listSSHCACertificates(25);
      setIssuedCerts(certsRes.certificates);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not revoke the certificate');
    }
  };

  const handleTestCredential = async (c: CredentialMetadata) => {
    setTestingCredId(c.id);
    setCredTestResult(null);
    try {
      const res = await api.testCredential(c.id);
      setCredTestResult(res.result);
    } catch (err) {
      setCredTestResult({
        credential_name: c.name,
        provider: c.provider,
        ok: false,
        latency_ms: 0,
        summary: 'The test did not run.',
        error: err instanceof Error ? err.message : 'Unknown error',
      });
    } finally {
      setTestingCredId(null);
    }
  };

  const [name, setName] = useState('');
  const [provider, setProvider] = useState<ProviderType>('local');
  const [kind, setKind] = useState<CredentialKind>('ssh_private_key');
  const [username, setUsername] = useState('');
  const [domain, setDomain] = useState('');
  const [externalRef, setExternalRef] = useState('');
  const [password, setPassword] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [description, setDescription] = useState('');

  const [allowedHosts, setAllowedHosts] = useState('');

  const [rotSecret, setRotSecret] = useState('');
  const [rotHosts, setRotHosts] = useState('');
  const [rotPassphrase, setRotPassphrase] = useState('');
  const [rotRef, setRotRef] = useState('');

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.createCredential({
        name,
        provider,
        kind,
        username,
        domain,
        external_ref: externalRef,
        allowed_hosts: allowedHosts,
        ...(kind === 'cloud_token' || kind === 'kube_token' ? { token: password } : { password }),
        private_key: privateKey,
        passphrase,
        description,
      });
      setShowCreate(false);
      setName('');
      setUsername('');
      setPassword('');
      setPrivateKey('');
      setPassphrase('');
      setExternalRef('');
      setDescription('');
      setAllowedHosts('');
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not add the credential');
    }
  };

  const handleRotate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rotateTarget) return;
    setError('');
    try {
      const payload: Record<string, string> = {};
      if (rotateTarget.provider === 'local') {
        if (rotateTarget.kind === 'ssh_private_key') {
          payload.private_key = rotSecret;
          if (rotPassphrase) payload.passphrase = rotPassphrase;
        } else if (rotateTarget.kind === 'ssh_password' || rotateTarget.kind === 'rdp_password') {
          payload.password = rotSecret;
        } else {
          payload.token = rotSecret;
        }
      } else {
        payload.external_ref = rotRef;
      }
      payload.allowed_hosts = rotHosts;
      const { credential } = await api.rotateCredential(rotateTarget.id, payload);
      const ended = credential.approvals_ended ?? 0;
      setNotice(ended ? `${credential.name} now signs in to another account, so ${ended === 1 ? '1 approval has' : `${ended} approvals have`} ended.` : '');
      setRotateTarget(null);
      setRotSecret('');
      setRotPassphrase('');
      setRotRef('');
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not replace the secret');
    }
  };

  const handleDelete = async (c: CredentialMetadata) => {
    setError('');
    const bound = c.bound_targets ?? [];
    if (bound.length > 0) {
      const ok = await dialog.confirm({
        title: `Delete ${c.name}?`,
        description: `${bound.length === 1 ? 'One target uses' : `${bound.length} targets use`} this credential: ${bound.join(', ')}.\n\nSliprail will remove it from ${bound.length === 1 ? 'that target' : 'those targets'}, and access that was already approved ends. You cannot undo this.`,
        confirmLabel: 'Delete anyway',
        tone: 'danger',
      });
      if (!ok) return;
      try {
        await api.deleteCredential(c.id, true);
        onRefresh();
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Could not delete the credential');
      }
      return;
    }
    const ok = await dialog.confirm({
      title: `Delete ${c.name}?`,
      description: 'No target uses this credential. You cannot undo this.',
      confirmLabel: 'Delete credential',
      tone: 'danger',
    });
    if (!ok) return;
    try {
      await api.deleteCredential(c.id, false);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete the credential');
    }
  };

  const handleGenerateSSHKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setGenBusy(true);
    try {
      const res = await api.generateSSHKey({
        name: genName,
        username: genUser,
        description: genDesc,
        allowed_hosts: genHosts,
      });
      setGenResult({
        credential: res.credential,
        authorized_line: res.authorized_line,
        algorithm: res.algorithm,
      });
      setCopiedPubKey(false);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not create the key');
    } finally {
      setGenBusy(false);
    }
  };

  const handleCopyPubKey = async () => {
    if (!genResult) return;
    try {
      await navigator.clipboard.writeText(genResult.authorized_line);
      setCopiedPubKey(true);
      timersRef.current.schedule('copy-pubkey', () => setCopiedPubKey(false), 2000);
    } catch {
      // Clipboard API may be unavailable on non-HTTPS origins; textarea remains selectable.
    }
  };

  const staleCount = countStaleCredentials(credentials, credentialMaxAgeDays);

  return (
    <div className="space-y-4">
      <PageHeader title="Credentials">
        {user.role === 'admin' && view === 'credentials' && (
          <>
            <button
              type="button"
              onClick={() => {
                setError('');
                setGenName('');
                setGenUser('opsadmin');
                setGenDesc('');
                setGenHosts('');
                setGenResult(null);
                setShowGenerate(true);
              }}
              className="btn"
            >
              Create SSH key
            </button>
            <button
              type="button"
              onClick={() => {
                setError('');
                setAllowedHosts('');
                setShowCreate(true);
              }}
              className="btn btn-primary"
            >
              <Plus />
              Add credential
            </button>
          </>
        )}
      </PageHeader>
      <Tabs
        label="Parts of this page"
        tabs={[
          { id: 'credentials', label: 'Credentials' },
          { id: 'certificates', label: 'SSH certificates' },
        ]}
        value={view}
        onChange={setView}
      />

      {error && !showGenerate && !showCreate && !rotateTarget && (
        <Notice tone="bad" onDismiss={() => setError('')}>
          {error}
        </Notice>
      )}

      {notice && (
        <Notice tone="good" onDismiss={() => setNotice('')}>
          {notice}
        </Notice>
      )}

      {credTestResult && (
        <Notice tone={credTestResult.ok ? 'good' : 'bad'} onDismiss={() => setCredTestResult(null)}>
          <span className="font-medium">
            {credTestResult.ok ? `Sliprail can read ${credTestResult.credential_name}.` : `Sliprail cannot use ${credTestResult.credential_name}.`}
          </span>{' '}
          {credTestResult.summary}
          {credTestResult.error && credTestResult.error !== credTestResult.summary && <div className="mt-1 break-all font-mono text-xs">{credTestResult.error}</div>}
        </Notice>
      )}

      {view === 'certificates' && (
        <section aria-label="SSH certificates" className="space-y-6">
          <div className="flex flex-wrap items-start justify-between gap-x-10 gap-y-4">
            <p className="max-w-3xl text-sm text-slate-700">
              With certificates, you do not store a password or key for a Linux host. Sliprail signs a new certificate for each session, and it stops
              working when the access ends.
            </p>
            {user.role === 'admin' && (
              <button type="button" disabled={caBusy} onClick={() => void handleInitOrRotateCA(Boolean(sshCA?.initialised))} className={sshCA?.initialised ? 'btn' : 'btn btn-primary'}>
                {sshCA?.initialised ? (caBusy ? 'Replacing...' : 'Replace signing key') : caBusy ? 'Turning on...' : 'Turn on SSH certificates'}
              </button>
            )}
          </div>

          {sshCA?.initialised && sshCA.public_key && (
            <>
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h2 className="section-title">Set up a host</h2>
                  <div className="flex flex-wrap gap-2">
                    <button type="button" onClick={() => void handleCopyCA()} className="btn btn-sm">
                      {copiedCA ? <Check /> : <Copy />}
                      {copiedCA ? 'Copied' : 'Copy public key'}
                    </button>
                    <button type="button" onClick={() => void handleCopyCAScript()} className="btn btn-sm">
                      {copiedScript ? <Check /> : <Copy />}
                      {copiedScript ? 'Copied' : 'Copy setup script'}
                    </button>
                  </div>
                </div>
                <p className="text-sm text-slate-700">Run this script once on each host, so that it trusts the key of Sliprail.</p>
                <pre className="max-h-80 select-all overflow-auto rounded-xl border border-slate-200 bg-white p-4 font-mono text-2xs text-slate-800">
                  {buildSSHCABootstrapScript(sshCA.public_key, sshCA.fingerprint ?? '')}
                </pre>
              </div>

              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h2 className="section-title">Certificates</h2>
                  <a href="/api/v1/ssh-ca/revocations?format=krl-spec" title="Build this into a revocation list on each host with ssh-keygen -k" className="btn btn-sm">
                    <Download />
                    Revoked certificates
                  </a>
                </div>
                {issuedCerts.length === 0 ? (
                  <p className="text-sm text-slate-600">
                    {certsFailed ? 'The certificates could not be loaded.' : 'Certificates appear here once a Linux target uses them. Edit the target to turn that on.'}
                  </p>
                ) : (
                  <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
                    <table className="stack-table w-full text-sm">
                      <thead className="border-b border-slate-200 bg-slate-50 text-xs text-slate-600">
                        <tr>
                          <th className="px-5 py-3 text-left">Number</th>
                          <th className="px-5 py-3 text-left">Target</th>
                          <th className="px-5 py-3 text-left">Account</th>
                          <th className="px-5 py-3 text-left">Person</th>
                          <th className="px-5 py-3 text-left">Valid until</th>
                          <th className="px-5 py-3 text-left">Status</th>
                          <th className="relative px-5 py-3">
                <span className="sr-only">Actions</span>
              </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 text-xs text-slate-800">
                        {issuedCerts.map((cert) => (
                          <tr key={`${cert.serial}-${cert.issued_at}`}>
                            <td className="px-5 py-3 tabular-nums">{cert.serial}</td>
                            <td className="px-5 py-3 text-sm font-medium text-slate-900">{cert.target_name}</td>
                            <td className="px-5 py-3 font-mono">{cert.principal}</td>
                            <td className="px-5 py-3">{cert.actor_email}</td>
                            <td className="whitespace-nowrap px-5 py-3">{formatDateTime(cert.valid_before)}</td>
                            <td className="px-5 py-3">
                              <StatusBadge status={cert.revoked ? 'revoked' : cert.active ? 'active' : 'expired'} />
                            </td>
                            <td className="px-5 py-3 text-right">
                              {user.role === 'admin' && !cert.revoked && (
                                <button type="button" onClick={() => void handleRevokeCertSerial(cert)} className="btn btn-sm btn-warn">
                                  Revoke
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          )}
        </section>
      )}

      {view === 'credentials' && (() => {
          const filteredCreds = filterCredentials(credentials, {
            query: searchQuery,
            provider: providerFilter,
            staleOnly: due === 'yes',
            maxAgeDays: credentialMaxAgeDays,
          });
          return (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <SearchField label="Search credentials" value={searchQuery} onChange={setSearchQuery} placeholder="Name, user, or target" />
                <select aria-label="Where the secret is kept" value={providerFilter} onChange={(e) => setProviderFilter(e.target.value as 'all' | ProviderType)} className="field">
                  <option value="all">Kept anywhere</option>
                  {Object.entries(providerLabels).map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </select>
                {staleCount > 0 && (
                  <select aria-label="Age" value={due} onChange={(e) => setDue(e.target.value as 'any' | 'yes')} className="field">
                    <option value="any">Any age</option>
                    <option value="yes">Due for a change ({staleCount})</option>
                  </select>
                )}
              </div>
              <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
              <table className="stack-table w-full text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs text-slate-600">
                  <tr>
                    <th className="text-left px-5 py-3">Credential</th>
                    <th className="text-left px-5 py-3">Type</th>
                    <th className="text-left px-5 py-3">Kept in</th>
                    <th className="text-left px-5 py-3">Last changed</th>
                    {user.role === 'admin' && <th className="relative px-5 py-3">
                <span className="sr-only">Actions</span>
              </th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredCreds.length === 0 ? (
                    <tr>
                      <td colSpan={user.role === 'admin' ? 5 : 4} className="px-5 py-6 text-center text-xs text-slate-500">
                        {credentials.length === 0
                          ? 'No credentials yet. Add the password or key that Sliprail uses to sign in to a target.'
                          : 'No credentials match.'}
                      </td>
                    </tr>
                  ) : (
                    filteredCreds.map((c) => (
                      <tr key={c.id}>
                        <td className="px-5 py-3">
                          <div title={c.description || undefined} className="font-medium text-slate-900">
                            {c.name}
                          </div>
                          <div className="mt-0.5 text-xs text-slate-600">{c.bound_targets && c.bound_targets.length > 0 ? `Used by ${c.bound_targets.join(', ')}` : 'Not used by any target'}</div>
                          {c.allowed_hosts && (
                            <div className="mt-0.5 text-xs text-slate-600">
                              Only for <span className="font-mono text-2xs">{c.allowed_hosts.replaceAll(',', ', ')}</span>
                            </div>
                          )}
                        </td>
                        <td className="px-5 py-3 text-xs">
                          <div className="text-slate-800">{kindLabels[c.kind] ?? c.kind}</div>
                          {c.username && <div className="text-slate-500">User: {c.username}</div>}
                        </td>
                        <td className="px-5 py-3 text-xs">
                          <div className="text-slate-800">{providerLabels[c.provider] ?? c.provider}</div>
                          {(c.external_ref || c.fingerprint) && (
                            <div className="max-w-52 truncate font-mono text-slate-500" title={c.external_ref || c.fingerprint}>
                              {c.external_ref || c.fingerprint}
                            </div>
                          )}
                        </td>
                        <td className="px-5 py-3 text-xs text-slate-600">
                          <div className="text-slate-800">{formatDateTime(c.rotated_at)}</div>
                          {isCredentialStale(c, credentialMaxAgeDays) && (
                            <div className="mt-0.5 font-medium text-amber-800">Change it. It is {credentialAgeDays(c.rotated_at)} days old, and the limit is {credentialMaxAgeDays}.</div>
                          )}
                        </td>
                        {user.role === 'admin' && (
                          <td className="px-5 py-3 text-right">
                            <div className="inline-flex items-center gap-0.5">
                              <button
                                type="button"
                                onClick={() => {
                                  setError('');
                                  setRotateTarget(c);
                                  setRotRef(c.external_ref ?? '');
                                  setRotHosts((c.allowed_hosts ?? '').replaceAll(',', ', '));
                                }}
                                className="btn btn-sm"
                              >
                                Replace
                              </button>
                              <Menu
                                iconOnly
                                label={`More for ${c.name}`}
                                icon={<MoreHorizontal className="h-4 w-4" />}
                                entries={[
                                  {
                                    label: testingCredId === c.id ? 'Testing...' : 'Test',
                                    note: 'Check that Sliprail can read the secret',
                                    disabled: testingCredId === c.id,
                                    onSelect: () => void handleTestCredential(c),
                                  },
                                  { label: 'Delete', danger: true, onSelect: () => void handleDelete(c) },
                                ]}
                              />
                            </div>
                          </td>
                        )}
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
              </div>
            </>
          );
        })()}

      {showGenerate && (
        <div
          className="fixed inset-0 bg-slate-950/60 flex items-center justify-center p-4 z-50"
          onClick={() => setShowGenerate(false)}
        >
          <div
            ref={modalRef}
            role="dialog"
            aria-modal="true"
            aria-label="Create an SSH key"
            className="bg-white rounded-2xl max-w-lg w-full p-6 shadow-2xl border border-slate-200 max-h-[90vh] overflow-y-auto"
            onClick={(e) => e.stopPropagation()}
          >
            <DialogTitle onClose={() => setShowGenerate(false)}>Create an SSH key</DialogTitle>
            <p className="text-xs text-slate-600 mt-1">
              Sliprail creates the key and keeps the private half. You get the public half to add to the host.
            </p>
            {error && <div className="mt-3 p-2.5 rounded-lg bg-rose-50 border border-rose-200 text-rose-800 text-xs">{error}</div>}
            {!genResult ? (
              <form onSubmit={handleGenerateSSHKey} className="mt-4 space-y-3">
                <div>
                  <label htmlFor="gen-name" className="field-label">Name</label>
                  <input
                    id="gen-name"
                    required
                    value={genName}
                    onChange={(e) => setGenName(e.target.value)}
                    placeholder="syd-app-prod-ed25519"
                    className="field w-full"
                  />
                </div>
                <div>
                  <label htmlFor="gen-user" className="field-label">Username on the host</label>
                  <input
                    id="gen-user"
                    required
                    value={genUser}
                    onChange={(e) => setGenUser(e.target.value)}
                    placeholder="opsadmin"
                    className="field w-full"
                  />
                </div>
                <div>
                  <label htmlFor="gen-description" className="field-label">Description (optional)</label>
                  <input
                    id="gen-description"
                    value={genDesc}
                    onChange={(e) => setGenDesc(e.target.value)}
                    placeholder="Key for the Sydney production servers"
                    className="field w-full"
                  />
                </div>
                <AllowedHostsField id="gen-hosts" value={genHosts} onChange={setGenHosts} />
                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setShowGenerate(false)}
                    className="btn"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={genBusy}
                    className="btn btn-primary"
                  >
                    {genBusy ? 'Creating...' : 'Create key'}
                  </button>
                </div>
              </form>
            ) : (
              <div className="mt-4 space-y-3">
                <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-950 text-xs">
                  <strong>{genResult.credential.name}</strong> ({genResult.algorithm}) is ready. On the host, add the line below to{' '}
                  <code className="font-mono">~{genResult.credential.username}/.ssh/authorized_keys</code>.
                </div>
                <div>
                  <div className="text-xs font-semibold text-slate-700 mb-1">Fingerprint</div>
                  <div className="px-3 py-2 rounded-lg bg-slate-50 border border-slate-200 text-xs font-mono text-slate-800 break-all">
                    {genResult.credential.fingerprint}
                  </div>
                </div>
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs font-semibold text-slate-700">Line to add</span>
                    <button
                      type="button"
                      onClick={handleCopyPubKey}
                      className="btn btn-sm"
                    >
                      {copiedPubKey ? <Check className="w-3 h-3 text-emerald-700" /> : <Copy className="w-3 h-3" />}
                      {copiedPubKey ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <textarea
                    readOnly
                    rows={3}
                    value={genResult.authorized_line}
                    className="field h-auto py-2 w-full font-mono text-xs"
                  />
                </div>
                <div className="flex justify-end pt-2">
                  <button
                    type="button"
                    onClick={() => setShowGenerate(false)}
                    className="btn"
                  >
                    Done
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {showCreate && (
        <div
          className="fixed inset-0 bg-slate-950/60 flex items-center justify-center p-4 z-50"
          onClick={() => setShowCreate(false)}
        >
          <div
            ref={modalRef}
            role="dialog"
            aria-modal="true"
            aria-label="Add a credential"
            className="bg-white rounded-2xl max-w-lg w-full p-6 shadow-2xl border border-slate-200 max-h-[90vh] overflow-y-auto"
            onClick={(e) => e.stopPropagation()}
          >
            <DialogTitle onClose={() => setShowCreate(false)}>Add a credential</DialogTitle>
            {error && <div className="mt-3 p-2.5 rounded-lg bg-rose-50 border border-rose-200 text-rose-800 text-xs">{error}</div>}
            <form onSubmit={handleCreate} className="mt-4 space-y-3">
              <div>
                <label htmlFor="cred-name" className="field-label">Name</label>
                <input id="cred-name" required value={name} onChange={(e) => setName(e.target.value)} placeholder="syd-prod-bastion-key" className="field w-full" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="cred-provider" className="field-label">Where the secret is kept</label>
                  <select id="cred-provider" value={provider} onChange={(e) => setProvider(e.target.value as ProviderType)} className="field w-full">
                    {Object.entries(providerLabels).map(([value, label]) => (
                      <option key={value} value={value}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="cred-kind" className="field-label">Type</label>
                  <select id="cred-kind" value={kind} onChange={(e) => setKind(e.target.value as CredentialKind)} className="field w-full">
                    {Object.entries(kindLabels).map(([value, label]) => (
                      <option key={value} value={value}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="cred-username" className="field-label">Username on the host</label>
                  <input id="cred-username" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="opsadmin" className="field w-full" />
                </div>
                <div>
                  <label htmlFor="cred-domain" className="field-label">Active Directory domain (RDP only)</label>
                  <input id="cred-domain" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="ACME" className="field w-full" />
                </div>
              </div>

              {provider === 'local' ? (
                kind === 'ssh_private_key' ? (
                  <>
                    <div>
                      <label htmlFor="cred-key" className="field-label">Private key</label>
                      <textarea id="cred-key" required rows={4} value={privateKey} onChange={(e) => setPrivateKey(e.target.value)} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" className="field h-auto py-2 w-full font-mono text-xs" />
                    </div>
                    <div>
                      <label htmlFor="cred-passphrase" className="field-label">Passphrase, if the key has one</label>
                      <input id="cred-passphrase" type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} className="field w-full" />
                    </div>
                  </>
                ) : (
                  <div>
                    <label htmlFor="cred-secret" className="field-label">{kind === 'cloud_token' || kind === 'kube_token' ? 'Token' : 'Password'}</label>
                    <input id="cred-secret" autoComplete="new-password" type="password" required value={password} onChange={(e) => setPassword(e.target.value)} className="field w-full" />
                  </div>
                )
              ) : (
                <div>
                  <label htmlFor="cred-ref" className="field-label">Address or name of the secret</label>
                  <input id="cred-ref" required value={externalRef} onChange={(e) => setExternalRef(e.target.value)} placeholder="https://kv-acme-prod.vault.azure.net/secrets/prod-ssh" className="field w-full font-mono text-xs" />
                </div>
              )}

              <div>
                <label htmlFor="cred-description" className="field-label">Description</label>
                <input id="cred-description" value={description} onChange={(e) => setDescription(e.target.value)} className="field w-full" />
              </div>

              <AllowedHostsField id="cred-hosts" value={allowedHosts} onChange={setAllowedHosts} external={provider !== 'local'} />

              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setShowCreate(false)} className="btn">
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary">
                  Add credential
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {rotateTarget && (
        <div
          className="fixed inset-0 bg-slate-950/60 flex items-center justify-center p-4 z-50"
          onClick={() => setRotateTarget(null)}
        >
          <div
            ref={modalRef}
            role="dialog"
            aria-modal="true"
            aria-label={`Replace ${rotateTarget.name}`}
            className="bg-white rounded-2xl max-w-md w-full p-6 shadow-2xl border border-slate-200"
            onClick={(e) => e.stopPropagation()}
          >
            <DialogTitle onClose={() => setRotateTarget(null)}>Replace the secret for {rotateTarget.name}</DialogTitle>
            {error && <div className="mt-3 p-2.5 rounded-lg bg-rose-50 border border-rose-200 text-rose-800 text-xs">{error}</div>}
            <form onSubmit={handleRotate} className="mt-4 space-y-3">
              {rotateTarget.provider === 'local' ? (
                <>
                  <div>
                    <label htmlFor="rotate-secret" className="field-label">
                      New{' '}
                      {rotateTarget.kind === 'ssh_private_key' ? 'private key' : rotateTarget.kind.endsWith('_token') ? 'token' : 'password'}
                    </label>
                    {rotateTarget.kind === 'ssh_private_key' ? (
                      <textarea id="rotate-secret" required rows={4} value={rotSecret} onChange={(e) => setRotSecret(e.target.value)} className="field h-auto py-2 w-full font-mono text-xs" />
                    ) : (
                      <input id="rotate-secret" autoComplete="new-password" type="password" required value={rotSecret} onChange={(e) => setRotSecret(e.target.value)} className="field w-full" />
                    )}
                  </div>
                  {rotateTarget.kind === 'ssh_private_key' && (
                    <div>
                      <label htmlFor="rotate-passphrase" className="field-label">Passphrase, if the key has one</label>
                      <input id="rotate-passphrase" type="password" value={rotPassphrase} onChange={(e) => setRotPassphrase(e.target.value)} className="field w-full" />
                    </div>
                  )}
                </>
              ) : (
                <div>
                  <label htmlFor="rotate-ref" className="field-label">Address or name of the secret</label>
                  <input id="rotate-ref" required value={rotRef} onChange={(e) => setRotRef(e.target.value)} aria-describedby="rotate-ref-help" className="field w-full font-mono text-xs" />
                  <p id="rotate-ref-help" className="mt-1 text-xs text-slate-500">
                    A new address can be another account, so access that was already approved ends. If you only changed the secret in the vault, you do not need to do anything here.
                  </p>
                </div>
              )}
              <AllowedHostsField id="rotate-hosts" value={rotHosts} onChange={setRotHosts} external={rotateTarget.provider !== 'local'} />
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setRotateTarget(null)} className="btn">
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary">
                  Save
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
