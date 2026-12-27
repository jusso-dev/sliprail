import { useEffect, useState, type FormEvent } from 'react';
import { MoreHorizontal, Plus } from 'lucide-react';
import { api } from '../lib/api';
import type { CommandPolicy, PolicySimulationResult } from '../types';
import { useActionDialog } from './ActionDialog';
import { Dialog } from './Dialog';
import { Menu } from './Menu';

const COVERS = ['Tier 0 targets', 'Tier 0 and 1 targets', 'All targets'];

interface Draft {
  name: string;
  pattern: string;
  action: 'alert' | 'kill';
  tier: 0 | 1 | 2;
  reason: string;
}

const EMPTY: Draft = { name: '', pattern: '', action: 'kill', tier: 0, reason: '' };

/** Shows what the rules would do to a command, without running it. */
function TryCommand({ draft }: { draft?: Draft }) {
  const [command, setCommand] = useState('');
  const [tier, setTier] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<PolicySimulationResult | null>(null);

  const run = async () => {
    if (!command.trim()) return;
    setBusy(true);
    setError('');
    try {
      const res = await api.testCommandPolicy({
        command,
        eam_tier: tier,
        ...(draft?.pattern.trim()
          ? {
              draft_name: draft.name.trim() || 'This rule',
              draft_pattern: draft.pattern.trim(),
              draft_action: draft.action,
              draft_reason: draft.reason.trim() || 'This rule',
              draft_max_eam_tier: draft.tier,
            }
          : {}),
      });
      setResult(res.simulation);
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err.message : 'The command could not be tried');
    } finally {
      setBusy(false);
    }
  };

  const effect = result && { kill: 'Blocked, and the session ends', alert: 'Allowed, with an alert', allow: 'Allowed' }[result.effective_action];
  const dot = result && { kill: 'bg-rose-600', alert: 'bg-amber-500', allow: 'bg-emerald-600' }[result.effective_action];

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <input
          aria-label="Command to try"
          value={command}
          onChange={(e) => {
            setCommand(e.target.value);
            setResult(null);
          }}
          onKeyDown={(e) => {
            if (e.key !== 'Enter') return;
            e.preventDefault();
            void run();
          }}
          placeholder="cat /etc/shadow"
          className="field min-w-40 flex-1 font-mono text-xs"
        />
        <select
          aria-label="Tier of the target"
          value={tier}
          onChange={(e) => {
            setTier(Number(e.target.value));
            setResult(null);
          }}
          className="field"
        >
          <option value={0}>On Tier 0</option>
          <option value={1}>On Tier 1</option>
          <option value={2}>On Tier 2</option>
        </select>
        <button type="button" disabled={busy || !command.trim()} onClick={() => void run()} className="btn">
          {busy ? 'Trying...' : 'Try command'}
        </button>
      </div>
      {error && (
        <p role="alert" className="text-sm text-rose-700">
          {error}
        </p>
      )}
      {result && (
        <div role="status" className="text-sm">
          <p className="flex items-center gap-2 font-medium text-slate-900">
            <span aria-hidden="true" className={`h-2 w-2 rounded-full ${dot}`} />
            {effect}
          </p>
          {result.matches.map((m, i) => (
            <p key={`${m.rule_name}-${i}`} className="mt-1 pl-4 text-xs text-slate-600">
              {m.source === 'builtin' ? 'Built-in rule' : `Rule ${m.rule_name}`}: {m.reason}
            </p>
          ))}
        </div>
      )}
    </div>
  );
}

function AddRule({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const change = (part: Partial<Draft>) => setDraft((d) => ({ ...d, ...part }));

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api.createCommandPolicy({ name: draft.name, pattern: draft.pattern, action: draft.action, reason: draft.reason, max_eam_tier: draft.tier });
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The rule could not be saved');
      setBusy(false);
    }
  };

  return (
    <Dialog title="Add a command rule" onClose={onClose}>
      <form onSubmit={(e) => void save(e)} className="space-y-4">
        <label className="block">
          <span className="field-label">Name</span>
          <input required value={draft.name} onChange={(e) => change({ name: e.target.value })} placeholder="no-drop-database" className="field w-full" />
        </label>
        <label className="block">
          <span className="field-label">Pattern (a regular expression)</span>
          <input required value={draft.pattern} onChange={(e) => change({ pattern: e.target.value })} placeholder="(?i)\bdrop\s+database\b" spellCheck={false} className="field w-full font-mono text-xs" />
        </label>
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="block">
            <span className="field-label">When a command matches</span>
            <select value={draft.action} onChange={(e) => change({ action: e.target.value as Draft['action'] })} className="field w-full">
              <option value="kill">Block it and end the session</option>
              <option value="alert">Allow it and raise an alert</option>
            </select>
          </label>
          <label className="block">
            <span className="field-label">Applies to</span>
            <select value={draft.tier} onChange={(e) => change({ tier: Number(e.target.value) as Draft['tier'] })} className="field w-full">
              {COVERS.map((name, i) => (
                <option key={name} value={i}>
                  {name}
                </option>
              ))}
            </select>
          </label>
        </div>
        <label className="block">
          <span className="field-label">Reason, shown to the operator</span>
          <input required value={draft.reason} onChange={(e) => change({ reason: e.target.value })} placeholder="Dropping databases is not allowed" className="field w-full" />
        </label>
        <div>
          <span className="field-label">Try it first</span>
          <TryCommand draft={draft} />
        </div>
        {error && (
          <p role="alert" className="text-sm text-rose-700">
            {error}
          </p>
        )}
        <div className="flex justify-end gap-2 pt-1">
          <button type="button" onClick={onClose} className="btn">
            Cancel
          </button>
          <button type="submit" disabled={busy} className="btn btn-primary">
            {busy ? 'Saving...' : 'Add rule'}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

function ImportRules({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [preview, setPreview] = useState<{ created: string[]; updated: string[] } | null>(null);

  const send = async (dryRun: boolean) => {
    setError('');
    setPreview(null);
    let items: unknown;
    try {
      const parsed = JSON.parse(text) as unknown;
      items = Array.isArray(parsed) ? parsed : (parsed as { policies?: unknown } | null)?.policies;
    } catch {
      setError('This is not valid JSON.');
      return;
    }
    if (!Array.isArray(items) || items.length === 0) {
      setError('There are no rules in this JSON. It needs a list called "policies".');
      return;
    }
    setBusy(true);
    try {
      const { result } = await api.importCommandPolicies(items, dryRun);
      if (dryRun) setPreview(result);
      else onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The rules could not be imported');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog title="Import command rules" onClose={onClose}>
      <label className="block">
        <span className="field-label">Rules as JSON, as in an export</span>
        <textarea
          rows={8}
          value={text}
          spellCheck={false}
          onChange={(e) => {
            setText(e.target.value);
            setPreview(null);
          }}
          placeholder={'{"policies": [{"name": "no-drop-database", "pattern": "(?i)\\\\bdrop\\\\s+database\\\\b", "action": "kill", "reason": "Dropping databases is not allowed", "max_eam_tier": 0}]}'}
          className="field h-auto w-full py-2 font-mono text-xs"
        />
      </label>
      {preview && (
        <p role="status" className="mt-3 text-sm text-slate-700">
          This would add {preview.created.length} and change {preview.updated.length}
          {preview.created.length + preview.updated.length > 0 ? `: ${[...preview.created, ...preview.updated].join(', ')}` : ''}. Nothing has changed yet.
        </p>
      )}
      {error && (
        <p role="alert" className="mt-3 text-sm text-rose-700">
          {error}
        </p>
      )}
      <div className="mt-5 flex justify-end gap-2">
        <button type="button" disabled={busy || !text.trim()} onClick={() => void send(true)} className="btn">
          Preview
        </button>
        <button type="button" disabled={busy || !text.trim()} onClick={() => void send(false)} className="btn btn-primary">
          Import rules
        </button>
      </div>
    </Dialog>
  );
}

/** The rules that watch what people type in a session. */
export function CommandRules({ canEdit }: { canEdit: boolean }) {
  const dialog = useActionDialog();
  const [rules, setRules] = useState<CommandPolicy[] | null>(null);
  const [error, setError] = useState('');
  const [open, setOpen] = useState<'add' | 'import' | null>(null);

  const load = async () => {
    try {
      setRules((await api.listCommandPolicies()).policies);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The rules could not be loaded');
    }
  };
  useEffect(() => void load(), []);

  const saved = () => {
    setOpen(null);
    void load();
  };

  const remove = async (rule: CommandPolicy) => {
    const sure = await dialog.confirm({
      title: 'Delete command rule',
      description: `"${rule.name}" stops applying at once, also in open sessions. The built-in rules stay on.`,
      confirmLabel: 'Delete rule',
      tone: 'danger',
    });
    if (!sure) return;
    setError('');
    try {
      await api.deleteCommandPolicy(rule.id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The rule could not be deleted');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-slate-600">10 built-in rules are always on, and raise an alert. Add your own to block a command.</p>
        <div className="flex items-center gap-2">
          <Menu
            iconOnly
            label="More for command rules"
            icon={<MoreHorizontal className="h-4 w-4" />}
            entries={[{ label: 'Export as JSON', href: '/api/v1/policies/commands/export?download=1' }, ...(canEdit ? [{ label: 'Import from JSON', onSelect: () => setOpen('import') }] : [])]}
          />
          {canEdit && (
            <button type="button" onClick={() => setOpen('add')} className="btn btn-primary">
              <Plus />
              Add rule
            </button>
          )}
        </div>
      </div>

      {error && (
        <p role="alert" className="text-sm text-rose-700">
          {error}
        </p>
      )}

      {rules && rules.length > 0 && (
        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
          <table className="stack-table w-full text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs text-slate-600">
              <tr>
                <th className="px-5 py-3 text-left">Rule</th>
                <th className="px-5 py-3 text-left">Pattern</th>
                <th className="px-5 py-3 text-left">Effect</th>
                <th className="px-5 py-3 text-left">Applies to</th>
                {canEdit && <th className="relative w-12 px-5 py-3">
                <span className="sr-only">Actions</span>
              </th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {rules.map((rule) => (
                <tr key={rule.id}>
                  <td className="px-5 py-3">
                    <div className="font-medium text-slate-900">{rule.name}</div>
                    <div className="text-xs text-slate-600">{rule.reason}</div>
                  </td>
                  <td className="px-5 py-3">
                    <code className="break-all font-mono text-xs text-slate-800">{rule.pattern}</code>
                  </td>
                  <td className="whitespace-nowrap px-5 py-3 text-xs text-slate-800">{rule.action === 'kill' ? 'Blocks and ends the session' : 'Raises an alert'}</td>
                  <td className="whitespace-nowrap px-5 py-3 text-xs text-slate-800">{COVERS[rule.max_eam_tier]}</td>
                  {canEdit && (
                    <td className="px-5 py-3 text-right">
                      <button type="button" aria-label={`Delete rule ${rule.name}`} onClick={() => void remove(rule)} className="btn btn-sm btn-warn">
                        Delete
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <section aria-labelledby="try-command" className="max-w-2xl">
        <h2 id="try-command" className="section-title mb-3">
          Try a command against the rules
        </h2>
        <TryCommand />
      </section>

      {open === 'add' && <AddRule onClose={() => setOpen(null)} onSaved={saved} />}
      {open === 'import' && <ImportRules onClose={() => setOpen(null)} onSaved={saved} />}
    </div>
  );
}
