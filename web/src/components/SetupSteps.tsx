import type { SetupProgress, User } from '../types';

interface SetupStepsProps {
  user: User;
  progress: SetupProgress;
  strictHostKey: boolean;
  /** People get their accounts from the identity provider, and not from an administrator. */
  peopleSignInElsewhere: boolean;
  onOpen: (tab: 'users' | 'vault' | 'targets') => void;
  onTurnOnMFA: () => void;
}

/** What an administrator has to do on a new server before anyone can use it. */
export function SetupSteps({ user, progress, strictHostKey, peopleSignInElsewhere, onOpen, onTurnOnMFA }: SetupStepsProps) {
  const steps = [
    ...(user.auth_provider === 'local' ? [{ done: Boolean(user.totp_enabled), text: 'Turn on MFA for your own account.', action: 'Turn on MFA', onAction: onTurnOnMFA }] : []),
    {
      done: progress.approver,
      text: peopleSignInElsewhere
        ? 'Ask someone in the group that approves requests to sign in once. Nobody can approve their own.'
        : 'Add the people who will ask for access, and someone who approves it. Nobody can approve their own request.',
      action: 'Open users',
      onAction: () => onOpen('users'),
    },
    { done: progress.credential, text: 'Add the password or key that Sliprail uses to sign in to your first server.', action: 'Open credentials', onAction: () => onOpen('vault') },
    { done: progress.target, text: 'Add that server as a target.', action: 'Open targets', onAction: () => onOpen('targets') },
    ...(strictHostKey
      ? [{ done: progress.host_key, text: 'Read the host key of the target and save it. Until then, nobody can connect.', action: 'Open targets', onAction: () => onOpen('targets') }]
      : []),
    { done: false, text: 'As someone who asks for access, request it. Once it is approved, connect. This list then goes away.', action: '', onAction: () => {} },
  ];
  const next = steps.findIndex((s) => !s.done);
  return (
    <section aria-labelledby="setup-heading" className="rounded-xl border border-slate-200 bg-white">
      <h2 id="setup-heading" className="section-title px-5 pt-4">
        Set up Sliprail
      </h2>
      <ol className="mt-2 divide-y divide-slate-100">
        {steps.map((s, i) => (
          <li key={s.text} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-3">
            <span className="flex w-20 shrink-0 items-center gap-2 text-xs text-slate-700">
              <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${s.done ? 'bg-emerald-600' : i === next ? 'bg-amber-500' : 'bg-slate-300'}`} />
              {s.done ? 'Done' : i === next ? 'Next' : 'To do'}
            </span>
            <span className={`min-w-0 flex-1 basis-60 text-sm ${s.done ? 'text-slate-500' : 'text-slate-900'}`}>{s.text}</span>
            {!s.done && s.action && (
              <button type="button" onClick={s.onAction} className={`btn btn-sm ${i === next ? 'btn-primary' : ''}`}>
                {s.action}
              </button>
            )}
          </li>
        ))}
      </ol>
    </section>
  );
}
