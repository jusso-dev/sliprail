import { useModalDialog } from '../lib/modalA11y';

interface IdleWarningProps {
  secondsLeft: number;
  liveSessionOpen: boolean;
  onStay: () => void;
  onSignOut: () => void;
}

export function IdleWarning({ secondsLeft, liveSessionOpen, onStay, onSignOut }: IdleWarningProps) {
  const dialogRef = useModalDialog(true, onStay);
  return (
    <div className="fixed inset-0 z-[60] flex items-center justify-center bg-slate-950/60 p-4">
      <div
        ref={dialogRef}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="idle-warning-title"
        aria-describedby="idle-warning-text"
        className="w-full max-w-sm rounded-2xl bg-white p-6 shadow-xl"
      >
        <h2 id="idle-warning-title" className="dialog-title">
          Are you still there?
        </h2>
        <p id="idle-warning-text" className="mt-2 text-sm text-slate-600">
          You will be signed out because there has been no activity.
          {liveSessionOpen && ' Your live session will end too.'}
        </p>
        <p className="mt-3 text-2xl font-bold tabular-nums text-slate-900" role="timer">
          {secondsLeft} {secondsLeft === 1 ? 'second' : 'seconds'}
        </p>
        <div className="mt-5 flex justify-end gap-2">
          <button type="button" onClick={onSignOut} className="btn">
            Sign out
          </button>
          <button type="button" onClick={onStay} className="btn btn-primary">
            Stay signed in
          </button>
        </div>
      </div>
    </div>
  );
}
