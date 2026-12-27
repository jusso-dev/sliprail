import { useId, type ReactNode } from 'react';
import { useModalDialog } from '../lib/modalA11y';
import { DialogTitle } from './DialogTitle';

/** A window over the page. Escape, the cross, and a click beside it close it. */
export function Dialog({ title, onClose, wide = false, children }: { title: string; onClose: () => void; wide?: boolean; children: ReactNode }) {
  const id = useId();
  const ref = useModalDialog(true, onClose);
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-slate-950/60 p-4"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div ref={ref} role="dialog" aria-modal="true" aria-labelledby={id} className={`my-auto w-full ${wide ? 'max-w-2xl' : 'max-w-lg'} rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl`}>
        <DialogTitle id={id} onClose={onClose}>
          {title}
        </DialogTitle>
        <div className="mt-4">{children}</div>
      </div>
    </div>
  );
}
