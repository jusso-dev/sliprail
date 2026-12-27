import type { ReactNode } from 'react';
import { X } from 'lucide-react';

/** The top of every dialog: what it is for, and a way out. */
export function DialogTitle({ children, id, onClose }: { children: ReactNode; id?: string; onClose: () => void }) {
  return (
    <div className="flex items-start justify-between gap-4">
      <h2 id={id} className="dialog-title min-w-0">
        {children}
      </h2>
      <button type="button" aria-label="Close" onClick={onClose} className="-mr-2 -mt-1 inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-lg text-slate-500 hover:bg-slate-100 hover:text-slate-900">
        <X className="h-4 w-4" />
      </button>
    </div>
  );
}
