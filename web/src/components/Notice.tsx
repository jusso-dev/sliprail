import type { ReactNode } from 'react';
import { Search } from 'lucide-react';
import { UNREACHABLE } from '../lib/api';

interface NoticeProps {
  /** good: something worked. warn: look at this soon. bad: it failed, or something is wrong. */
  tone: 'good' | 'warn' | 'bad';
  onDismiss?: () => void;
  children: ReactNode;
}

const looks = {
  good: 'border-slate-200 bg-white text-slate-900',
  warn: 'border-amber-200 bg-amber-50 text-amber-900',
  bad: 'border-rose-200 bg-rose-50 text-rose-800',
};

/** One message at the top of a page. */
export function Notice({ tone, onDismiss, children }: NoticeProps) {
  if (children === UNREACHABLE) return null; // the console says so above the page already
  return (
    <div role={tone === 'bad' ? 'alert' : 'status'} className={`flex items-start justify-between gap-6 rounded-xl border px-5 py-3 text-sm ${looks[tone]}`}>
      <div className="flex min-w-0 items-baseline gap-2.5">
        {tone === 'good' && <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-emerald-600" />}
        <div className="min-w-0">{children}</div>
      </div>
      {onDismiss && (
        <button type="button" onClick={onDismiss} className="shrink-0 cursor-pointer text-xs font-medium leading-[1.3125rem] opacity-80 hover:opacity-100">
          Dismiss
        </button>
      )}
    </div>
  );
}

/** The search box above a list. */
export function SearchField({ label, value, onChange, placeholder }: { label: string; value: string; onChange: (next: string) => void; placeholder: string }) {
  return (
    <div className="relative min-w-44 flex-1">
      <Search aria-hidden="true" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
      <input type="search" aria-label={label} value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} className="field w-full pl-9" />
    </div>
  );
}
