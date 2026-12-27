import type { ReactNode } from 'react';

/** A row of key numbers in one frame, divided by fine lines. */
export function Figures({ children }: { children: ReactNode }) {
  return <dl className="grid gap-px overflow-hidden rounded-xl border border-slate-200 bg-slate-200 sm:grid-cols-2 xl:grid-cols-4">{children}</dl>;
}

/** One number, and what puts it into proportion. */
export function Figure({ label, value, note, bad = false }: { label: string; value: ReactNode; note: ReactNode; bad?: boolean }) {
  return (
    <div className="bg-white px-5 py-4">
      <dt className="text-xs text-slate-600">{label}</dt>
      <dd className={`mt-1.5 text-2xl font-medium tabular-nums tracking-[-0.02em] ${bad ? 'text-rose-700' : 'text-slate-900'}`}>{value}</dd>
      <dd className="mt-0.5 text-xs text-slate-500">{note}</dd>
    </div>
  );
}
