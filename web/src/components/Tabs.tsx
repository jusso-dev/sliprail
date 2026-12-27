import type { KeyboardEvent } from 'react';

interface Choice<T extends string> {
  id: T;
  label: string;
  /** Shown only when it is above zero. */
  count?: number;
}

interface TabsProps<T extends string> {
  /** What the choices are about, for people who cannot see them. */
  label: string;
  tabs: Choice<T>[];
  value: T;
  onChange: (id: T) => void;
}

/** The parts of one page. The arrow keys, Home, and End move between them, as people who use a screen reader expect. */
export function Tabs<T extends string>({ label, tabs, value, onChange }: TabsProps<T>) {
  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const at = tabs.findIndex((t) => t.id === value);
    const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    e.stopPropagation(); // the arrow keys also move a recording
    const next = (to + tabs.length) % tabs.length;
    onChange(tabs[next].id);
    e.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]')[next]?.focus();
  };
  return (
    <div role="tablist" aria-label={label} onKeyDown={onKeyDown} className="flex gap-6 overflow-x-auto border-b border-slate-200 [scrollbar-width:none]">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          aria-selected={t.id === value}
          tabIndex={t.id === value ? 0 : -1}
          onClick={() => onChange(t.id)}
          className={`-mb-px h-10 shrink-0 cursor-pointer whitespace-nowrap border-b-2 text-sm font-medium focus-visible:-outline-offset-2 ${
            t.id === value ? 'border-teal-800 text-slate-900' : 'border-transparent text-slate-600 hover:text-slate-900'
          }`}
        >
          {t.label}
          {t.count ? <span className="ml-1.5 text-slate-500 tabular-nums">{t.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

/** A short list of filters, of which one applies. */
export function Segments<T extends string>({ label, tabs, value, onChange }: TabsProps<T>) {
  return (
    <div role="group" aria-label={label} className="flex w-fit max-w-full overflow-x-auto rounded-lg bg-slate-100 p-0.5 [scrollbar-width:none]">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          aria-pressed={t.id === value}
          onClick={() => onChange(t.id)}
          className={`h-7 shrink-0 cursor-pointer whitespace-nowrap rounded-md px-2.5 text-xs font-medium ${
            t.id === value ? 'bg-white text-slate-900 ring-1 ring-slate-300' : 'text-slate-600 hover:text-slate-900'
          }`}
        >
          {t.label}
          {t.count ? <span className="ml-1.5 text-slate-500 tabular-nums">{t.count}</span> : null}
        </button>
      ))}
    </div>
  );
}
