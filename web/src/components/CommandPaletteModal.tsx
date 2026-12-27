import { Fragment, useEffect, useRef, useState } from 'react';
import { Search } from 'lucide-react';
import { useModalDialog } from '../lib/modalA11y';
import { filterPaletteItems, type PaletteAction, type PaletteItem } from '../lib/palette';

interface CommandPaletteModalProps {
  items: PaletteItem[];
  onExecute: (action: PaletteAction) => void;
  onClose: () => void;
}

export function CommandPaletteModal({ items, onExecute, onClose }: CommandPaletteModalProps) {
  const [query, setQuery] = useState('');
  const [selectedIdx, setSelectedIdx] = useState(0);
  const dialogRef = useModalDialog(true, onClose);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const optionRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const filtered = filterPaletteItems(items, query, 12);
  const safeIdx = filtered.length > 0 ? Math.min(selectedIdx, filtered.length - 1) : 0;
  const activeOptionId = filtered[safeIdx] ? `palette-option-${filtered[safeIdx].id}` : undefined;

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  useEffect(() => {
    const activeEl = optionRefs.current[safeIdx];
    if (activeEl && typeof activeEl.scrollIntoView === 'function') {
      activeEl.scrollIntoView({ block: 'nearest' });
    }
  }, [safeIdx, query]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (filtered.length > 0) setSelectedIdx((i) => (i + 1) % filtered.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (filtered.length > 0) setSelectedIdx((i) => (i - 1 + filtered.length) % filtered.length);
    } else if (e.key === 'Home') {
      e.preventDefault();
      setSelectedIdx(0);
    } else if (e.key === 'End') {
      e.preventDefault();
      if (filtered.length > 0) setSelectedIdx(filtered.length - 1);
    } else if (e.key === 'Enter' && filtered[safeIdx]) {
      e.preventDefault();
      onExecute(filtered[safeIdx].action);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-slate-950/60 p-4 pt-20"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div ref={dialogRef} role="dialog" aria-modal="true" aria-label="Search" className="w-full max-w-xl overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl">
        <div className="flex items-center gap-2.5 border-b border-slate-200 px-4">
          <Search aria-hidden="true" className="h-4 w-4 shrink-0 text-slate-500" />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-expanded="true"
            aria-controls="command-palette-listbox"
            aria-activedescendant={activeOptionId}
            aria-label="Search pages, targets, and your access"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIdx(0);
            }}
            onKeyDown={handleKeyDown}
            placeholder="Search pages, targets, and your access"
            className="h-12 w-full text-sm text-slate-900 outline-none focus-visible:outline-none"
          />
        </div>

        <div id="command-palette-listbox" className="max-h-96 overflow-y-auto py-1.5" role="listbox" aria-label="Results">
          {filtered.length === 0 && <p className="px-4 py-6 text-sm text-slate-600">Nothing matches.</p>}
          {filtered.map((item, idx) => {
            const active = idx === safeIdx;
            return (
              <Fragment key={item.id}>
                {item.group !== filtered[idx - 1]?.group && (
                  <div role="presentation" className="px-4 pb-1 pt-2.5 text-xs text-slate-500">
                    {item.group}
                  </div>
                )}
                <button
                  id={`palette-option-${item.id}`}
                  ref={(el) => {
                    optionRefs.current[idx] = el;
                  }}
                  type="button"
                  role="option"
                  aria-selected={active}
                  onMouseEnter={() => setSelectedIdx(idx)}
                  onClick={() => onExecute(item.action)}
                  className={`flex w-full cursor-pointer items-baseline gap-3 px-4 py-2 text-left ${active ? 'bg-teal-50' : ''}`}
                >
                  <span className="shrink-0 text-sm text-slate-900">{item.title}</span>
                  <span className="min-w-0 flex-1 truncate text-right text-xs text-slate-600">{item.subtitle}</span>
                </button>
              </Fragment>
            );
          })}
        </div>
      </div>
    </div>
  );
}
