import { useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { ChevronDown } from 'lucide-react';

export interface MenuEntry {
  label: string;
  /** A second line, for people who do not know the format or the effect. */
  note?: string;
  href?: string;
  onSelect?: () => void;
  danger?: boolean;
  disabled?: boolean;
}

interface MenuProps {
  /** What the button says, or its name if it only shows an icon. */
  label: string;
  icon?: ReactNode;
  iconOnly?: boolean;
  entries: MenuEntry[];
}

/** A button that opens a short list of actions. Arrow keys move, and Escape closes it. */
export function Menu({ label, icon, iconOnly = false, entries }: MenuProps) {
  const [open, setOpen] = useState(false);
  const [above, setAbove] = useState(false);
  const boxRef = useRef<HTMLDivElement | null>(null);
  const buttonRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!open) return;
    boxRef.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus();
    const onPointerDown = (e: PointerEvent) => {
      if (!boxRef.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('pointerdown', onPointerDown);
    return () => document.removeEventListener('pointerdown', onPointerDown);
  }, [open]);

  const onKeyDown = (e: KeyboardEvent) => {
    if (!open) return;
    if (e.key === 'Escape') {
      e.stopPropagation();
      setOpen(false);
      buttonRef.current?.focus();
    } else if (e.key === 'Tab') {
      setOpen(false);
    } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const items = [...(boxRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])];
      const at = items.indexOf(document.activeElement as HTMLElement);
      items[(at + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length]?.focus();
    }
  };

  const toggle = () => {
    // Near the end of the page there is no room under the button.
    const below = window.innerHeight - (buttonRef.current?.getBoundingClientRect().bottom ?? 0);
    setAbove(below < entries.length * 48 + 24);
    setOpen((v) => !v);
  };

  const look = 'flex w-full cursor-pointer flex-col px-3.5 py-2 text-left text-sm hover:bg-slate-100 focus-visible:bg-slate-100 disabled:opacity-50';
  return (
    <div ref={boxRef} className="relative inline-flex" onKeyDown={onKeyDown}>
      <button
        ref={buttonRef}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={iconOnly ? label : undefined}
        title={iconOnly ? label : undefined}
        onClick={toggle}
        className={iconOnly ? 'inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-lg text-slate-600 hover:bg-slate-100 hover:text-slate-900' : 'btn'}
      >
        {icon}
        {!iconOnly && label}
        {!iconOnly && <ChevronDown className="text-slate-500" />}
      </button>
      {open && (
        <div role="menu" aria-label={label} className={`absolute right-0 z-20 w-60 overflow-hidden rounded-xl bg-white py-1.5 text-left whitespace-normal shadow-lg max-sm:left-0 max-sm:right-auto ${above ? 'bottom-full mb-1' : 'top-full mt-1'}`}>
          {entries.map((entry) => {
            const text = (
              <>
                <span className={entry.danger ? 'text-rose-700' : 'text-slate-900'}>{entry.label}</span>
                {entry.note && <span className="text-xs text-slate-500">{entry.note}</span>}
              </>
            );
            return entry.href ? (
              <a key={entry.label} role="menuitem" href={entry.href} onClick={() => setOpen(false)} className={look}>
                {text}
              </a>
            ) : (
              <button
                key={entry.label}
                type="button"
                role="menuitem"
                disabled={entry.disabled}
                onClick={() => {
                  setOpen(false);
                  entry.onSelect?.();
                }}
                className={look}
              >
                {text}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
