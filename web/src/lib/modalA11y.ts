import { useEffect, useRef, type RefObject } from 'react';

export const FOCUSABLE_DIALOG_SELECTOR =
  'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])';

/**
 * Computes the next focusable element index when trapping Tab / Shift+Tab inside a modal dialog.
 * Returns null when native browser Tab navigation should proceed unmodified.
 */
export function computeFocusTrapTargetIndex(
  totalFocusable: number,
  currentIndex: number,
  shiftKey: boolean
): number | null {
  if (totalFocusable <= 0) {
    return null;
  }
  if (shiftKey) {
    if (currentIndex <= 0 || currentIndex >= totalFocusable) {
      return totalFocusable - 1;
    }
    return null;
  }
  if (currentIndex < 0 || currentIndex >= totalFocusable - 1) {
    return 0;
  }
  return null;
}

/**
 * Provides WCAG 2.1 AA keyboard accessibility for modal dialogs:
 * - Captures the previously focused element on open and restores focus on close
 * - Moves initial focus inside the dialog if not already focused within it
 * - Dismisses the dialog on Escape (respecting higher-priority capture handlers via defaultPrevented)
 * - Traps Tab / Shift+Tab cycling within the dialog's focusable controls
 */
export function useModalDialog(isOpen: boolean, onClose: () => void): RefObject<HTMLDivElement | null> {
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    if (!isOpen) return;

    const prevFocus =
      typeof document !== 'undefined' && document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;

    const rafId = window.requestAnimationFrame(() => {
      const el = dialogRef.current;
      if (!el) return;
      if (document.activeElement && el.contains(document.activeElement)) return;
      const first = el.querySelector<HTMLElement>(FOCUSABLE_DIALOG_SELECTOR);
      first?.focus();
    });

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      if (e.key === 'Escape') {
        e.preventDefault();
        closeRef.current();
        return;
      }
      if (e.key === 'Tab' && dialogRef.current) {
        const focusable = Array.from(dialogRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_DIALOG_SELECTOR));
        const activeIdx = focusable.findIndex((node) => node === document.activeElement);
        const nextIdx = computeFocusTrapTargetIndex(focusable.length, activeIdx, e.shiftKey);
        if (nextIdx !== null) {
          e.preventDefault();
          focusable[nextIdx]?.focus();
        }
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener('keydown', onKeyDown);
      if (prevFocus && prevFocus.isConnected && typeof prevFocus.focus === 'function') {
        window.requestAnimationFrame(() => {
          if (prevFocus.isConnected) {
            prevFocus.focus();
          }
        });
      }
    };
  }, [isOpen]);

  return dialogRef;
}
