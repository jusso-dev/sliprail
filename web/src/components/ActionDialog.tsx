import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { DialogTitle } from './DialogTitle';
import {
  confirmButtonToneClasses,
  validateDialogSubmission,
  type ActionDialogResult,
  type ActionDialogSpec,
  type DialogTone,
} from '../lib/actionDialog';
import { computeFocusTrapTargetIndex, FOCUSABLE_DIALOG_SELECTOR } from '../lib/modalA11y';

interface ConfirmOptions {
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  tone?: DialogTone;
}

interface PromptOptions {
  title: string;
  description: string;
  details?: { label: string; value: string }[];
  label: string;
  defaultValue?: string;
  placeholder?: string;
  required?: boolean;
  minLength?: number;
  maxLength?: number;
  confirmLabel?: string;
  cancelLabel?: string;
  tone?: DialogTone;
}

interface ActionDialogContextValue {
  openDialog: (spec: ActionDialogSpec) => Promise<ActionDialogResult | null>;
  confirm: (opts: ConfirmOptions) => Promise<boolean>;
  prompt: (opts: PromptOptions) => Promise<string | null>;
}

const ActionDialogContext = createContext<ActionDialogContextValue | null>(null);

interface ActiveDialogState {
  spec: ActionDialogSpec;
  resolve: (result: ActionDialogResult | null) => void;
}

export function ActionDialogProvider({ children }: { children: ReactNode }) {
  const [active, setActive] = useState<ActiveDialogState | null>(null);
  const [textValue, setTextValue] = useState('');
  const [numberValue, setNumberValue] = useState('');
  const [checked, setChecked] = useState(false);
  const [validationError, setValidationError] = useState('');
  const activeRef = useRef<ActiveDialogState | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  const settle = useCallback((result: ActionDialogResult | null) => {
    const current = activeRef.current;
    const prevFocus = previousFocusRef.current;
    activeRef.current = null;
    previousFocusRef.current = null;
    setActive(null);
    setValidationError('');
    if (current) {
      current.resolve(result);
    }
    if (prevFocus && prevFocus.isConnected && typeof prevFocus.focus === 'function') {
      window.requestAnimationFrame(() => {
        if (prevFocus.isConnected) {
          prevFocus.focus();
        }
      });
    }
  }, []);

  useEffect(() => {
    return () => {
      if (activeRef.current) {
        activeRef.current.resolve(null);
        activeRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (!active) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopImmediatePropagation();
        settle(null);
        return;
      }
      if (e.key === 'Tab' && dialogRef.current) {
        // Stop propagation so lower-layer modal focus traps never steal Tab focus from this top-layer dialog.
        e.stopImmediatePropagation();
        const focusable = Array.from(dialogRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_DIALOG_SELECTOR));
        const activeIdx = focusable.findIndex((node) => node === document.activeElement);
        const nextIdx = computeFocusTrapTargetIndex(focusable.length, activeIdx, e.shiftKey);
        if (nextIdx !== null) {
          e.preventDefault();
          focusable[nextIdx]?.focus();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown, { capture: true });
    return () => window.removeEventListener('keydown', onKeyDown, { capture: true });
  }, [active, settle]);

  const openDialog = useCallback((spec: ActionDialogSpec): Promise<ActionDialogResult | null> => {
    if (activeRef.current) {
      activeRef.current.resolve(null);
      activeRef.current = null;
    } else if (typeof document !== 'undefined' && document.activeElement instanceof HTMLElement) {
      previousFocusRef.current = document.activeElement;
    }
    setTextValue(spec.textField?.defaultValue ?? '');
    setNumberValue(spec.numberField ? String(spec.numberField.defaultValue) : '');
    setChecked(spec.checkbox?.defaultChecked ?? false);
    setValidationError('');

    return new Promise<ActionDialogResult | null>((resolve) => {
      const next: ActiveDialogState = { spec, resolve };
      activeRef.current = next;
      setActive(next);
    });
  }, []);

  const confirm = useCallback(
    async (opts: ConfirmOptions): Promise<boolean> => {
      const res = await openDialog({
        title: opts.title,
        description: opts.description,
        confirmLabel: opts.confirmLabel ?? 'Confirm',
        cancelLabel: opts.cancelLabel ?? 'Cancel',
        tone: opts.tone ?? 'default',
      });
      return res !== null;
    },
    [openDialog]
  );

  const prompt = useCallback(
    async (opts: PromptOptions): Promise<string | null> => {
      const res = await openDialog({
        title: opts.title,
        description: opts.description,
        details: opts.details,
        confirmLabel: opts.confirmLabel ?? 'Submit',
        cancelLabel: opts.cancelLabel ?? 'Cancel',
        tone: opts.tone ?? 'default',
        textField: {
          label: opts.label,
          defaultValue: opts.defaultValue,
          placeholder: opts.placeholder,
          required: opts.required,
          minLength: opts.minLength,
          maxLength: opts.maxLength,
        },
      });
      return res === null ? null : res.text;
    },
    [openDialog]
  );

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!active) return;
    const checkedResult = validateDialogSubmission(active.spec, textValue, numberValue, checked);
    if (!checkedResult.ok) {
      setValidationError(checkedResult.error);
      return;
    }
    settle(checkedResult.result);
  };

  return (
    <ActionDialogContext.Provider value={{ openDialog, confirm, prompt }}>
      {children}
      {active && (
        <div
          className="fixed inset-0 bg-slate-950/65 flex items-center justify-center p-4 z-[60]"
          onClick={() => settle(null)}
        >
          <div
            ref={dialogRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="sliprail-action-dialog-title"
            className="bg-white rounded-2xl max-w-lg w-full p-6 shadow-2xl border border-slate-200 space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div>
              <DialogTitle id="sliprail-action-dialog-title" onClose={() => settle(null)}>
                {active.spec.title}
              </DialogTitle>
              <p className="mt-1.5 text-sm text-slate-600 whitespace-pre-line">{active.spec.description}</p>
            </div>

            {active.spec.details && active.spec.details.length > 0 && (
              <dl className="divide-y divide-slate-100 border-y border-slate-200 text-sm">
                {active.spec.details.map((d) => (
                  <div key={d.label} className="flex gap-3 py-2">
                    <dt className="w-24 shrink-0 text-slate-600">{d.label}</dt>
                    <dd className="min-w-0 text-slate-900 break-words">{d.value}</dd>
                  </div>
                ))}
              </dl>
            )}
            <form onSubmit={handleSubmit} className="space-y-4">
              {active.spec.numberField && (
                <div>
                  <label htmlFor="sliprail-dialog-number" className="field-label">
                    {active.spec.numberField.label}
                  </label>
                  <input
                    id="sliprail-dialog-number"
                    type="number"
                    autoFocus={!active.spec.textField}
                    min={active.spec.numberField.min}
                    max={active.spec.numberField.max}
                    step={active.spec.numberField.step ?? 1}
                    value={numberValue}
                    onChange={(e) => {
                      setNumberValue(e.target.value);
                      if (validationError) setValidationError('');
                    }}
                    className="field w-full"
                  />
                </div>
              )}

              {active.spec.textField && (
                <div>
                  <label htmlFor="sliprail-dialog-text" className="field-label">
                    {active.spec.textField.label}
                  </label>
                  <input
                    id="sliprail-dialog-text"
                    type="text"
                    autoFocus
                    maxLength={active.spec.textField.maxLength ?? 500}
                    placeholder={active.spec.textField.placeholder}
                    value={textValue}
                    onChange={(e) => {
                      setTextValue(e.target.value);
                      if (validationError) setValidationError('');
                    }}
                    className="field w-full"
                  />
                </div>
              )}

              {active.spec.checkbox && (
                <label className="flex items-start gap-2 text-sm text-slate-700 cursor-pointer pt-1">
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={(e) => setChecked(e.target.checked)}
                    className="mt-0.5 rounded border-slate-300"
                  />
                  <span>{active.spec.checkbox.label}</span>
                </label>
              )}

              {validationError && (
                <p role="alert" className="text-sm text-rose-700">
                  {validationError}
                </p>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => settle(null)}
                  className="btn"
                >
                  {active.spec.cancelLabel ?? 'Cancel'}
                </button>
                <button
                  type="submit"
                  autoFocus={!active.spec.textField && !active.spec.numberField}
                  className={confirmButtonToneClasses(active.spec.tone)}
                >
                  {active.spec.confirmLabel ?? 'Confirm'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </ActionDialogContext.Provider>
  );
}

export function useActionDialog(): ActionDialogContextValue {
  const ctx = useContext(ActionDialogContext);
  if (!ctx) {
    throw new Error('useActionDialog must be used inside ActionDialogProvider');
  }
  return ctx;
}
