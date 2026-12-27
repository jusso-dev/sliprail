export type DialogTone = 'default' | 'danger' | 'warning' | 'success';

export interface DialogTextField {
  label: string;
  defaultValue?: string;
  placeholder?: string;
  required?: boolean;
  minLength?: number;
  maxLength?: number;
}

export interface DialogNumberField {
  label: string;
  defaultValue: number;
  min: number;
  max: number;
  step?: number;
}

export interface DialogCheckboxField {
  label: string;
  defaultChecked?: boolean;
}

export interface ActionDialogSpec {
  title: string;
  description: string;
  /** Facts to check before deciding, shown as a short list. */
  details?: { label: string; value: string }[];
  tone?: DialogTone;
  confirmLabel?: string;
  cancelLabel?: string;
  textField?: DialogTextField;
  numberField?: DialogNumberField;
  checkbox?: DialogCheckboxField;
}

export interface ActionDialogResult {
  text: string;
  numberValue: number;
  checked: boolean;
}

export type DialogValidationResult =
  | { ok: true; result: ActionDialogResult }
  | { ok: false; error: string };

export function validateDialogSubmission(
  spec: ActionDialogSpec,
  rawText: string,
  rawNumber: string,
  checked: boolean
): DialogValidationResult {
  let numberValue = spec.numberField?.defaultValue ?? 0;
  if (spec.numberField) {
    const trimmed = rawNumber.trim();
    const parsed = Number(trimmed);
    if (trimmed === '' || !Number.isFinite(parsed) || !Number.isInteger(parsed)) {
      return {
        ok: false,
        error: `${spec.numberField.label} must be a whole number between ${spec.numberField.min} and ${spec.numberField.max}.`,
      };
    }
    if (parsed < spec.numberField.min || parsed > spec.numberField.max) {
      return {
        ok: false,
        error: `${spec.numberField.label} must be between ${spec.numberField.min} and ${spec.numberField.max}.`,
      };
    }
    numberValue = parsed;
  }

  let text = rawText;
  if (spec.textField) {
    text = rawText.trim();
    if (spec.textField.required && text.length === 0) {
      return { ok: false, error: `${spec.textField.label} is required.` };
    }
    if (spec.textField.minLength !== undefined && text.length > 0 && text.length < spec.textField.minLength) {
      return {
        ok: false,
        error: `${spec.textField.label} must be at least ${spec.textField.minLength} characters.`,
      };
    }
    if (spec.textField.maxLength !== undefined && text.length > spec.textField.maxLength) {
      return {
        ok: false,
        error: `${spec.textField.label} cannot exceed ${spec.textField.maxLength} characters.`,
      };
    }
  }

  return {
    ok: true,
    result: {
      text,
      numberValue,
      checked: spec.checkbox ? checked : false,
    },
  };
}

/** Red is for what cannot be undone. Every other answer looks like any other main button. */
export function confirmButtonToneClasses(tone: DialogTone = 'default'): string {
  return tone === 'danger' ? 'btn btn-danger' : 'btn btn-primary';
}
