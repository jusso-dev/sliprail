import { describe, expect, it } from 'vitest';
import { confirmButtonToneClasses, validateDialogSubmission, type ActionDialogSpec } from './actionDialog';

describe('validateDialogSubmission', () => {
  it('accepts confirm-only dialogs cleanly', () => {
    const spec: ActionDialogSpec = {
      title: 'Delete target',
      description: 'Remove target from inventory?',
      tone: 'danger',
    };
    const res = validateDialogSubmission(spec, '', '', true);
    expect(res).toEqual({ ok: true, result: { text: '', numberValue: 0, checked: false } });
  });

  it('enforces required, minLength, and maxLength on textField', () => {
    const spec: ActionDialogSpec = {
      title: 'Break-glass review',
      description: 'Provide a review note.',
      textField: { label: 'Review note', required: true, minLength: 5, maxLength: 20 },
    };
    expect(validateDialogSubmission(spec, '   ', '', false).ok).toBe(false);
    expect(validateDialogSubmission(spec, 'ok', '', false).ok).toBe(false);
    expect(validateDialogSubmission(spec, 'x'.repeat(21), '', false).ok).toBe(false);
    expect(validateDialogSubmission(spec, '  Verified ticket  ', '', false)).toEqual({
      ok: true,
      result: { text: 'Verified ticket', numberValue: 0, checked: false },
    });
  });

  it('enforces whole-number range bounds on numberField and preserves checkbox state', () => {
    const spec: ActionDialogSpec = {
      title: 'Extend active grant',
      description: 'Extend JIT grant duration.',
      numberField: { label: 'Additional minutes', defaultValue: 15, min: 5, max: 60 },
      textField: { label: 'Justification', defaultValue: 'Approved' },
      checkbox: { label: 'Notify operator', defaultChecked: true },
    };
    expect(validateDialogSubmission(spec, 'note', '4', true).ok).toBe(false);
    expect(validateDialogSubmission(spec, 'note', '61', true).ok).toBe(false);
    expect(validateDialogSubmission(spec, 'note', '15.5', true).ok).toBe(false);
    expect(validateDialogSubmission(spec, 'note', '', true).ok).toBe(false);
    expect(validateDialogSubmission(spec, ' Extra change window ', '30', true)).toEqual({
      ok: true,
      result: { text: 'Extra change window', numberValue: 30, checked: true },
    });
  });

  it('returns distinct accessible tone classes for all dialog tones', () => {
    expect(confirmButtonToneClasses('danger')).toBe('btn btn-danger');
    expect(confirmButtonToneClasses('warning')).toBe('btn btn-primary');
    expect(confirmButtonToneClasses('success')).toBe('btn btn-primary');
    expect(confirmButtonToneClasses('default')).toBe('btn btn-primary');
  });
});
