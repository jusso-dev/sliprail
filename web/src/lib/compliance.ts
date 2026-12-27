import type { CompliancePack, ControlAssessment, PostureCheck } from '../types';

export type ControlFilterMode = 'all' | 'actionable' | 'met';

export const CONTROL_STATUS_LABELS: Record<ControlAssessment['status'], string> = {
  met: 'Met',
  partial: 'Partly met',
  attention: 'Not met',
  external: 'Evidence elsewhere',
};

/** Separates controls Sliprail assesses from requirements it cannot observe. */
export function splitByCoverage(controls: ControlAssessment[]): {
  assessed: ControlAssessment[];
  external: ControlAssessment[];
} {
  return {
    assessed: controls.filter((c) => c.status !== 'external'),
    external: controls.filter((c) => c.status === 'external'),
  };
}

function isActionable(control: ControlAssessment): boolean {
  return control.status === 'partial' || control.status === 'attention';
}

/**
 * Filters controls by status.
 */
export function filterControls(
  controls: ControlAssessment[],
  mode: ControlFilterMode,
): ControlAssessment[] {
  if (mode === 'all') return controls;
  if (mode === 'met') return controls.filter((c) => c.status === 'met');
  return controls.filter(isActionable);
}

/** Puts the checks that somebody must act on first. */
export function sortChecks(checks: PostureCheck[]): PostureCheck[] {
  const order = { fail: 0, warn: 1, pass: 2 };
  return [...checks].sort((a, b) => order[a.status] - order[b.status]);
}

/**
 * Counts the controls that Sliprail can assess and that are not fully met.
 */
export function countActionableControls(pack: CompliancePack): number {
  const all = [...(pack.requirements ?? []), ...(pack.related_controls ?? [])];
  return all.filter(isActionable).length;
}

/** The names that the report can be made under. An empty choice is the one in the server's settings. */
export const FRAMEWORKS = [
  { id: 'essential-eight', name: 'Essential Eight' },
  { id: 'asd-essentials', name: 'ASD Essentials' },
] as const;

export type FrameworkChoice = '' | (typeof FRAMEWORKS)[number]['id'];

/** What to ask the server for: the period and the framework. */
export function complianceQuery(days: number, framework: FrameworkChoice): string {
  return `days=${days}${framework && `&framework=${framework}`}`;
}

/** The command that saves the report from a script. */
export function buildComplianceCLICommand(days: number, framework: Exclude<FrameworkChoice, ''>): string {
  return `sliprail cli compliance --days ${days} --framework ${framework} --format html --out sliprail-${framework}-${days}d.html`;
}
