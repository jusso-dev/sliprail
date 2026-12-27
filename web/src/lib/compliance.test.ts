import { describe, expect, it } from 'vitest';
import type { CompliancePack, ControlAssessment, PostureCheck } from '../types';
import {
  buildComplianceCLICommand,
  complianceQuery,
  countActionableControls,
  filterControls,
  sortChecks,
  splitByCoverage,
} from './compliance';

const sampleControls: ControlAssessment[] = [
  {
    control_id: 'ISM-1507',
    framework: 'Essential Eight',
    maturity_level: 'ML1',
    title: 'Validate privileged access requests',
    status: 'met',
    evidence: 'Self-approval blocked',
  },
  {
    control_id: 'ISM-1649',
    framework: 'Essential Eight',
    maturity_level: 'ML3',
    title: 'JIT administration and session recording',
    status: 'partial',
    evidence: '1 unreviewed break-glass grant',
  },
  {
    control_id: 'ISM-1173',
    framework: 'Australian ISM',
    title: 'Federated identity and phishing-resistant MFA',
    status: 'attention',
    evidence: 'Demo auth active',
  },
];

const sampleChecks: PostureCheck[] = [
  { id: 'pam.separation_of_duties', status: 'pass', summary: 'Self-approval blocked' },
  { id: 'audit.hmac_key', status: 'warn', summary: 'No HMAC key' },
  { id: 'audit.hash_chain', status: 'fail', summary: 'Tampered ledger' },
];

describe('compliance helpers', () => {
  it('filters Essential Eight and ISM controls by status mode', () => {
    expect(filterControls(sampleControls, 'all')).toHaveLength(3);
    expect(filterControls(sampleControls, 'met').map((c) => c.control_id)).toEqual(['ISM-1507']);
    expect(filterControls(sampleControls, 'actionable').map((c) => c.control_id)).toEqual([
      'ISM-1649',
      'ISM-1173',
    ]);
  });

  it('keeps requirements outside Sliprail apart from gaps to fix', () => {
    const external: ControlAssessment = {
      control_id: 'ISM-1175',
      framework: 'Essential Eight',
      maturity_level: 'ML1',
      title: 'Block privileged accounts from the internet',
      status: 'external',
      evidence: 'Show the proxy rules',
    };
    const all = [...sampleControls, external];
    expect(splitByCoverage(all).external).toEqual([external]);
    expect(splitByCoverage(all).assessed).toHaveLength(3);
    expect(filterControls(all, 'actionable')).not.toContain(external);
    expect(countActionableControls({ requirements: all, related_controls: [] } as unknown as CompliancePack)).toBe(2);
  });

  it('filters live posture checks by issues vs passing', () => {
    expect(sortChecks(sampleChecks).map((c) => c.status)).toEqual(['fail', 'warn', 'pass']);
  });

  it('counts what needs work in both lists', () => {
    const mockPack = {
      requirements: sampleControls.slice(0, 2),
      related_controls: sampleControls.slice(2),
    } as CompliancePack;
    expect(countActionableControls(mockPack)).toBe(2);
  });

  it('asks for the chosen framework, and for the one in the settings if none is chosen', () => {
    expect(complianceQuery(30, '')).toBe('days=30');
    expect(complianceQuery(90, 'asd-essentials')).toBe('days=90&framework=asd-essentials');
    expect(buildComplianceCLICommand(30, 'asd-essentials')).toBe(
      'sliprail cli compliance --days 30 --framework asd-essentials --format html --out sliprail-asd-essentials-30d.html',
    );
  });
});
