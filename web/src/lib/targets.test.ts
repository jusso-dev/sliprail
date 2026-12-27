import { describe, expect, it } from 'vitest';
import type { Target } from '../types';
import { collectTargetTags, filterTargets } from './targets';

const sampleTargets: Target[] = [
  {
    id: 't1',
    name: 'syd-prod-bastion-01',
    protocol: 'ssh',
    hostname: '10.20.0.10',
    port: 22,
    environment: 'production',
    eam_tier: 0,
    network_path: 'blaktail',
    blaktail_node: 'bastion-syd.acme.blaktail',
    max_duration_minutes: 30,
    require_approval: true,
    approvals_required: 1,
    allow_break_glass: true,
    require_ticket: true,
    tags: ['sydney', 'core'],
    enabled: true,
    created_at: '',
    updated_at: '',
  },
  {
    id: 't2',
    name: 'win-syd-dc01',
    protocol: 'rdp',
    hostname: '10.20.0.5',
    port: 3389,
    environment: 'production',
    eam_tier: 0,
    network_path: 'direct',
    max_duration_minutes: 30,
    require_approval: true,
    approvals_required: 2,
    allow_break_glass: true,
    require_ticket: true,
    tags: ['sydney', 'identity'],
    enabled: false,
    created_at: '',
    updated_at: '',
  },
  {
    id: 't3',
    name: 'mel-stg-app-02',
    protocol: 'ssh',
    hostname: '10.30.1.22',
    port: 22,
    environment: 'staging',
    eam_tier: 2,
    network_path: 'direct',
    description: 'Melbourne staging API worker',
    max_duration_minutes: 60,
    require_approval: false,
    approvals_required: 1,
    allow_break_glass: false,
    require_ticket: false,
    tags: ['melbourne'],
    enabled: true,
    created_at: '',
    updated_at: '',
  },
];

describe('filterTargets', () => {
  it('filters by protocol, EAM tier, environment, and free-text query', () => {
    expect(filterTargets(sampleTargets, { query: '', protocol: 'all', environment: 'all', tier: 'all' })).toHaveLength(3);
    expect(filterTargets(sampleTargets, { query: '', protocol: 'ssh', environment: 'all', tier: '0' }).map((t) => t.id)).toEqual(['t1']);
    expect(filterTargets(sampleTargets, { query: 'blaktail', protocol: 'all', environment: 'all', tier: 'all' }).map((t) => t.id)).toEqual(['t1']);
    expect(filterTargets(sampleTargets, { query: 'melbourne', protocol: 'ssh', environment: 'staging', tier: '2' }).map((t) => t.id)).toEqual(['t3']);
    expect(filterTargets(sampleTargets, { query: '10.20.0.5', protocol: 'rdp', environment: 'production', tier: '0' }).map((t) => t.id)).toEqual(['t2']);
  });

  it('filters by tag chip and maintenance status and collects sorted unique tags', () => {
    expect(collectTargetTags(sampleTargets)).toEqual(['core', 'identity', 'melbourne', 'sydney']);
    expect(filterTargets(sampleTargets, { query: '', protocol: 'all', environment: 'all', tier: 'all', tag: 'sydney' }).map((t) => t.id)).toEqual(['t1', 't2']);
    expect(filterTargets(sampleTargets, { query: '', protocol: 'all', environment: 'all', tier: 'all', status: 'maintenance' }).map((t) => t.id)).toEqual(['t2']);
    expect(filterTargets(sampleTargets, { query: '', protocol: 'all', environment: 'all', tier: 'all', status: 'enabled' }).map((t) => t.id)).toEqual(['t1', 't3']);
  });
});
