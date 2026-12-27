import type { Target } from '../types';

export interface TargetFilterCriteria {
  query: string;
  protocol: string; // 'all' | Protocol
  environment: string; // 'all' | Environment
  tier: string; // 'all' | '0' | '1' | '2'
  tag?: string; // '' | 'all' | tag name
  status?: 'all' | 'enabled' | 'maintenance';
}

export function collectTargetTags(targets: Target[]): string[] {
  const set = new Set<string>();
  for (const t of targets) {
    for (const raw of t.tags ?? []) {
      const cleaned = raw.trim();
      if (cleaned !== '') {
        set.add(cleaned);
      }
    }
  }
  return Array.from(set).sort((a, b) => a.localeCompare(b));
}

export function filterTargets(targets: Target[], criteria: TargetFilterCriteria): Target[] {
  const q = criteria.query.trim().toLowerCase();
  const tagFilter = (criteria.tag ?? '').trim().toLowerCase();
  const statusFilter = criteria.status ?? 'all';
  return targets.filter((t) => {
    if (criteria.protocol !== 'all' && t.protocol !== criteria.protocol) {
      return false;
    }
    if (criteria.environment !== 'all' && t.environment !== criteria.environment) {
      return false;
    }
    if (criteria.tier !== 'all' && String(t.eam_tier) !== criteria.tier) {
      return false;
    }
    if (statusFilter === 'enabled' && !t.enabled) {
      return false;
    }
    if (statusFilter === 'maintenance' && t.enabled) {
      return false;
    }
    if (tagFilter !== '' && tagFilter !== 'all') {
      const hasTag = (t.tags ?? []).some((tg) => tg.trim().toLowerCase() === tagFilter);
      if (!hasTag) {
        return false;
      }
    }
    if (q !== '') {
      const haystack = [
        t.name,
        t.hostname,
        t.description ?? '',
        t.blaktail_node ?? '',
        t.ssh_cert_principal ?? '',
        ...(t.tags ?? []),
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(q)) {
        return false;
      }
    }
    return true;
  });
}
