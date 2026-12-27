export function formatLatency(sec: number): string {
  if (!Number.isFinite(sec) || sec <= 0) return '-';
  if (sec < 60) return `${Math.round(sec)}s`;
  const totalMins = Math.floor(sec / 60);
  if (totalMins >= 60) {
    const hrs = Math.floor(totalMins / 60);
    const remMins = totalMins % 60;
    return remMins > 0 ? `${hrs}h ${remMins}m` : `${hrs}h`;
  }
  const rem = Math.round(sec % 60);
  return rem > 0 ? `${totalMins}m ${rem}s` : `${totalMins}m`;
}

export function shortDayLabel(isoDate: string): string {
  const parts = isoDate.trim().split('-');
  if (parts.length !== 3) return isoDate;
  return `${parts[2]}/${parts[1]}`;
}

export function computeChartBarPercent(value: number, maxVal: number): number {
  if (!Number.isFinite(value) || value <= 0) return 0;
  const safeMax = Number.isFinite(maxVal) && maxVal > 0 ? maxVal : 1;
  return Math.max(12, Math.min(100, Math.round((value / safeMax) * 100)));
}
