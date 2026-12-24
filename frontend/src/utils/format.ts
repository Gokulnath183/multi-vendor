export function vendorLabel(vendor?: string | null): string {
  if (vendor === 'cisco_ios') return 'Cisco IOS';
  if (vendor === 'fortinet_fortigate') return 'Fortinet FortiGate';
  return vendor || 'Unknown';
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDate(iso?: string | null): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function complianceColor(pct: number): string {
  if (pct >= 80) return 'text-emerald-400';
  if (pct >= 55) return 'text-amber-400';
  return 'text-rose-400';
}

export function riskColor(score: number): string {
  if (score >= 65) return 'text-rose-400';
  if (score >= 40) return 'text-orange-400';
  if (score >= 15) return 'text-amber-400';
  return 'text-emerald-400';
}
