import React from 'react';
import type { SeverityLevel } from '../types';

const MAP: Record<string, string> = {
  CRITICAL: 'bg-rose-600/20 text-rose-300 border-rose-500/40',
  HIGH: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  LOW: 'bg-blue-500/15 text-blue-300 border-blue-500/35',
};

export const SeverityBadge: React.FC<{ severity: SeverityLevel | string }> = ({ severity }) => {
  const cls = MAP[severity] || MAP.LOW;
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${cls}`}>
      {severity}
    </span>
  );
};
