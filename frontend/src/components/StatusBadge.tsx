import React from 'react';
import { CheckCircle2, AlertTriangle, XCircle, HelpCircle, MinusCircle } from 'lucide-react';
import type { FindingStatus } from '../types';

const CONFIG: Record<string, { classes: string; icon: React.ReactNode; label: string }> = {
  PASS: {
    classes: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    icon: <CheckCircle2 className="h-3.5 w-3.5" />,
    label: 'PASS',
  },
  FAIL: {
    classes: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    icon: <XCircle className="h-3.5 w-3.5" />,
    label: 'FAIL',
  },
  WARNING: {
    classes: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    icon: <AlertTriangle className="h-3.5 w-3.5" />,
    label: 'WARNING',
  },
  UNKNOWN: {
    classes: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
    icon: <HelpCircle className="h-3.5 w-3.5" />,
    label: 'UNKNOWN',
  },
  NOT_APPLICABLE: {
    classes: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    icon: <MinusCircle className="h-3.5 w-3.5" />,
    label: 'N/A',
  },
};

export const StatusBadge: React.FC<{ status: FindingStatus | string }> = ({ status }) => {
  const item = CONFIG[status] || CONFIG.UNKNOWN;
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide ${item.classes}`}>
      {item.icon}
      {item.label}
    </span>
  );
};
