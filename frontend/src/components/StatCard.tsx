import React from 'react';

interface StatCardProps {
  title: string;
  value: string | number;
  subtitle?: string;
  icon: React.ReactNode;
  accent?: 'blue' | 'violet' | 'emerald' | 'rose' | 'amber';
}

const ACCENTS = {
  blue: 'bg-blue-500/15 text-blue-400 border-blue-500/25',
  violet: 'bg-violet-500/15 text-violet-400 border-violet-500/25',
  emerald: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/25',
  rose: 'bg-rose-500/15 text-rose-400 border-rose-500/25',
  amber: 'bg-amber-500/15 text-amber-400 border-amber-500/25',
};

export const StatCard: React.FC<StatCardProps> = ({ title, value, subtitle, icon, accent = 'blue' }) => {
  return (
    <div className="cyber-card cyber-card-hover p-5 flex items-start justify-between gap-3">
      <div className="min-w-0">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
        <p className="mt-2 text-2xl sm:text-3xl font-bold tracking-tight text-white tabular-nums">{value}</p>
        {subtitle && <p className="mt-1.5 text-xs text-slate-400">{subtitle}</p>}
      </div>
      <div className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border ${ACCENTS[accent]}`}>
        {icon}
      </div>
    </div>
  );
};
