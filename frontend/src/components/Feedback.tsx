import React from 'react';
import { Loader2 } from 'lucide-react';

export const LoadingSpinner: React.FC<{ label?: string }> = ({ label = 'Loading...' }) => (
  <div className="flex flex-col items-center justify-center py-16 gap-3 text-slate-400">
    <Loader2 className="h-7 w-7 animate-spin text-blue-400" />
    <span className="text-sm">{label}</span>
  </div>
);

export const EmptyState: React.FC<{
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon, title, description, action }) => (
  <div className="cyber-card flex flex-col items-center justify-center py-14 px-6 text-center">
    <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-slate-800/80 text-slate-400 border border-slate-700/60">
      {icon}
    </div>
    <h3 className="text-base font-semibold text-white">{title}</h3>
    <p className="mt-1.5 max-w-md text-sm text-slate-400">{description}</p>
    {action && <div className="mt-5">{action}</div>}
  </div>
);
