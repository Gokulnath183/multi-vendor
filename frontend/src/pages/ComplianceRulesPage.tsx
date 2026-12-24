import React, { useEffect, useState } from 'react';
import { BookOpenCheck, CheckCircle2, Clock, Info } from 'lucide-react';
import { complianceApi, extractApiError } from '../services/api';
import { useToast } from '../hooks/useToast';
import type { ComplianceRule, ComplianceSummary } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { LoadingSpinner } from '../components/Feedback';
import { vendorLabel } from '../utils/format';

export const ComplianceRulesPage: React.FC = () => {
  const { showToast } = useToast();
  const [rules, setRules] = useState<ComplianceRule[]>([]);
  const [summary, setSummary] = useState<ComplianceSummary | null>(null);
  const [vendorFilter, setVendorFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      complianceApi.rules({ vendor: vendorFilter || undefined, implementation_status: statusFilter || undefined }),
      complianceApi.summary(),
    ])
      .then(([r, s]) => {
        setRules(r);
        setSummary(s);
      })
      .catch((err) => showToast(extractApiError(err), 'error'))
      .finally(() => setLoading(false));
  }, [vendorFilter, statusFilter, showToast]);

  if (loading) return <LoadingSpinner label="Loading compliance rule catalog..." />;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Compliance Rule Catalog</h2>
          <p className="text-sm text-slate-400">
            Deterministic security checks mapped to CIS Benchmarks and NIST SP 800-53 reference guidance.
          </p>
        </div>
        {summary && (
          <div className="flex gap-2 text-xs">
            <span className="rounded-lg bg-emerald-500/15 border border-emerald-500/30 px-3 py-1.5 text-emerald-300 font-semibold">
              {summary.implemented_rules} Implemented
            </span>
            <span className="rounded-lg bg-slate-800 border border-slate-700 px-3 py-1.5 text-slate-300 font-semibold">
              {summary.planned_rules} Planned
            </span>
          </div>
        )}
      </div>

      {/* Transparency disclaimer */}
      {summary && (
        <div className="rounded-xl border border-blue-500/25 bg-blue-950/25 p-4 flex items-start gap-3 text-xs text-slate-300">
          <Info className="h-4 w-4 text-blue-400 shrink-0 mt-0.5" />
          <p className="leading-relaxed">
            <strong className="text-blue-200">Framework Scope Notice:</strong> {summary.framework_disclaimer}
          </p>
        </div>
      )}

      {/* Filters */}
      <div className="cyber-card p-4 flex flex-wrap gap-3">
        <select className="cyber-input sm:w-52" value={vendorFilter} onChange={(e) => setVendorFilter(e.target.value)}>
          <option value="">All Vendors</option>
          <option value="cisco_ios">Cisco IOS</option>
          <option value="fortinet_fortigate">Fortinet FortiGate</option>
        </select>
        <select className="cyber-input sm:w-52" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
          <option value="">Implemented &amp; Planned</option>
          <option value="implemented">Implemented Only</option>
          <option value="planned">Planned (Not Yet Implemented)</option>
        </select>
      </div>

      <div className="grid grid-cols-1 gap-4">
        {rules.map((r) => (
          <div key={r.id} className="cyber-card p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs font-semibold text-blue-300 bg-blue-500/10 border border-blue-500/25 px-2 py-0.5 rounded">
                  {r.id}
                </span>
                <h3 className="text-sm font-semibold text-white">{r.name}</h3>
                <SeverityBadge severity={r.severity} />
                <span className="text-[11px] px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                  {r.category}
                </span>
              </div>
              {r.implementation_status === 'implemented' ? (
                <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-300 bg-emerald-500/15 border border-emerald-500/30 rounded-full px-2.5 py-0.5">
                  <CheckCircle2 className="h-3.5 w-3.5" /> Implemented
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-slate-300 bg-slate-700/40 border border-slate-600/50 rounded-full px-2.5 py-0.5">
                  <Clock className="h-3.5 w-3.5" /> Not Yet Implemented
                </span>
              )}
            </div>

            <p className="text-xs text-slate-300 leading-relaxed">{r.description}</p>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div className="rounded-lg bg-[#070b14] border border-slate-800/80 p-3">
                <p className="text-[10px] uppercase text-slate-500 mb-1">Evaluation Logic</p>
                <p className="text-slate-300">{r.evaluation_logic}</p>
              </div>
              <div className="rounded-lg bg-[#070b14] border border-slate-800/80 p-3">
                <p className="text-[10px] uppercase text-slate-500 mb-1">Remediation Guidance</p>
                <p className="text-slate-300">{r.remediation_guidance}</p>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400 pt-1">
              <span className="inline-flex items-center gap-1.5">
                <BookOpenCheck className="h-3.5 w-3.5 text-violet-400" />
                {r.compliance_reference}
              </span>
              <span>
                Applies to: {(r.vendor_applicability || []).map((v) => vendorLabel(v)).join(', ')}
              </span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
