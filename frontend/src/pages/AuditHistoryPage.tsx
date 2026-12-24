import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { History, FileDown, Eye } from 'lucide-react';
import { auditsApi, extractApiError, reportsApi } from '../services/api';
import { useToast } from '../hooks/useToast';
import type { AuditSummary } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { EmptyState, LoadingSpinner } from '../components/Feedback';
import { complianceColor, formatDate, riskColor, vendorLabel } from '../utils/format';

export const AuditHistoryPage: React.FC = () => {
  const navigate = useNavigate();
  const { showToast } = useToast();
  const [audits, setAudits] = useState<AuditSummary[]>([]);
  const [vendorFilter, setVendorFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [generatingId, setGeneratingId] = useState<string | null>(null);

  useEffect(() => {
    setLoading(true);
    auditsApi
      .list({ vendor: vendorFilter || undefined })
      .then(setAudits)
      .catch((err) => showToast(extractApiError(err), 'error'))
      .finally(() => setLoading(false));
  }, [vendorFilter, showToast]);

  const handleReport = async (auditId: string) => {
    setGeneratingId(auditId);
    try {
      const rep = await reportsApi.generate(auditId);
      showToast(`Report '${rep.filename}' generated.`, 'success');
      await reportsApi.download(rep);
    } catch (err) {
      showToast(extractApiError(err), 'error');
    } finally {
      setGeneratingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Audit History</h2>
          <p className="text-sm text-slate-400">Complete chronological record of all stored compliance assessments.</p>
        </div>
        <select className="cyber-input sm:w-52" value={vendorFilter} onChange={(e) => setVendorFilter(e.target.value)}>
          <option value="">All Vendors</option>
          <option value="cisco_ios">Cisco IOS</option>
          <option value="fortinet_fortigate">Fortinet FortiGate</option>
        </select>
      </div>

      {loading ? (
        <LoadingSpinner label="Loading audit history..." />
      ) : audits.length === 0 ? (
        <EmptyState
          icon={<History className="h-6 w-6" />}
          title="No audit history yet"
          description="Run an audit on an uploaded configuration to create historical snapshots."
        />
      ) : (
        <div className="cyber-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-900/70 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-5 py-3">Audit ID</th>
                  <th className="px-5 py-3">Host / Config</th>
                  <th className="px-5 py-3">Vendor</th>
                  <th className="px-5 py-3">Compliance</th>
                  <th className="px-5 py-3">Risk</th>
                  <th className="px-5 py-3">P / F / W / U</th>
                  <th className="px-5 py-3">Date</th>
                  <th className="px-5 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {audits.map((a) => (
                  <tr key={a.id} className="hover:bg-slate-800/35">
                    <td className="px-5 py-3.5 font-mono text-xs text-slate-400">{a.id.slice(0, 8)}</td>
                    <td className="px-5 py-3.5">
                      <div className="font-medium text-white text-xs font-mono">{a.hostname || 'Unknown'}</div>
                      <div className="text-[11px] text-slate-500">{a.configuration_filename}</div>
                    </td>
                    <td className="px-5 py-3.5 text-xs text-slate-300">{vendorLabel(a.vendor)}</td>
                    <td className={`px-5 py-3.5 font-bold tabular-nums ${complianceColor(a.compliance_percentage)}`}>
                      {a.compliance_percentage.toFixed(1)}%
                    </td>
                    <td className="px-5 py-3.5">
                      <div className="flex items-center gap-2">
                        <span className={`font-semibold text-xs tabular-nums ${riskColor(a.risk_score)}`}>
                          {a.risk_score.toFixed(1)}
                        </span>
                        <SeverityBadge severity={a.risk_rating} />
                      </div>
                    </td>
                    <td className="px-5 py-3.5 text-xs tabular-nums font-mono">
                      <span className="text-emerald-400">{a.passed_count}</span>/
                      <span className="text-rose-400">{a.failed_count}</span>/
                      <span className="text-amber-400">{a.warning_count}</span>/
                      <span className="text-violet-400">{a.unknown_count}</span>
                    </td>
                    <td className="px-5 py-3.5 text-xs text-slate-400">{formatDate(a.created_at)}</td>
                    <td className="px-5 py-3.5 text-right">
                      <div className="inline-flex gap-1.5">
                        <button onClick={() => navigate(`/audits?id=${a.id}`)} className="btn-secondary text-xs py-1 px-2.5">
                          <Eye className="h-3.5 w-3.5" /> Inspect
                        </button>
                        <button
                          onClick={() => handleReport(a.id)}
                          disabled={generatingId === a.id}
                          className="btn-primary text-xs py-1 px-2.5"
                        >
                          <FileDown className="h-3.5 w-3.5" /> PDF
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
