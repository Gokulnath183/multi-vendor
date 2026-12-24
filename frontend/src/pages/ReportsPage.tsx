import React, { useEffect, useState } from 'react';
import { FileText, FileDown, Plus, Loader2 } from 'lucide-react';
import { auditsApi, extractApiError, reportsApi } from '../services/api';
import { useToast } from '../hooks/useToast';
import type { AuditSummary, ReportRecord } from '../types';
import { EmptyState, LoadingSpinner } from '../components/Feedback';
import { complianceColor, formatBytes, formatDate, vendorLabel } from '../utils/format';

export const ReportsPage: React.FC = () => {
  const { showToast } = useToast();
  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [audits, setAudits] = useState<AuditSummary[]>([]);
  const [selectedAuditId, setSelectedAuditId] = useState('');
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);

  const loadAll = async () => {
    const [r, a] = await Promise.all([reportsApi.list(), auditsApi.list()]);
    setReports(r);
    setAudits(a);
    if (!selectedAuditId && a[0]) setSelectedAuditId(a[0].id);
  };

  useEffect(() => {
    loadAll()
      .catch((err) => showToast(extractApiError(err), 'error'))
      .finally(() => setLoading(false));
  }, []);

  const handleGenerate = async () => {
    if (!selectedAuditId) return;
    setGenerating(true);
    try {
      const rep = await reportsApi.generate(selectedAuditId);
      showToast(`Generated PDF report: ${rep.filename}`, 'success');
      await loadAll();
    } catch (err) {
      showToast(extractApiError(err), 'error');
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = async (rep: ReportRecord) => {
    try {
      await reportsApi.download(rep);
    } catch (err) {
      showToast(extractApiError(err), 'error');
    }
  };

  if (loading) return <LoadingSpinner label="Loading generated PDF reports..." />;

  return (
    <div className="space-y-6">
      <div className="cyber-card p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-bold text-white">Compliance PDF Reports</h2>
          <p className="text-xs text-slate-400">
            ReportLab-generated PDFs including device metadata, scores, evidence, AI recommendations, and remediation steps.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            className="cyber-input w-72"
            value={selectedAuditId}
            onChange={(e) => setSelectedAuditId(e.target.value)}
            disabled={audits.length === 0}
          >
            {audits.map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname || 'Device'} ({vendorLabel(a.vendor)}) &bull; {a.compliance_percentage.toFixed(1)}%
              </option>
            ))}
          </select>
          <button onClick={handleGenerate} disabled={generating || !selectedAuditId} className="btn-primary">
            {generating ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
            Generate PDF
          </button>
        </div>
      </div>

      {reports.length === 0 ? (
        <EmptyState
          icon={<FileText className="h-6 w-6" />}
          title="No PDF reports generated yet"
          description="Select any completed audit above and click Generate PDF to create a downloadable compliance report."
        />
      ) : (
        <div className="cyber-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-900/70 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-5 py-3">Report Title</th>
                  <th className="px-5 py-3">Vendor</th>
                  <th className="px-5 py-3">Compliance / Risk</th>
                  <th className="px-5 py-3">Size</th>
                  <th className="px-5 py-3">Generated At</th>
                  <th className="px-5 py-3 text-right">Download</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {reports.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-800/35">
                    <td className="px-5 py-4">
                      <div className="font-medium text-white">{r.title}</div>
                      <div className="text-[11px] font-mono text-slate-500">{r.filename}</div>
                    </td>
                    <td className="px-5 py-4 text-xs text-slate-300">{vendorLabel(r.vendor)}</td>
                    <td className="px-5 py-4 text-xs tabular-nums">
                      {r.compliance_percentage != null ? (
                        <>
                          <span className={`font-semibold ${complianceColor(r.compliance_percentage)}`}>
                            {r.compliance_percentage.toFixed(1)}%
                          </span>
                          <span className="text-slate-500"> &bull; Risk {r.risk_score?.toFixed(1)}</span>
                        </>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td className="px-5 py-4 text-xs text-slate-400">{formatBytes(r.file_size_bytes)}</td>
                    <td className="px-5 py-4 text-xs text-slate-400">{formatDate(r.generated_at)}</td>
                    <td className="px-5 py-4 text-right">
                      <button onClick={() => handleDownload(r)} className="btn-secondary text-xs py-1.5 px-3">
                        <FileDown className="h-3.5 w-3.5 text-blue-400" />
                        Download PDF
                      </button>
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
