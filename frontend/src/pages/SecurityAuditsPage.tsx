import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ShieldCheck, Sparkles, FileDown, Info, Filter, Loader2 } from 'lucide-react';
import { aiApi, auditsApi, extractApiError, reportsApi } from '../services/api';
import { useToast } from '../hooks/useToast';
import type { AIRecommendation, AuditDetail, AuditSummary, SecurityFinding } from '../types';
import { StatusBadge } from '../components/StatusBadge';
import { SeverityBadge } from '../components/SeverityBadge';
import { EmptyState, LoadingSpinner } from '../components/Feedback';
import { complianceColor, formatDate, riskColor, vendorLabel } from '../utils/format';

export const SecurityAuditsPage: React.FC = () => {
  const { showToast } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const [audits, setAudits] = useState<AuditSummary[]>([]);
  const [activeAudit, setActiveAudit] = useState<AuditDetail | null>(null);
  const [loadingList, setLoadingList] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [explainingId, setExplainingId] = useState<string | null>(null);
  const [aiExplanations, setAiExplanations] = useState<Record<string, AIRecommendation>>({});
  const [generatingPdf, setGeneratingPdf] = useState(false);
  const [generatingSummary, setGeneratingSummary] = useState(false);

  const selectAudit = async (id: string) => {
    setLoadingDetail(true);
    try {
      const detail = await auditsApi.get(id);
      setActiveAudit(detail);
      setSearchParams({ id });
    } catch (err) {
      showToast(extractApiError(err), 'error');
    } finally {
      setLoadingDetail(false);
    }
  };

  useEffect(() => {
    auditsApi
      .list()
      .then((list) => {
        setAudits(list);
        const paramId = searchParams.get('id');
        const targetId = paramId && list.some((a) => a.id === paramId) ? paramId : list[0]?.id;
        if (targetId) return selectAudit(targetId);
      })
      .catch((err) => showToast(extractApiError(err), 'error'))
      .finally(() => setLoadingList(false));
  }, []);

  const handleExplain = async (finding: SecurityFinding) => {
    setExplainingId(finding.id);
    try {
      const rec = await aiApi.explainFinding(finding.id);
      setAiExplanations((prev) => ({ ...prev, [finding.id]: rec }));
      showToast(
        rec.source === 'gemini'
          ? 'Gemini AI explanation generated.'
          : 'Generated deterministic fallback explanation (Gemini offline).',
        'info'
      );
    } catch (err) {
      showToast(extractApiError(err), 'error');
    } finally {
      setExplainingId(null);
    }
  };

  const handleGenerateSummary = async () => {
    if (!activeAudit) return;
    setGeneratingSummary(true);
    try {
      const rec = await aiApi.auditSummary(activeAudit.id);
      setActiveAudit((prev) =>
        prev ? { ...prev, ai_summary: rec.explanation, ai_summary_source: rec.source } : prev
      );
      showToast(
        rec.source === 'gemini'
          ? 'Executive AI summary generated with Gemini.'
          : 'Generated deterministic audit summary (Gemini offline).',
        'success'
      );
    } catch (err) {
      showToast(extractApiError(err), 'error');
    } finally {
      setGeneratingSummary(false);
    }
  };

  const handleGeneratePdf = async () => {
    if (!activeAudit) return;
    setGeneratingPdf(true);
    try {
      const report = await reportsApi.generate(activeAudit.id);
      showToast(`Generated PDF report: ${report.filename}`, 'success');
      await reportsApi.download(report);
    } catch (err) {
      showToast(extractApiError(err), 'error');
    } finally {
      setGeneratingPdf(false);
    }
  };

  if (loadingList) return <LoadingSpinner label="Loading security audits..." />;
  if (audits.length === 0) {
    return (
      <EmptyState
        icon={<ShieldCheck className="h-6 w-6" />}
        title="No security audits available"
        description="Upload a Cisco IOS or Fortinet FortiGate configuration and run an audit to inspect findings here."
      />
    );
  }

  const filteredFindings = (activeAudit?.findings || []).filter((f) => {
    if (statusFilter && f.status !== statusFilter) return false;
    if (severityFilter && f.severity !== severityFilter) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      {/* Audit selector header */}
      <div className="cyber-card p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex flex-col sm:flex-row sm:items-center gap-3 flex-1 min-w-0">
          <label className="text-xs font-medium text-slate-400 shrink-0">Active Audit Session:</label>
          <select
            className="cyber-input max-w-md"
            value={activeAudit?.id || ''}
            onChange={(e) => selectAudit(e.target.value)}
          >
            {audits.map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname || 'Device'} &bull; {vendorLabel(a.vendor)} &bull; {a.compliance_percentage.toFixed(1)}% ({formatDate(a.created_at)})
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap gap-2.5">
          <button onClick={handleGenerateSummary} disabled={generatingSummary || !activeAudit} className="btn-secondary">
            {generatingSummary ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4 text-violet-400" />}
            AI Executive Summary
          </button>
          <button onClick={handleGeneratePdf} disabled={generatingPdf || !activeAudit} className="btn-primary">
            {generatingPdf ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileDown className="h-4 w-4" />}
            Download PDF Report
          </button>
        </div>
      </div>

      {loadingDetail || !activeAudit ? (
        <LoadingSpinner label="Loading audit findings..." />
      ) : (
        <>
          {/* Scorecards */}
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
            <div className="cyber-card p-4">
              <p className="text-[11px] uppercase text-slate-400">Compliance</p>
              <p className={`text-2xl font-bold mt-1 tabular-nums ${complianceColor(activeAudit.compliance_percentage)}`}>
                {activeAudit.compliance_percentage.toFixed(1)}%
              </p>
            </div>
            <div className="cyber-card p-4">
              <p className="text-[11px] uppercase text-slate-400">Risk Score</p>
              <p className={`text-2xl font-bold mt-1 tabular-nums ${riskColor(activeAudit.risk_score)}`}>
                {activeAudit.risk_score.toFixed(1)} <span className="text-xs text-slate-500">/100</span>
              </p>
            </div>
            <div className="cyber-card p-4">
              <p className="text-[11px] uppercase text-slate-400">Passed / Failed</p>
              <p className="text-2xl font-bold mt-1 tabular-nums">
                <span className="text-emerald-400">{activeAudit.passed_count}</span>
                <span className="text-slate-600"> / </span>
                <span className="text-rose-400">{activeAudit.failed_count}</span>
              </p>
            </div>
            <div className="cyber-card p-4">
              <p className="text-[11px] uppercase text-slate-400">Warnings / Unknown</p>
              <p className="text-2xl font-bold mt-1 tabular-nums">
                <span className="text-amber-400">{activeAudit.warning_count}</span>
                <span className="text-slate-600"> / </span>
                <span className="text-violet-400">{activeAudit.unknown_count}</span>
              </p>
            </div>
            <div className="cyber-card p-4 col-span-2 lg:col-span-1">
              <p className="text-[11px] uppercase text-slate-400 mb-1.5">Risk Rating</p>
              <SeverityBadge severity={activeAudit.risk_rating} />
              <p className="text-[11px] text-slate-500 mt-1.5 truncate">{activeAudit.configuration_filename}</p>
            </div>
          </div>

          {/* Transparent Risk Formula & AI Summary */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="cyber-card p-4 space-y-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-blue-300">
                <Info className="h-4 w-4" />
                Transparent Risk Formula (AI Cannot Override)
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                {activeAudit.risk_breakdown?.formula}
              </p>
              {activeAudit.risk_breakdown && (
                <p className="text-xs text-slate-300 font-mono">
                  Weighted Penalty: {activeAudit.risk_breakdown.weighted_penalty} / {activeAudit.risk_breakdown.max_applicable_weight}
                </p>
              )}
            </div>

            <div className="cyber-card p-4 space-y-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-semibold text-violet-300">
                  <Sparkles className="h-4 w-4" />
                  Executive Summary
                </div>
                {activeAudit.ai_summary_source && (
                  <span className="text-[10px] uppercase tracking-wider px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                    {activeAudit.ai_summary_source}
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                {activeAudit.ai_summary || 'Click "AI Executive Summary" above to generate a natural-language summary of these deterministic findings.'}
              </p>
            </div>
          </div>

          {/* Findings filters */}
          <div className="cyber-card p-4 flex flex-wrap items-center gap-3">
            <Filter className="h-4 w-4 text-slate-400" />
            <select className="cyber-input w-44 py-1.5 text-xs" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              <option value="">All Statuses</option>
              <option value="FAIL">FAIL</option>
              <option value="WARNING">WARNING</option>
              <option value="UNKNOWN">UNKNOWN</option>
              <option value="PASS">PASS</option>
              <option value="NOT_APPLICABLE">N/A</option>
            </select>
            <select className="cyber-input w-44 py-1.5 text-xs" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
              <option value="">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
            <span className="text-xs text-slate-400 ml-auto">
              Showing {filteredFindings.length} of {activeAudit.findings.length} checks
            </span>
          </div>

          {/* Findings list */}
          <div className="space-y-3">
            {filteredFindings.map((f) => {
              const rec = aiExplanations[f.id];
              return (
                <div key={f.id} className="cyber-card p-5 space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-blue-300 bg-blue-500/10 border border-blue-500/25 px-2 py-0.5 rounded">
                          {f.rule_id}
                        </span>
                        <h4 className="text-sm font-semibold text-white">{f.title}</h4>
                        <SeverityBadge severity={f.severity} />
                        <StatusBadge status={f.status} />
                        {f.source_line && (
                          <span className="font-mono text-[11px] text-slate-400">Line {f.source_line}</span>
                        )}
                      </div>
                      <p className="text-xs text-slate-400">{f.description}</p>
                      <p className="text-[11px] text-slate-500">Reference: {f.compliance_reference}</p>
                    </div>

                    <button
                      onClick={() => handleExplain(f)}
                      disabled={explainingId === f.id}
                      className="btn-secondary text-xs py-1.5 px-3 shrink-0"
                    >
                      {explainingId === f.id ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Sparkles className="h-3.5 w-3.5 text-violet-400" />
                      )}
                      AI Explain
                    </button>
                  </div>

                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 pt-1">
                    <div className="rounded-lg bg-[#070b14] border border-slate-800/80 p-3">
                      <p className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">Deterministic Evidence</p>
                      <p className="text-xs font-mono text-slate-300 leading-relaxed">{f.evidence}</p>
                    </div>
                    <div className="rounded-lg bg-[#070b14] border border-slate-800/80 p-3">
                      <p className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">Recommended Remediation</p>
                      <p className="text-xs text-slate-300 leading-relaxed">{f.recommended_remediation}</p>
                    </div>
                  </div>

                  {rec && (
                    <div className="rounded-xl border border-violet-500/30 bg-violet-950/20 p-4 space-y-2.5">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-semibold text-violet-300 inline-flex items-center gap-1.5">
                          <Sparkles className="h-3.5 w-3.5" /> AI Security Analyst Explanation
                        </span>
                        <span className="text-[10px] uppercase text-slate-400">
                          {rec.source === 'gemini' ? `Gemini (${rec.model_name})` : 'Deterministic Fallback'}
                        </span>
                      </div>
                      <p className="text-xs text-slate-200 leading-relaxed">{rec.explanation}</p>
                      <p className="text-xs text-amber-200/90">
                        <strong>Business Impact:</strong> {rec.business_impact}
                      </p>
                      {rec.remediation_steps.length > 0 && (
                        <ul className="list-disc pl-5 space-y-1 text-xs text-slate-300">
                          {rec.remediation_steps.map((s, i) => (
                            <li key={i}>{s}</li>
                          ))}
                        </ul>
                      )}
                      {rec.config_improvement && (
                        <pre className="rounded-lg bg-[#060a12] border border-slate-800 p-3 text-[11px] font-mono text-emerald-300 overflow-x-auto">
                          {rec.config_improvement}
                        </pre>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
};
