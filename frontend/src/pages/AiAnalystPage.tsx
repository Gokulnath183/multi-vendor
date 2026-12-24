import React, { useEffect, useState } from 'react';
import { Sparkles, ShieldAlert, Loader2, CheckCircle2 } from 'lucide-react';
import { aiApi, auditsApi, extractApiError } from '../services/api';
import { useToast } from '../hooks/useToast';
import type { AIRecommendation, AuditDetail, AuditSummary } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { StatusBadge } from '../components/StatusBadge';
import { EmptyState, LoadingSpinner } from '../components/Feedback';
import { formatDate, vendorLabel } from '../utils/format';

export const AiAnalystPage: React.FC = () => {
  const { showToast } = useToast();
  const [audits, setAudits] = useState<AuditSummary[]>([]);
  const [selectedAuditId, setSelectedAuditId] = useState('');
  const [auditDetail, setAuditDetail] = useState<AuditDetail | null>(null);
  const [history, setHistory] = useState<AIRecommendation[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const loadHistory = async (auditId?: string) => {
    const recs = await aiApi.history(auditId);
    setHistory(recs);
  };

  useEffect(() => {
    auditsApi
      .list()
      .then(async (list) => {
        setAudits(list);
        if (list[0]) {
          setSelectedAuditId(list[0].id);
          const [detail, recs] = await Promise.all([auditsApi.get(list[0].id), aiApi.history(list[0].id)]);
          setAuditDetail(detail);
          setHistory(recs);
        }
      })
      .catch((err) => showToast(extractApiError(err), 'error'))
      .finally(() => setLoading(false));
  }, []);

  const handleAuditChange = async (id: string) => {
    setSelectedAuditId(id);
    try {
      const [detail, recs] = await Promise.all([auditsApi.get(id), aiApi.history(id)]);
      setAuditDetail(detail);
      setHistory(recs);
    } catch (err) {
      showToast(extractApiError(err), 'error');
    }
  };

  const runSummary = async () => {
    if (!selectedAuditId) return;
    setBusyKey('summary');
    try {
      const rec = await aiApi.auditSummary(selectedAuditId);
      showToast(
        rec.source === 'gemini' ? 'Gemini summary generated.' : 'Fallback executive summary generated.',
        'success'
      );
      await loadHistory(selectedAuditId);
    } catch (err) {
      showToast(extractApiError(err), 'error');
    } finally {
      setBusyKey(null);
    }
  };

  const explainFinding = async (findingId: string) => {
    setBusyKey(findingId);
    try {
      const rec = await aiApi.explainFinding(findingId);
      showToast(
        rec.source === 'gemini' ? 'Gemini explanation saved.' : 'Deterministic fallback explanation saved.',
        'info'
      );
      await loadHistory(selectedAuditId);
    } catch (err) {
      showToast(extractApiError(err), 'error');
    } finally {
      setBusyKey(null);
    }
  };

  if (loading) return <LoadingSpinner label="Loading AI Security Analyst workspace..." />;
  if (audits.length === 0) {
    return (
      <EmptyState
        icon={<Sparkles className="h-6 w-6 text-violet-400" />}
        title="No audits ready for AI analysis"
        description="Run a deterministic compliance audit first so the AI analyst can explain findings and summarize risk."
      />
    );
  }

  const actionableFindings = (auditDetail?.findings || []).filter((f) => f.status !== 'PASS' && f.status !== 'NOT_APPLICABLE');

  return (
    <div className="space-y-6">
      <div className="cyber-card p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Sparkles className="h-5 w-5 text-violet-400" />
            <h2 className="text-lg font-bold text-white">Gemini AI Security Analyst</h2>
          </div>
          <p className="text-xs text-slate-400">
            Generates structured business impact analysis, remediation steps, and summaries. Never alters deterministic PASS/FAIL verdicts or risk scores.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select className="cyber-input w-64" value={selectedAuditId} onChange={(e) => handleAuditChange(e.target.value)}>
            {audits.map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname || 'Device'} ({vendorLabel(a.vendor)})
              </option>
            ))}
          </select>
          <button onClick={runSummary} disabled={busyKey === 'summary'} className="btn-primary">
            {busyKey === 'summary' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4" />}
            Generate Executive Summary
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Findings to analyze */}
        <div className="lg:col-span-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">Actionable Findings ({actionableFindings.length})</h3>
          {actionableFindings.length === 0 ? (
            <div className="cyber-card p-6 text-center text-xs text-emerald-300 flex flex-col items-center gap-2">
              <CheckCircle2 className="h-6 w-6" />
              No FAIL, WARNING, or UNKNOWN findings in this audit.
            </div>
          ) : (
            actionableFindings.map((f) => (
              <div key={f.id} className="cyber-card p-4 space-y-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[11px] text-blue-300">{f.rule_id}</span>
                  <SeverityBadge severity={f.severity} />
                  <StatusBadge status={f.status} />
                </div>
                <p className="text-sm font-medium text-white">{f.title}</p>
                <p className="text-xs text-slate-400 line-clamp-2">{f.evidence}</p>
                <button
                  onClick={() => explainFinding(f.id)}
                  disabled={busyKey === f.id}
                  className="btn-secondary w-full text-xs py-1.5"
                >
                  {busyKey === f.id ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5 text-violet-400" />}
                  Analyze With AI
                </button>
              </div>
            ))
          )}
        </div>

        {/* Recommendation feed */}
        <div className="lg:col-span-7 space-y-3">
          <h3 className="text-sm font-semibold text-white">Generated AI Recommendations ({history.length})</h3>
          {history.length === 0 ? (
            <div className="cyber-card p-10 text-center text-sm text-slate-400">
              <ShieldAlert className="h-7 w-7 text-slate-600 mx-auto mb-2" />
              Click &ldquo;Generate Executive Summary&rdquo; or analyze any finding on the left to populate recommendations.
            </div>
          ) : (
            history.map((rec) => (
              <div key={rec.id} className="cyber-card p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-violet-300 uppercase tracking-wider">
                    {rec.recommendation_type === 'audit_summary' ? 'Executive Audit Summary' : 'Finding Analysis'}
                  </span>
                  <div className="flex items-center gap-2 text-[10px]">
                    <span className={`px-2 py-0.5 rounded border font-semibold uppercase ${
                      rec.source === 'gemini'
                        ? 'bg-blue-500/15 border-blue-500/30 text-blue-300'
                        : 'bg-slate-800 border-slate-700 text-slate-300'
                    }`}>
                      {rec.source === 'gemini' ? `Gemini • ${rec.model_name}` : 'Deterministic Fallback'}
                    </span>
                    <span className="text-slate-500">{formatDate(rec.created_at)}</span>
                  </div>
                </div>

                <p className="text-sm text-slate-200 leading-relaxed">{rec.explanation}</p>

                {rec.business_impact && (
                  <div className="rounded-lg bg-amber-950/25 border border-amber-500/20 p-3 text-xs text-amber-100">
                    <strong className="text-amber-300">
                      {rec.recommendation_type === 'audit_summary' ? 'Key Risks: ' : 'Business Impact: '}
                    </strong>
                    {rec.business_impact}
                  </div>
                )}

                {rec.remediation_steps.length > 0 && (
                  <div>
                    <p className="text-[11px] uppercase tracking-wider text-slate-500 mb-1.5">
                      {rec.recommendation_type === 'audit_summary' ? 'Prioritized Actions' : 'Remediation Steps'}
                    </p>
                    <ol className="list-decimal pl-5 space-y-1 text-xs text-slate-300">
                      {rec.remediation_steps.map((s, idx) => (
                        <li key={idx}>{s}</li>
                      ))}
                    </ol>
                  </div>
                )}

                {rec.config_improvement && (
                  <pre className="rounded-lg bg-[#070b14] border border-slate-800 p-3 text-[11px] font-mono text-emerald-300 overflow-x-auto">
                    {rec.config_improvement}
                  </pre>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
