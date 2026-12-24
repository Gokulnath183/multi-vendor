import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Server,
  ShieldCheck,
  Percent,
  AlertOctagon,
  AlertTriangle,
  Activity,
  ArrowRight,
  UploadCloud,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  PieChart,
  Pie,
  Cell,
  LineChart,
  Line,
  Legend,
} from 'recharts';
import { dashboardApi, extractApiError } from '../services/api';
import type { DashboardData } from '../types';
import { StatCard } from '../components/StatCard';
import { LoadingSpinner, EmptyState } from '../components/Feedback';
import { SeverityBadge } from '../components/SeverityBadge';
import { complianceColor, formatDate, riskColor, vendorLabel } from '../utils/format';

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#f43f5e',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#3b82f6',
};

const RESULT_COLORS: Record<string, string> = {
  PASS: '#10b981',
  FAIL: '#f43f5e',
  WARNING: '#f59e0b',
  UNKNOWN: '#8b5cf6',
};

const TOOLTIP_STYLE = {
  backgroundColor: '#0f172a',
  border: '1px solid rgba(148,163,184,0.2)',
  borderRadius: '0.625rem',
  color: '#f8fafc',
  fontSize: '12px',
};

export const DashboardPage: React.FC = () => {
  const navigate = useNavigate();
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    dashboardApi
      .get()
      .then(setData)
      .catch((err) => setError(extractApiError(err)))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <LoadingSpinner label="Loading live security posture metrics..." />;
  if (error || !data) {
    return (
      <EmptyState
        icon={<AlertTriangle className="h-6 w-6 text-rose-400" />}
        title="Unable to load dashboard"
        description={error || 'No backend data returned.'}
      />
    );
  }

  const { cards, charts, recent_activities } = data;

  return (
    <div className="space-y-6">
      {/* Header banner */}
      <div className="cyber-card p-5 sm:p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">Security Compliance Overview</h2>
          <p className="mt-1 text-sm text-slate-400">
            Live posture computed strictly from SQLite deterministic audit records across Cisco IOS &amp; Fortinet FortiGate.
          </p>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          <button onClick={() => navigate('/upload')} className="btn-primary">
            <UploadCloud className="h-4 w-4" />
            Upload Config
          </button>
          <button onClick={() => navigate('/audits')} className="btn-secondary">
            View Audits
          </button>
        </div>
      </div>

      {/* KPI cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-4">
        <StatCard
          title="Total Network Devices"
          value={cards.total_devices}
          subtitle={`${cards.audited_devices} audited at least once`}
          icon={<Server className="h-5 w-5" />}
          accent="blue"
        />
        <StatCard
          title="Audited Devices"
          value={cards.audited_devices}
          subtitle={`${cards.total_audits} total audit sessions recorded`}
          icon={<ShieldCheck className="h-5 w-5" />}
          accent="violet"
        />
        <StatCard
          title="Overall Compliance"
          value={`${cards.overall_compliance.toFixed(1)}%`}
          subtitle={`Average risk score: ${cards.average_risk_score.toFixed(1)} / 100`}
          icon={<Percent className="h-5 w-5" />}
          accent="emerald"
        />
        <StatCard
          title="Critical Findings"
          value={cards.critical_findings}
          subtitle="Active FAIL/WARNING critical checks"
          icon={<AlertOctagon className="h-5 w-5" />}
          accent="rose"
        />
        <StatCard
          title="High-Risk Findings"
          value={cards.high_findings}
          subtitle="Priority remediation queue"
          icon={<AlertTriangle className="h-5 w-5" />}
          accent="amber"
        />
        <StatCard
          title="Recent Audit Runs"
          value={recent_activities.length}
          subtitle="Latest assessments shown below"
          icon={<Activity className="h-5 w-5" />}
          accent="blue"
        />
      </div>

      {/* Charts grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="cyber-card p-5">
          <div className="mb-4">
            <h3 className="text-sm font-semibold text-white">Compliance by Vendor (%)</h3>
            <p className="text-xs text-slate-400">Average compliance percentage across latest audits per device</p>
          </div>
          <div className="h-64">
            {charts.compliance_by_vendor.length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-slate-500">No audits yet</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.compliance_by_vendor} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" />
                  <XAxis dataKey="vendor" stroke="#94a3b8" fontSize={12} />
                  <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={12} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Bar dataKey="compliance" name="Compliance %" radius={[8, 8, 0, 0]} maxBarSize={64}>
                    {charts.compliance_by_vendor.map((entry, idx) => (
                      <Cell key={entry.vendor} fill={idx % 2 === 0 ? '#3b82f6' : '#8b5cf6'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="cyber-card p-5">
          <div className="mb-4">
            <h3 className="text-sm font-semibold text-white">Security Findings by Severity</h3>
            <p className="text-xs text-slate-400">Active FAIL &amp; WARNING findings across latest device audits</p>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts.findings_by_severity} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" />
                <XAxis dataKey="severity" stroke="#94a3b8" fontSize={12} />
                <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={12} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Bar dataKey="count" name="Findings" radius={[8, 8, 0, 0]} maxBarSize={56}>
                  {charts.findings_by_severity.map((entry) => (
                    <Cell key={entry.severity} fill={SEVERITY_COLORS[entry.severity] || '#3b82f6'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-card p-5">
          <div className="mb-4">
            <h3 className="text-sm font-semibold text-white">Audit History Trend</h3>
            <p className="text-xs text-slate-400">Compliance % vs Risk Score across recent assessments</p>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={charts.audit_history} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" />
                <XAxis dataKey="label" stroke="#94a3b8" fontSize={11} />
                <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={12} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
                <Line type="monotone" dataKey="compliance" name="Compliance %" stroke="#3b82f6" strokeWidth={2.5} dot={{ r: 4 }} />
                <Line type="monotone" dataKey="risk_score" name="Risk Score" stroke="#f43f5e" strokeWidth={2.5} dot={{ r: 4 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-card p-5">
          <div className="mb-4">
            <h3 className="text-sm font-semibold text-white">Pass vs Fail Comparison</h3>
            <p className="text-xs text-slate-400">Breakdown of deterministic rule verdicts (UNKNOWN never auto-passes)</p>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={charts.pass_vs_fail}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={56}
                  outerRadius={88}
                  paddingAngle={3}
                >
                  {charts.pass_vs_fail.map((entry) => (
                    <Cell key={entry.name} fill={RESULT_COLORS[entry.name] || '#64748b'} />
                  ))}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Recent Audit Activities */}
      <div className="cyber-card overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800/70">
          <div>
            <h3 className="text-sm font-semibold text-white">Recent Audit Activities</h3>
            <p className="text-xs text-slate-400">Click any row to inspect detailed findings and evidence</p>
          </div>
          <button onClick={() => navigate('/history')} className="btn-secondary text-xs py-1.5 px-3">
            Full History <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-900/70 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-5 py-3">Hostname</th>
                <th className="px-5 py-3">Vendor</th>
                <th className="px-5 py-3">Compliance</th>
                <th className="px-5 py-3">Risk Score</th>
                <th className="px-5 py-3">Rating</th>
                <th className="px-5 py-3">Crit / High</th>
                <th className="px-5 py-3">Audited At</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {recent_activities.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-5 py-8 text-center text-slate-400">
                    No audits recorded yet. Upload a configuration to run your first assessment.
                  </td>
                </tr>
              ) : (
                recent_activities.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => navigate(`/audits?id=${a.id}`)}
                    className="hover:bg-slate-800/40 cursor-pointer transition-colors"
                  >
                    <td className="px-5 py-3.5 font-medium text-white font-mono text-xs">{a.hostname}</td>
                    <td className="px-5 py-3.5 text-slate-300">{vendorLabel(a.vendor)}</td>
                    <td className={`px-5 py-3.5 font-semibold tabular-nums ${complianceColor(a.compliance_percentage)}`}>
                      {a.compliance_percentage.toFixed(1)}%
                    </td>
                    <td className={`px-5 py-3.5 font-semibold tabular-nums ${riskColor(a.risk_score)}`}>
                      {a.risk_score.toFixed(1)}
                    </td>
                    <td className="px-5 py-3.5"><SeverityBadge severity={a.risk_rating} /></td>
                    <td className="px-5 py-3.5 text-slate-300 tabular-nums">
                      <span className="text-rose-400 font-semibold">{a.critical_findings}</span>
                      {' / '}
                      <span className="text-orange-400 font-semibold">{a.high_findings}</span>
                    </td>
                    <td className="px-5 py-3.5 text-xs text-slate-400">{formatDate(a.created_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
