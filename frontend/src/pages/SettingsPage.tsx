import React, { useEffect, useState } from 'react';
import { ShieldCheck, Sparkles, Database, Lock, AlertTriangle } from 'lucide-react';
import { extractApiError, systemApi } from '../services/api';
import { useToast } from '../hooks/useToast';
import type { SettingsInfo } from '../types';
import { LoadingSpinner } from '../components/Feedback';

export const SettingsPage: React.FC = () => {
  const { showToast } = useToast();
  const [settings, setSettings] = useState<SettingsInfo | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    systemApi
      .settings()
      .then(setSettings)
      .catch((err) => showToast(extractApiError(err), 'error'))
      .finally(() => setLoading(false));
  }, [showToast]);

  if (loading || !settings) return <LoadingSpinner label="Loading platform settings..." />;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white">Platform Settings &amp; Security Controls</h2>
        <p className="text-sm text-slate-400">
          Environment-backed runtime configuration (API keys are never exposed to the frontend).
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="cyber-card p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Database className="h-4 w-4 text-blue-400" />
            Core Runtime
          </div>
          <dl className="space-y-2.5 text-xs">
            <div className="flex justify-between gap-2"><dt className="text-slate-400">Application</dt><dd className="text-slate-200 font-medium text-right">{settings.app_name}</dd></div>
            <div className="flex justify-between gap-2"><dt className="text-slate-400">Version</dt><dd className="text-slate-200 font-mono">{settings.app_version}</dd></div>
            <div className="flex justify-between gap-2"><dt className="text-slate-400">Environment</dt><dd className="text-slate-200 uppercase">{settings.environment}</dd></div>
            <div className="flex justify-between gap-2"><dt className="text-slate-400">Database</dt><dd className="text-slate-200">{settings.database_backend}</dd></div>
            <div className="flex justify-between gap-2"><dt className="text-slate-400">Allowed Uploads</dt><dd className="text-slate-200 font-mono">{settings.allowed_extensions.join(', ')} (max {settings.max_upload_size_mb} MB)</dd></div>
            <div className="flex justify-between gap-2"><dt className="text-slate-400">Read-Only Auditing</dt><dd className="text-emerald-400 font-semibold">{settings.read_only_audit_mode ? 'Enabled' : 'Disabled'}</dd></div>
            <div className="flex justify-between gap-2"><dt className="text-slate-400">Auto-Connect Devices</dt><dd className="text-emerald-400 font-semibold">{settings.device_auto_connect ? 'Enabled' : 'Disabled (Safe)'}</dd></div>
          </dl>
        </div>

        <div className="cyber-card p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Sparkles className="h-4 w-4 text-violet-400" />
            Google Gemini AI Integration
          </div>
          <dl className="space-y-2.5 text-xs">
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">API Key Status</dt>
              <dd className={settings.gemini_configured ? 'text-emerald-400 font-semibold' : 'text-amber-300 font-semibold'}>
                {settings.gemini_configured ? 'Configured via Backend ENV' : 'Not Set (Deterministic Fallback Active)'}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Configured Model</dt>
              <dd className="text-blue-300 font-mono">{settings.gemini_model}</dd>
            </div>
          </dl>
          <p className="text-[11px] text-slate-400 rounded-lg bg-[#070b14] border border-slate-800 p-3 leading-relaxed">
            Set <code className="text-blue-300">GEMINI_API_KEY</code> and optionally <code className="text-blue-300">GEMINI_MODEL</code> inside{' '}
            <code className="text-slate-300">backend/.env</code> and restart the API server to enable live Gemini analysis.
          </p>
        </div>
      </div>

      <div className="cyber-card p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <Lock className="h-4 w-4 text-emerald-400" />
          Enforced AI &amp; Security Guardrails
        </div>
        <ul className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs text-slate-300">
          {settings.ai_guardrails.map((g, i) => (
            <li key={i} className="flex items-start gap-2 rounded-lg bg-[#070b14] border border-slate-800/80 p-3">
              <ShieldCheck className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
              <span>{g}</span>
            </li>
          ))}
        </ul>
      </div>

      <div className="cyber-card p-5 space-y-2">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <AlertTriangle className="h-4 w-4 text-amber-400" />
          Risk Scoring Formula &amp; Compliance Disclaimer
        </div>
        <p className="text-xs text-slate-300 font-mono bg-[#070b14] border border-slate-800 rounded-lg p-3 leading-relaxed">
          {settings.risk_formula_description}
        </p>
        <p className="text-xs text-slate-400 pt-1">{settings.framework_notice}</p>
      </div>
    </div>
  );
};
