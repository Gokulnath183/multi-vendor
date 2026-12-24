import React, { useState } from 'react';
import { Shield, Lock, Mail, User as UserIcon, ArrowRight, CheckCircle2 } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { extractApiError } from '../services/api';

export const LoginPage: React.FC = () => {
  const { login, register } = useAuth();
  const { showToast } = useToast();
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('analyst@netsec-audit.com');
  const [password, setPassword] = useState('AuditSecure!2026');
  const [fullName, setFullName] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError('');
    try {
      if (mode === 'login') {
        await login(email.trim(), password);
        showToast('Signed in to NetGuard AI Compliance Auditor.', 'success');
      } else {
        await register(email.trim(), fullName.trim(), password);
        showToast('Account created successfully.', 'success');
      }
    } catch (err) {
      const msg = extractApiError(err);
      setError(msg);
      showToast(msg, 'error');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#060a13] flex items-center justify-center p-4">
      <div className="w-full max-w-5xl grid grid-cols-1 lg:grid-cols-2 gap-8 items-center">
        {/* Left brand panel */}
        <div className="hidden lg:flex flex-col justify-between p-4 space-y-8">
          <div>
            <div className="flex items-center gap-3 mb-8">
              <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-to-br from-blue-600 to-violet-600 shadow-lg shadow-blue-900/50">
                <Shield className="h-7 w-7 text-white" />
              </div>
              <div>
                <h2 className="text-xl font-bold text-white tracking-tight">NetGuard AI</h2>
                <p className="text-xs text-blue-300">Enterprise Network Security Auditor</p>
              </div>
            </div>

            <h1 className="text-3xl font-bold text-white leading-tight tracking-tight">
              AI-Driven Multi-Vendor Network Security Compliance Auditor
            </h1>
            <p className="mt-4 text-sm text-slate-400 leading-relaxed">
              Deterministic, read-only configuration auditing for Cisco IOS and Fortinet FortiGate infrastructure—paired
              with Google Gemini risk explanations and executive PDF reporting.
            </p>
          </div>

          <div className="space-y-3">
            {[
              'Common normalized schema across Cisco IOS & FortiOS',
              'Deterministic CIS / NIST-referenced rules (AI never alters verdicts)',
              'Transparent severity-weighted risk scoring & source line evidence',
              'Downloadable ReportLab PDF compliance reports',
            ].map((text) => (
              <div key={text} className="flex items-center gap-2.5 text-sm text-slate-300">
                <CheckCircle2 className="h-4 w-4 text-blue-400 shrink-0" />
                <span>{text}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Right auth card */}
        <div className="cyber-card p-7 sm:p-9 max-w-md w-full mx-auto">
          <div className="flex items-center gap-3 mb-6 lg:hidden">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600 to-violet-600">
              <Shield className="h-5 w-5 text-white" />
            </div>
            <div>
              <p className="font-bold text-white">NetGuard AI</p>
              <p className="text-xs text-slate-400">Network Security Compliance Auditor</p>
            </div>
          </div>

          <div className="flex rounded-lg bg-slate-900/90 border border-slate-800 p-1 mb-6">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError('');
              }}
              className={`flex-1 rounded-md py-2 text-xs font-semibold transition-colors cursor-pointer ${
                mode === 'login' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError('');
                setEmail('');
                setPassword('');
              }}
              className={`flex-1 rounded-md py-2 text-xs font-semibold transition-colors cursor-pointer ${
                mode === 'register' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Create Account
            </button>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {error && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 px-3.5 py-2.5 text-xs text-rose-200">
                {error}
              </div>
            )}

            {mode === 'register' && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
                <div className="relative">
                  <UserIcon className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    className="cyber-input pl-9"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Mercer"
                    required
                  />
                </div>
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Email Address</label>
              <div className="relative">
                <Mail className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="email"
                  className="cyber-input pl-9"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@netsec-audit.com"
                  required
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
              <div className="relative">
                <Lock className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="password"
                  className="cyber-input pl-9"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  minLength={mode === 'register' ? 8 : 1}
                  required
                />
              </div>
            </div>

            <button type="submit" disabled={submitting} className="btn-primary w-full py-2.5 mt-2">
              {submitting ? 'Authenticating...' : mode === 'login' ? 'Sign In to Dashboard' : 'Register Analyst Account'}
              <ArrowRight className="h-4 w-4" />
            </button>
          </form>

          {mode === 'login' && (
            <div className="mt-6 rounded-lg border border-blue-500/20 bg-blue-950/25 p-3.5 text-xs text-slate-300">
              <p className="font-semibold text-blue-300 mb-1">Demo Analyst Credentials</p>
              <p className="font-mono text-[11px] text-slate-300">analyst@netsec-audit.com</p>
              <p className="font-mono text-[11px] text-slate-400">AuditSecure!2026</p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
