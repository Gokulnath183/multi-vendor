import React, { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  LayoutDashboard,
  Server,
  UploadCloud,
  ShieldCheck,
  BookOpenCheck,
  Sparkles,
  History,
  FileText,
  Settings,
  LogOut,
  Menu,
  X,
  Shield,
} from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { systemApi } from '../services/api';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/devices', label: 'Devices', icon: Server },
  { to: '/upload', label: 'Configuration Upload', icon: UploadCloud },
  { to: '/audits', label: 'Security Audits', icon: ShieldCheck },
  { to: '/rules', label: 'Compliance Rules', icon: BookOpenCheck },
  { to: '/ai-analyst', label: 'AI Security Analyst', icon: Sparkles },
  { to: '/history', label: 'Audit History', icon: History },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export const AppLayout: React.FC = () => {
  const { user, logout } = useAuth();
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [geminiReady, setGeminiReady] = useState<boolean | null>(null);

  useEffect(() => {
    systemApi
      .health()
      .then((h) => setGeminiReady(h.gemini_configured))
      .catch(() => setGeminiReady(null));
  }, []);

  useEffect(() => {
    setSidebarOpen(false);
  }, [location.pathname]);

  const currentNav = NAV_ITEMS.find((item) =>
    item.to === '/' ? location.pathname === '/' : location.pathname.startsWith(item.to)
  );

  const SidebarContent = (
    <div className="flex h-full flex-col bg-[#0a101d] border-r border-slate-800/80">
      <div className="flex items-center gap-3 px-5 py-5 border-b border-slate-800/70">
        <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600 to-violet-600 shadow-lg shadow-blue-900/40">
          <Shield className="h-5 w-5 text-white" />
        </div>
        <div className="min-w-0">
          <p className="text-sm font-bold tracking-tight text-white truncate">NetGuard AI</p>
          <p className="text-[11px] text-slate-400 truncate">Compliance Auditor</p>
        </div>
        <button
          onClick={() => setSidebarOpen(false)}
          className="ml-auto lg:hidden text-slate-400 hover:text-white cursor-pointer"
          aria-label="Close sidebar"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
        {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === '/'}
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium transition-colors ${
                isActive
                  ? 'bg-gradient-to-r from-blue-600/25 to-violet-600/15 text-white border border-blue-500/30'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
              }`
            }
          >
            <Icon className="h-4 w-4 shrink-0" />
            <span className="truncate">{label}</span>
          </NavLink>
        ))}
      </nav>

      <div className="border-t border-slate-800/70 p-4 space-y-3">
        <div className="rounded-lg bg-slate-900/80 border border-slate-800 px-3 py-2.5 text-[11px] text-slate-400">
          <div className="flex items-center justify-between">
            <span>Audit Mode</span>
            <span className="font-semibold text-emerald-400">Read-Only</span>
          </div>
          <div className="flex items-center justify-between mt-1">
            <span>AI Engine</span>
            <span className={`font-semibold ${geminiReady ? 'text-blue-400' : 'text-violet-300'}`}>
              {geminiReady === null ? 'Checking...' : geminiReady ? 'Gemini Live' : 'Fallback Mode'}
            </span>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2 px-1">
          <div className="min-w-0">
            <p className="text-xs font-medium text-slate-200 truncate">{user?.full_name}</p>
            <p className="text-[11px] text-slate-500 truncate">{user?.email}</p>
          </div>
          <button
            onClick={logout}
            className="rounded-lg p-2 text-slate-400 hover:text-rose-300 hover:bg-rose-950/40 transition-colors cursor-pointer"
            title="Sign out"
            aria-label="Sign out"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#070b14]">
      {/* Desktop sidebar */}
      <aside className="hidden lg:block lg:w-64 lg:shrink-0 lg:sticky lg:top-0 lg:h-screen">
        {SidebarContent}
      </aside>

      {/* Mobile drawer */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/70" onClick={() => setSidebarOpen(false)} />
          <aside className="relative w-64 max-w-[82vw] h-full z-10">{SidebarContent}</aside>
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 flex items-center justify-between h-16 px-4 sm:px-6 lg:px-8 bg-[#090f1d]/85 backdrop-blur-md border-b border-slate-800/70">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden rounded-lg p-2 text-slate-300 hover:bg-slate-800 cursor-pointer"
              aria-label="Open menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <h1 className="text-base sm:text-lg font-semibold text-white truncate">
              {currentNav?.label || 'Compliance Auditor'}
            </h1>
          </div>
          <div className="hidden sm:flex items-center gap-2 text-xs text-slate-400">
            <span className="rounded-full bg-blue-500/10 border border-blue-500/25 px-3 py-1 text-blue-300 font-medium">
              Cisco IOS &bull; Fortinet FortiGate
            </span>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
