import React, { createContext, useCallback, useContext, useState } from 'react';
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';

type ToastType = 'success' | 'error' | 'info' | 'warning';

interface ToastItem {
  id: number;
  type: ToastType;
  message: string;
}

interface ToastContextValue {
  showToast: (message: string, type?: ToastType) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export const ToastProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const showToast = useCallback((message: string, type: ToastType = 'info') => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev, { id, type, message }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4200);
  }, []);

  const dismiss = (id: number) => setToasts((prev) => prev.filter((t) => t.id !== id));

  const styles: Record<ToastType, { border: string; icon: React.ReactNode }> = {
    success: { border: 'border-emerald-500/40 bg-emerald-950/85 text-emerald-100', icon: <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" /> },
    error: { border: 'border-rose-500/40 bg-rose-950/85 text-rose-100', icon: <XCircle className="h-4 w-4 text-rose-400 shrink-0" /> },
    warning: { border: 'border-amber-500/40 bg-amber-950/85 text-amber-100', icon: <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0" /> },
    info: { border: 'border-blue-500/40 bg-slate-900/95 text-blue-100', icon: <Info className="h-4 w-4 text-blue-400 shrink-0" /> },
  };

  return (
    <ToastContext.Provider value={{ showToast }}>
      {children}
      <div className="fixed bottom-5 right-5 z-50 flex flex-col gap-2.5 max-w-sm w-full pointer-events-none px-4 sm:px-0">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`pointer-events-auto flex items-start gap-2.5 rounded-xl border px-4 py-3 shadow-2xl backdrop-blur-md text-sm ${styles[t.type].border}`}
          >
            <div className="mt-0.5">{styles[t.type].icon}</div>
            <p className="flex-1 leading-snug">{t.message}</p>
            <button onClick={() => dismiss(t.id)} className="text-slate-400 hover:text-white cursor-pointer" aria-label="Dismiss">
              <X className="h-4 w-4" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
};

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used within ToastProvider');
  return ctx;
}
