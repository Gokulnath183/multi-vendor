import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './hooks/useAuth';
import { ToastProvider } from './hooks/useToast';
import { AppLayout } from './layouts/AppLayout';
import { LoadingSpinner } from './components/Feedback';
import { LoginPage } from './pages/LoginPage';
import { DashboardPage } from './pages/DashboardPage';
import { DevicesPage } from './pages/DevicesPage';
import { ConfigUploadPage } from './pages/ConfigUploadPage';
import { SecurityAuditsPage } from './pages/SecurityAuditsPage';
import { ComplianceRulesPage } from './pages/ComplianceRulesPage';
import { AiAnalystPage } from './pages/AiAnalystPage';
import { AuditHistoryPage } from './pages/AuditHistoryPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';

const ProtectedRoutes: React.FC = () => {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-[#070b14] flex items-center justify-center">
        <LoadingSpinner label="Verifying secure session..." />
      </div>
    );
  }
  if (!user) return <LoginPage />;

  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/devices" element={<DevicesPage />} />
        <Route path="/upload" element={<ConfigUploadPage />} />
        <Route path="/audits" element={<SecurityAuditsPage />} />
        <Route path="/rules" element={<ComplianceRulesPage />} />
        <Route path="/ai-analyst" element={<AiAnalystPage />} />
        <Route path="/history" element={<AuditHistoryPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
};

export const App: React.FC = () => {
  return (
    <ToastProvider>
      <AuthProvider>
        <BrowserRouter>
          <ProtectedRoutes />
        </BrowserRouter>
      </AuthProvider>
    </ToastProvider>
  );
};

export default App;
