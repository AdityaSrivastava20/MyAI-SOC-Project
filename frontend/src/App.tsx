import React, { useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './auth/AuthContext';
import { ThemeProvider } from './theme/ThemeContext';
import { ProtectedRoute } from './auth/ProtectedRoute';
import { Navbar } from './components/common/Navbar';
import { Sidebar } from './components/common/Sidebar';
import { NotificationPopup } from './components/alerts/NotificationPopup';
import { Ambient3DBackdrop } from './components/visuals/Ambient3DBackdrop';
import { connectAlertSocket, LiveAlertMessage } from './services/websocket';
import { MainDashboard } from './dashboards/MainDashboard';
import { SOCOverview } from './dashboards/SOCOverview';
import { Login } from './pages/auth/Login';
import { Register } from './pages/auth/Register';
import { ForgotPassword } from './pages/auth/ForgotPassword';
import { PersonalDashboard } from './pages/personal/PersonalDashboard';
import { URLScanner } from './pages/personal/URLScanner';
import { FileScanner } from './pages/personal/FileScanner';
import { SecurityAlerts } from './pages/personal/SecurityAlerts';
import { SecurityHistory } from './pages/personal/SecurityHistory';
import { EnterpriseDashboard } from './pages/enterprise/EnterpriseDashboard';
import { OrganizationSettings } from './pages/enterprise/OrganizationSettings';
import { Users } from './pages/enterprise/Users';
import { Devices } from './pages/enterprise/Devices';
import { Alerts } from './pages/enterprise/Alerts';
import { Incidents } from './pages/enterprise/Incidents';
import { Investigation } from './pages/enterprise/Investigation';

const AppShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user } = useAuth();
  const [liveAlert, setLiveAlert] = useState<LiveAlertMessage | null>(null);

  useEffect(() => {
    if (!user) return;
    return connectAlertSocket((msg) => setLiveAlert(msg));
  }, [user]);

  return (
    <div className="relative min-h-screen overflow-hidden text-slate-100" style={{ backgroundColor: 'var(--soc-bg)' }}>
      <Ambient3DBackdrop />
      <Navbar />
      <div className="relative z-10 flex min-h-[calc(100vh-3.5rem)]">
        <Sidebar />
        <main className="flex-1 overflow-y-auto p-6">{children}</main>
      </div>
      <NotificationPopup item={liveAlert} onDismiss={() => setLiveAlert(null)} />
    </div>
  );
};

export const App: React.FC = () => (
  <ThemeProvider>
    <AuthProvider>
      <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/register" element={<Register />} />
        <Route path="/forgot-password" element={<ForgotPassword />} />

        <Route
          path="/"
          element={
            <ProtectedRoute>
              <MainDashboard />
            </ProtectedRoute>
          }
        />

        <Route
          path="/personal"
          element={
            <ProtectedRoute>
              <AppShell><PersonalDashboard /></AppShell>
            </ProtectedRoute>
          }
        />
        <Route
          path="/personal/url-scanner"
          element={
            <ProtectedRoute>
              <AppShell><URLScanner /></AppShell>
            </ProtectedRoute>
          }
        />
        <Route
          path="/personal/file-scanner"
          element={
            <ProtectedRoute>
              <AppShell><FileScanner /></AppShell>
            </ProtectedRoute>
          }
        />
        <Route
          path="/personal/alerts"
          element={
            <ProtectedRoute>
              <AppShell><SecurityAlerts /></AppShell>
            </ProtectedRoute>
          }
        />
        <Route
          path="/personal/history"
          element={
            <ProtectedRoute>
              <AppShell><SecurityHistory /></AppShell>
            </ProtectedRoute>
          }
        />

        <Route
          path="/enterprise"
          element={
            <ProtectedRoute allowedRoles={['SUPER_ADMIN', 'ORGANIZATION_ADMIN', 'SECURITY_ANALYST']}>
              <AppShell><EnterpriseDashboard /></AppShell>
            </ProtectedRoute>
          }
        />
        <Route
          path="/soc"
          element={
            <ProtectedRoute allowedRoles={['SUPER_ADMIN', 'ORGANIZATION_ADMIN', 'SECURITY_ANALYST']}>
              <AppShell><SOCOverview /></AppShell>
            </ProtectedRoute>
          }
        />
        <Route
          path="/enterprise/alerts"
          element={
            <ProtectedRoute allowedRoles={['SUPER_ADMIN', 'ORGANIZATION_ADMIN', 'SECURITY_ANALYST']}>
              <AppShell><Alerts /></AppShell>
            </ProtectedRoute>
          }
        />
        <Route
          path="/enterprise/incidents"
          element={
            <ProtectedRoute allowedRoles={['SUPER_ADMIN', 'ORGANIZATION_ADMIN', 'SECURITY_ANALYST']}>
              <AppShell><Incidents /></AppShell>
            </ProtectedRoute>
          }
        />
        <Route
          path="/enterprise/investigation"
          element={
            <ProtectedRoute allowedRoles={['SUPER_ADMIN', 'ORGANIZATION_ADMIN', 'SECURITY_ANALYST']}>
              <AppShell><Investigation /></AppShell>
            </ProtectedRoute>
          }
        />
        <Route
          path="/enterprise/devices"
          element={
            <ProtectedRoute allowedRoles={['SUPER_ADMIN', 'ORGANIZATION_ADMIN', 'SECURITY_ANALYST']}>
              <AppShell><Devices /></AppShell>
            </ProtectedRoute>
          }
        />
        <Route
          path="/enterprise/users"
          element={
            <ProtectedRoute allowedRoles={['SUPER_ADMIN', 'ORGANIZATION_ADMIN']}>
              <AppShell><Users /></AppShell>
            </ProtectedRoute>
          }
        />
        <Route
          path="/enterprise/settings"
          element={
            <ProtectedRoute allowedRoles={['SUPER_ADMIN', 'ORGANIZATION_ADMIN']}>
              <AppShell><OrganizationSettings /></AppShell>
            </ProtectedRoute>
          }
        />

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  </AuthProvider>
</ThemeProvider>
);

export default App;
