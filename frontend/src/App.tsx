import { Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom'

import { AuthProvider, useAuth } from './components/AuthProvider'
import { AppLayout } from './components/AppLayout'
import { SystemHealthPage } from './pages/SystemHealthPage'
import { DataProductsPage } from './pages/DataProductsPage'
import { SourcesPage } from './pages/SourcesPage'
import { DiscoveryPage } from './pages/DiscoveryPage'
import { DashboardPage } from './pages/DashboardPage'
import { EventsPage } from './pages/EventsPage'
import { LoginPage } from './pages/LoginPage'
import { ForgotPasswordPage } from './pages/ForgotPasswordPage'
import { ResetPasswordPage } from './pages/ResetPasswordPage'
import { AlertsPage } from './pages/AlertsPage'
import { AssetsPage } from './pages/AssetsPage'
import { ReportsPage } from './pages/ReportsPage'
import { SettingsPage } from './pages/SettingsPage'
import { UserManagementPage } from './pages/UserManagementPage'
import { UserPreferencesProvider } from './components/UserPreferences'
import { QualityPage } from './pages/QualityPage'
import { PermissionsPage } from './pages/PermissionsPage'
import { HandoffPage } from './pages/HandoffPage'

/** خريطة مسارات الواجهة المحمية بالمصادقة. */
function ProtectedLayout() {
  const { session } = useAuth()
  const location = useLocation()

  if (!session) {
    return <Navigate to="/login" replace state={{ from: location }} />
  }

  return (
    <AppLayout>
      <Outlet />
    </AppLayout>
  )
}

function LoginRoute() {
  const { session } = useAuth()
  return session ? <Navigate to="/dashboard" replace /> : <LoginPage />
}

export default function App() {
  return (
    <AuthProvider>
      <UserPreferencesProvider>
        <Routes>
          <Route path="/login" element={<LoginRoute />} />
          <Route path="/forgot-password" element={<ForgotPasswordPage />} />
          <Route path="/reset-password" element={<ResetPasswordPage />} />
          <Route element={<ProtectedLayout />}>
            <Route path="/" element={<Navigate to="/dashboard" replace />} />
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route path="/events" element={<EventsPage />} />
            <Route path="/alerts" element={<AlertsPage />} />
            <Route path="/assets" element={<AssetsPage />} />
            <Route path="/sources" element={<SourcesPage />} />
            <Route path="/discovery" element={<DiscoveryPage />} />
            <Route path="/quality" element={<QualityPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/data-products" element={<DataProductsPage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="/admin/users" element={<UserManagementPage />} />
            <Route path="/admin/permissions" element={<PermissionsPage />} />
            <Route path="/handoff" element={<HandoffPage />} />
            <Route path="/system/health" element={<SystemHealthPage />} />
            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Route>
        </Routes>
      </UserPreferencesProvider>
    </AuthProvider>
  )
}
