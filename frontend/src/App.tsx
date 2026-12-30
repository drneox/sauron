// Copyright 2026 Carlos Ganoza
// SPDX-License-Identifier: Apache-2.0
import { Suspense, lazy, useEffect, useState, type ComponentType } from 'react'
import { useTranslation } from 'react-i18next'
import { useAppVersion } from './version'
import { Navigate, NavLink, Route, Routes, useLocation, useNavigate, useParams } from 'react-router-dom'
import { ScanReport, Company } from './types/report'
import { AuthUser, LoginResponse, clearToken, setToken, setUnauthorizedHandler } from './auth'
import LoginView from './components/LoginView'
import ChangePasswordModal from './components/ChangePasswordModal'
import ErrorBoundary from './components/ErrorBoundary'
import { SkeletonCard, SkeletonTiles } from './components/ui'
import axios from 'axios'
import clsx from 'clsx'
import {
  Bot,
  Building2,
  ClipboardCheck,
  ChevronDown,
  History,
  KeyRound,
  Languages,
  LayoutDashboard,
  LogOut,
  ScanSearch,
  ScrollText,
  Settings,
  Users,
} from 'lucide-react'

// Every screen is its own chunk: the first load downloads the shell and the screen opened, not the whole app
const NewScanView = lazy(() => import('./components/NewScanView'))
const ScanProgress = lazy(() => import('./components/ScanProgress'))
const ReportView = lazy(() => import('./components/ReportView'))
const ScanHistory = lazy(() => import('./components/ScanHistory'))
const CompaniesView = lazy(() => import('./components/CompaniesView'))
const CompanyReportView = lazy(() => import('./components/CompanyReportView'))
const RemediationView = lazy(() => import('./components/RemediationView'))
const GlobalDashboard = lazy(() => import('./components/GlobalDashboard'))
const AssetDetailView = lazy(() => import('./components/AssetDetailView'))
const AgentScanView = lazy(() => import('./components/AgentScanView'))
const ChatView = lazy(() => import('./components/ChatView'))
const UsersView = lazy(() => import('./components/UsersView'))
const SettingsView = lazy(() => import('./components/SettingsView'))
const AuditView = lazy(() => import('./components/AuditView'))

interface NavItem {
  to: string
  label: string
  icon: ComponentType<{ className?: string }>
}

type CompanyState =
  | { status: 'loading' }
  | { status: 'error' }
  | { status: 'ok'; company: Company }

// Resolve a company by route id from /api/companies (first load shows a
// "resolving…" state; unknown ids get a friendly 404).
function useCompany(companyId: string | undefined): CompanyState {
  const [state, setState] = useState<CompanyState>({ status: 'loading' })
  useEffect(() => {
    let cancelled = false
    setState({ status: 'loading' })
    axios.get<Company[]>('/api/companies')
      .then(({ data }) => {
        if (cancelled) return
        const company = data.find((c) => String(c.id) === companyId)
        setState(company ? { status: 'ok', company } : { status: 'error' })
      })
      .catch(() => {
        if (!cancelled) setState({ status: 'error' })
      })
    return () => { cancelled = true }
  }, [companyId])
  return state
}

function ResolvingCompany() {
  const { t } = useTranslation()
  return (
    <div className="space-y-4" role="status" aria-label={t('nav.resolvingCompany')}>
      <SkeletonCard lines={2} />
      <SkeletonTiles />
    </div>
  )
}

function CompanyNotFound() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  return (
    <div className="max-w-md mx-auto card text-center space-y-3 mt-16">
      <h2 className="text-base font-semibold tracking-tight text-dark-100">{t('nav.companyNotFoundTitle')}</h2>
      <p className="text-dark-500 text-sm leading-relaxed">{t('nav.companyNotFoundBody')}</p>
      <div className="flex justify-center gap-2">
        <button onClick={() => navigate('/companies')} className="btn-secondary">
          {t('nav.companies')}
        </button>
      </div>
    </div>
  )
}

function ReadOnlyScanNotice() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  return (
    <div className="max-w-md mx-auto card text-center space-y-3 mt-16">
      <h2 className="text-base font-semibold tracking-tight text-dark-100">{t('nav.readOnlyTitle')}</h2>
      <p className="text-dark-500 text-sm leading-relaxed">
        {t('nav.readOnlyBody')}
      </p>
      <div className="flex justify-center gap-2">
        <button onClick={() => navigate('/history')} className="btn-secondary">
          {t('nav.history')}
        </button>
        <button onClick={() => navigate('/companies')} className="btn-secondary">
          {t('nav.companies')}
        </button>
      </div>
    </div>
  )
}

function ScanningPage() {
  const { scanId } = useParams<{ scanId: string }>()
  const navigate = useNavigate()
  if (!scanId) return <Navigate to="/" replace />
  return (
    <ScanProgress
      scanId={scanId}
      onComplete={(report) => navigate(`/report/${report.scan_id}`, { replace: true })}
    />
  )
}

function ReportPage({ readOnly }: { readOnly: boolean }) {
  const { scanId } = useParams<{ scanId: string }>()
  const navigate = useNavigate()
  const { t } = useTranslation()
  const [report, setReport] = useState<ScanReport | null>(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let cancelled = false
    setReport(null)
    setFailed(false)
    axios.get<ScanReport>(`/api/scan/${scanId}`)
      .then(({ data }) => { if (!cancelled) setReport(data) })
      .catch(() => { if (!cancelled) setFailed(true) })
    return () => { cancelled = true }
  }, [scanId])

  if (failed) {
    return (
      <div className="max-w-md mx-auto card text-center space-y-3 mt-16">
        <h2 className="text-base font-semibold tracking-tight text-dark-100">{t('nav.reportNotFoundTitle')}</h2>
        <p className="text-dark-500 text-sm leading-relaxed">{t('nav.reportNotFoundBody')}</p>
        <div className="flex justify-center gap-2">
          <button onClick={() => navigate('/history')} className="btn-secondary">
            {t('nav.history')}
          </button>
          <button onClick={() => navigate('/')} className="btn-secondary">
            {t('nav.newScan')}
          </button>
        </div>
      </div>
    )
  }
  if (!report) {
    return (
      <div className="space-y-4" role="status" aria-label={t('nav.reportLoading')}>
        <SkeletonCard lines={2} />
        <SkeletonCard lines={5} />
      </div>
    )
  }
  return (
    <ErrorBoundary>
      <ReportView report={report} onNewScan={() => navigate('/scan')} readOnly={readOnly} onRescanStarted={(id) => navigate(`/scanning/${id}`)} />
    </ErrorBoundary>
  )
}

function DashboardPage({ readOnly }: { readOnly: boolean }) {
  const navigate = useNavigate()
  return (
    <ErrorBoundary>
      <GlobalDashboard
        readOnly={readOnly}
        onGoToCompanies={() => navigate('/companies')}
        onOpenCompany={(c) => navigate(`/companies/${c.id}`)}
        onOpenCompanyReport={(c) => navigate(`/companies/${c.id}/report`)}
        onOpenRemediation={(c) => navigate(`/companies/${c.id}/remediations`)}
      />
    </ErrorBoundary>
  )
}

function CompaniesPage({ readOnly, isAdmin }: { readOnly: boolean; isAdmin: boolean }) {
  const navigate = useNavigate()
  return (
    <CompaniesView
      readOnly={readOnly}
      isAdmin={isAdmin}
      onScanStarted={(id) => navigate(`/scanning/${id}`)}
      onOpenDashboard={(c) => navigate(`/companies/${c.id}`)}
    />
  )
}

function CompanyDashboardPage({ readOnly }: { readOnly: boolean }) {
  const { companyId } = useParams<{ companyId: string }>()
  const navigate = useNavigate()
  const state = useCompany(companyId)
  if (state.status === 'loading') return <ResolvingCompany />
  if (state.status === 'error') return <CompanyNotFound />
  return (
    <ErrorBoundary>
      <GlobalDashboard
        readOnly={readOnly}
        onGoToCompanies={() => navigate('/companies')}
        onOpenCompany={(c) => navigate(`/companies/${c.id}`)}
        lockedCompany={state.company}
        onOpenCompanyReport={(c) => navigate(`/companies/${c.id}/report`)}
        onOpenRemediation={(c) => navigate(`/companies/${c.id}/remediations`)}
        onBack={() => navigate('/companies')}
      />
    </ErrorBoundary>
  )
}

function AssetDetailPage({ readOnly }: { readOnly: boolean }) {
  const { companyId, hostValue } = useParams<{ companyId: string; hostValue: string }>()
  const navigate = useNavigate()
  const state = useCompany(companyId)
  if (state.status === 'loading') return <ResolvingCompany />
  if (state.status === 'error') return <CompanyNotFound />
  return (
    <ErrorBoundary>
      <AssetDetailView
        company={state.company}
        hostValue={hostValue ?? ''}
        readOnly={readOnly}
        onBack={() => navigate(`/companies/${state.company.id}`)}
      />
    </ErrorBoundary>
  )
}

function CompanyReportPage() {
  const { companyId } = useParams<{ companyId: string }>()
  const navigate = useNavigate()
  const state = useCompany(companyId)
  if (state.status === 'loading') return <ResolvingCompany />
  if (state.status === 'error') return <CompanyNotFound />
  return (
    <ErrorBoundary>
      <CompanyReportView
        company={state.company}
        onBack={() => navigate(`/companies/${state.company.id}`)}
        onOpenReport={(scanId) => navigate(`/report/${scanId}`)}
      />
    </ErrorBoundary>
  )
}

function AgentPage() {
  const navigate = useNavigate()
  const { scanId } = useParams<{ scanId: string }>()
  return <AgentScanView onBack={() => navigate('/')} scanId={scanId} />
}

function RemediationPage({ readOnly }: { readOnly: boolean }) {
  const { companyId } = useParams<{ companyId: string }>()
  const navigate = useNavigate()
  const state = useCompany(companyId)
  if (state.status === 'loading') return <ResolvingCompany />
  if (state.status === 'error') return <CompanyNotFound />
  return (
    <ErrorBoundary>
      <RemediationView
        company={state.company}
        readOnly={readOnly}
        onBack={() => navigate(`/companies/${state.company.id}`)}
      />
    </ErrorBoundary>
  )
}

function RemediationAllPage({ readOnly }: { readOnly: boolean }) {
  const navigate = useNavigate()
  return (
    <ErrorBoundary>
      <RemediationView company={null} readOnly={readOnly} onBack={() => navigate('/dashboard')} />
    </ErrorBoundary>
  )
}

function HistoryPage({ readOnly }: { readOnly: boolean }) {
  const navigate = useNavigate()
  return (
    <ScanHistory
      readOnly={readOnly}
      onViewReport={(r) => navigate(`/report/${r.scan_id}`)}
      onScanStarted={(id) => navigate(`/scanning/${id}`)}
    />
  )
}

export default function App() {
  const { t, i18n } = useTranslation()
  const version = useAppVersion()
  const navigate = useNavigate()
  const location = useLocation()
  const [user, setUser] = useState<AuthUser | null>(null)
  const [authReady, setAuthReady] = useState(false)
  const [scanMenuOpen, setScanMenuOpen] = useState(false)
  const [userMenuOpen, setUserMenuOpen] = useState(false)
  const [passwordOpen, setPasswordOpen] = useState(false)
  const [passwordDone, setPasswordDone] = useState(false)

  // The header's backdrop-blur makes it the containing block for `fixed`
  // descendants, so a full-screen click-catcher inside it only covers the
  // header itself — close the menus from document-level listeners instead.
  useEffect(() => {
    setScanMenuOpen(false)
    setUserMenuOpen(false)
  }, [location.pathname])

  useEffect(() => {
    if (!scanMenuOpen && !userMenuOpen) return
    const onPointerDown = (e: MouseEvent) => {
      if (!(e.target as HTMLElement).closest('[data-nav-menu]')) {
        setScanMenuOpen(false)
        setUserMenuOpen(false)
      }
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setScanMenuOpen(false)
        setUserMenuOpen(false)
      }
    }
    document.addEventListener('mousedown', onPointerDown)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onPointerDown)
      document.removeEventListener('keydown', onKey)
    }
  }, [scanMenuOpen, userMenuOpen])

  useEffect(() => {
    let cancelled = false
    setUnauthorizedHandler(() => {
      setUser(null)
    })
    // With AUTH_ENABLED=false the backend answers /me without a token (local admin),
    // so this call doubles as the "auth disabled" passthrough.
    axios.get<AuthUser>('/api/auth/me')
      .then(({ data }) => {
        if (!cancelled) setUser(data)
      })
      .catch(() => {
        // 401 already cleared the token and switched to the login view via the interceptor
      })
      .finally(() => {
        if (!cancelled) setAuthReady(true)
      })
    return () => {
      cancelled = true
      setUnauthorizedHandler(null)
    }
  }, [])

  const handleLogin = (resp: LoginResponse) => {
    setToken(resp.token)
    setUser(resp.user)
  }

  const handlePasswordChanged = (resp: LoginResponse) => {
    setToken(resp.token)            // every old session was revoked server-side
    setUser(resp.user)
    setPasswordOpen(false)
    setPasswordDone(true)
    window.setTimeout(() => setPasswordDone(false), 4000)
  }

  const handleLogout = async () => {
    try {
      await axios.post('/api/auth/logout')
    } catch {
      // Ignore — the session is dropped locally regardless
    }
    clearToken()
    setUser(null)
  }

  if (!authReady) {
    return (
      <div className="min-h-screen bg-dark-950 text-dark-500 flex items-center justify-center text-sm animate-pulse">
        {t('nav.appLoading')}
      </div>
    )
  }

  if (!user) {
    return <LoginView onLogin={handleLogin} />
  }

  const readOnly = user.role === 'viewer'
  const isAdmin = user.role === 'admin'

  const navItems: NavItem[] = [
    { to: '/dashboard', label: t('nav.dashboard'), icon: LayoutDashboard },
    { to: '/remediations', label: t('nav.remediation'), icon: ClipboardCheck },
    { to: '/companies', label: t('nav.companies'), icon: Building2 },
  ]
  const adminItems: NavItem[] = isAdmin
    ? [
        { to: '/audit', label: t('nav.audit'), icon: ScrollText },
        { to: '/users', label: t('nav.users'), icon: Users },
        { to: '/settings', label: t('nav.settings'), icon: Settings },
      ]
    : []
  // The audit log is admin-only, like users and settings.
  const userMenuItems: NavItem[] = [...adminItems]

  const scanMenuActive = ['/scan', '/agent', '/history', '/scanning'].some((p) => location.pathname.startsWith(p))

  return (
    <div className="min-h-screen bg-dark-950 text-dark-200">
      {/* Header */}
      <header className="border-b border-dark-800 px-6 h-14 flex items-center justify-between sticky top-0 bg-dark-950/90 backdrop-blur z-50">
        <button
          onClick={() => navigate('/')}
          className="flex items-center gap-2.5 rounded-lg transition-colors duration-150"
        >
          <img src="/logo.svg" alt="Sauron logo" className="w-7 h-7" />
          <span className="text-[17px] tracking-tight">
            <span className="font-bold text-dark-100">SAURON</span>
            <span className="font-light text-dark-500 ml-1">ASM</span>
          </span>
        </button>
        <nav className="flex gap-1 text-sm items-center">
          {!readOnly && (
            <div className="relative" data-nav-menu>
              <button
                onClick={() => setScanMenuOpen((o) => !o)}
                className={clsx(
                  'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full transition-colors duration-150',
                  scanMenuActive
                    ? 'bg-cyber-100 text-cyber-700 font-medium'
                    : 'text-dark-500 hover:text-dark-100 hover:bg-dark-900',
                )}
              >
                <ScanSearch className="w-4 h-4" />
                <span className="hidden sm:inline">{t('nav.scan')}</span>
                <ChevronDown className={clsx('w-3.5 h-3.5 transition-transform duration-150', scanMenuOpen && 'rotate-180')} />
              </button>
              {scanMenuOpen && (
                <>
                    <div className="absolute left-0 top-full mt-1.5 z-50 card p-1.5 min-w-[190px] shadow-lg">
                    {[
                      { to: '/scan', label: t('nav.newScan'), desc: t('nav.newScanDesc'), icon: ScanSearch },
                      { to: '/agent', label: t('nav.agentScan'), desc: t('nav.agentScanDesc'), icon: Bot },
                      { to: '/history', label: t('nav.history'), desc: t('nav.historyDesc'), icon: History },
                    ].map((opt) => (
                      <button
                        key={opt.to}
                        onClick={() => { navigate(opt.to); setScanMenuOpen(false) }}
                        className="w-full flex items-start gap-2.5 px-3 py-2 rounded-lg text-left hover:bg-cyber-50 transition-colors duration-150"
                      >
                        <opt.icon className="w-4 h-4 mt-0.5 text-cyber-600" />
                        <span>
                          <span className="block text-sm font-medium text-dark-100">{opt.label}</span>
                          <span className="block text-xs text-dark-500">{opt.desc}</span>
                        </span>
                      </button>
                    ))}
                  </div>
                </>
              )}
            </div>
          )}
          {navItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              title={item.label}
              className={({ isActive }) => clsx(
                'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full transition-colors duration-150',
                isActive
                  ? 'bg-cyber-100 text-cyber-700 font-medium'
                  : 'text-dark-500 hover:text-dark-100 hover:bg-dark-900',
              )}
            >
              <item.icon className="w-4 h-4" />
              <span className="hidden sm:inline">{item.label}</span>
            </NavLink>
          ))}
          <span className="w-px h-5 bg-dark-800 mx-2" />
          <div className="relative" data-nav-menu>
            <button
              onClick={() => setUserMenuOpen((o) => !o)}
              className={clsx(
                'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full transition-colors duration-150',
                userMenuOpen || userMenuItems.some((i) => location.pathname.startsWith(i.to)) ? 'bg-cyber-100 text-cyber-700' : 'text-dark-500 hover:text-dark-100 hover:bg-dark-900',
              )}
            >
              <span className="w-6 h-6 rounded-full bg-cyber-100 text-cyber-700 text-xs font-semibold uppercase flex items-center justify-center">
                {user.email.charAt(0)}
              </span>
              <ChevronDown className={clsx('w-3.5 h-3.5 transition-transform duration-150', userMenuOpen && 'rotate-180')} />
            </button>
            {userMenuOpen && (
              <>
                <div className="absolute right-0 top-full mt-1.5 z-50 card p-1.5 min-w-[200px] shadow-lg">
                  <div className="px-3 py-2 border-b border-dark-800 mb-1">
                    <div className="text-xs font-medium text-dark-100">{user.email}</div>
                    <div className="text-[10px] text-dark-500 uppercase tracking-wider mt-0.5">{user.role}</div>
                  </div>
                  {userMenuItems.map((item) => (
                    <button
                      key={item.to}
                      onClick={() => { navigate(item.to); setUserMenuOpen(false) }}
                      className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-left text-sm text-dark-200 hover:bg-cyber-50 transition-colors duration-150"
                    >
                      <item.icon className="w-4 h-4 text-cyber-600" />
                      {item.label}
                    </button>
                  ))}
                  {user.id !== 0 && (   // id 0 is the local dev identity: it has no password
                    <button
                      onClick={() => { setUserMenuOpen(false); setPasswordOpen(true) }}
                      className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-left text-sm text-dark-200 hover:bg-cyber-50 transition-colors duration-150"
                    >
                      <KeyRound className="w-4 h-4 text-cyber-600" />
                      {t('account.password.menu')}
                    </button>
                  )}
                  <button
                    onClick={() => i18n.changeLanguage(i18n.language === 'es' ? 'en' : 'es')}
                    className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-left text-sm text-dark-200 hover:bg-cyber-50 transition-colors duration-150"
                  >
                    <Languages className="w-4 h-4 text-cyber-600" />
                    <span className="flex-1">{t('nav.language')}</span>
                    <span className="text-xs font-semibold uppercase text-dark-500">{i18n.language === 'es' ? 'ES' : 'EN'}</span>
                  </button>
                  <div className="border-t border-dark-800 my-1" />
                  <button
                    onClick={() => { setUserMenuOpen(false); handleLogout() }}
                    className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-left text-sm text-red-600 hover:bg-red-50 transition-colors duration-150"
                  >
                    <LogOut className="w-4 h-4" />
                    {t('nav.signOut')}
                  </button>
                </div>
              </>
            )}
          </div>
        </nav>
      </header>

      {passwordOpen && <ChangePasswordModal onClose={() => setPasswordOpen(false)} onChanged={handlePasswordChanged} />}
      {passwordDone && (
        <div role="status" className="fixed bottom-4 right-4 z-50 card px-4 py-2.5 text-sm text-emerald-700 border-emerald-200 bg-emerald-50 shadow-lg">
          {t('account.password.done')}
        </div>
      )}

      {/* Content */}
      <main className="max-w-7xl mx-auto px-4 py-8">
        <Suspense fallback={<SkeletonCard lines={6} />}>
        <Routes>
          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="/scan" element={readOnly ? <ReadOnlyScanNotice /> : <NewScanView />} />
          <Route path="/scanning/:scanId" element={<ScanningPage />} />
          <Route path="/report/:scanId" element={<ReportPage readOnly={readOnly} />} />
          <Route path="/dashboard" element={<DashboardPage readOnly={readOnly} />} />
          <Route path="/companies" element={<CompaniesPage readOnly={readOnly} isAdmin={isAdmin} />} />
          <Route path="/companies/:companyId" element={<CompanyDashboardPage readOnly={readOnly} />} />
          <Route path="/companies/:companyId/assets/:hostValue" element={<AssetDetailPage readOnly={readOnly} />} />
          <Route path="/companies/:companyId/report" element={<CompanyReportPage />} />
          <Route path="/companies/:companyId/remediations" element={<RemediationPage readOnly={readOnly} />} />
          <Route path="/remediations" element={<RemediationAllPage readOnly={readOnly} />} />
          <Route path="/agent" element={readOnly ? <Navigate to="/history" replace /> : <AgentPage />} />
          <Route path="/agent/:scanId" element={readOnly ? <Navigate to="/history" replace /> : <AgentPage />} />
          <Route path="/history" element={<HistoryPage readOnly={readOnly} />} />
          <Route path="/users" element={isAdmin ? <UsersView currentUser={user} /> : <Navigate to="/dashboard" replace />} />
          <Route path="/settings" element={isAdmin ? <SettingsView /> : <Navigate to="/dashboard" replace />} />
          <Route path="/audit" element={isAdmin ? <AuditView /> : <Navigate to="/dashboard" replace />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
        </Suspense>
      </main>

      {/* Floating SauronBot — available on every view once authenticated */}
      <Suspense fallback={null}><ChatView /></Suspense>

      {/* Footer */}
      <footer className="max-w-7xl mx-auto px-4 pb-6 text-center text-xs text-dark-500">
        Sauron ASM{version ? ` v${version}` : ''} — © {new Date().getFullYear()} <a href="https://sauron.punkbot.ai" target="_blank" rel="noopener noreferrer" className="hover:text-dark-300 transition-colors duration-150">punkbot.ai</a>
      </footer>
    </div>
  )
}
