import { useEffect, useState } from 'react'
import axios from 'axios'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import { AppSettings } from '../types/report'
import { SectionCard } from './ui'
import LearnedPathsPanel from './LearnedPathsPanel'
import {
  BadgeCheck,
  Bell,
  Bot,
  Clock,
  Cloud,
  Database,
  Fingerprint,
  GitFork,
  Globe,
  KeyRound,
  Languages,
  Mail,
  Network,
  Puzzle,
  Radar,
  ScrollText,
  Sparkles,
  X,
  type LucideIcon,
  ShieldAlert,
} from 'lucide-react'

const errorMessage = (err: unknown, fallback: string) =>
  axios.isAxiosError(err)
    ? err.response?.data?.detail || err.message || fallback
    : fallback

const MODULE_GROUPS: { key: string; icon: LucideIcon; modules: string[] }[] = [
  { key: 'recon', icon: Radar, modules: ['whois', 'dns', 'subdomains', 'dnssec', 'robots', 'blacklist'] },
  { key: 'network', icon: Network, modules: ['alive', 'ports', 'ssl', 'tls', 'waf'] },
  { key: 'web', icon: Globe, modules: ['headers', 'cors', 'cookies', 'tech', 'frontend_cve', 'api_exposure', 'admin'] },
  { key: 'secrets', icon: KeyRound, modules: ['exposed', 'js_secrets', 'secret_verification', 'wayback'] },
  { key: 'cloud', icon: Cloud, modules: ['cloud_storage', 'breach', 'nuclei', 'kev'] },
  { key: 'email', icon: Mail, modules: ['email'] },
]

const MODULE_LABELS: Record<string, string> = {
  whois: 'WHOIS',
  dns: 'DNS Records',
  subdomains: 'Subdomain Enum',
  dnssec: 'DNSSEC',
  robots: 'Robots & Sitemap',
  blacklist: 'Blacklist / Reputation',
  ports: 'Port Scan',
  ssl: 'SSL Certificate',
  tls: 'TLS Audit',
  waf: 'WAF / CDN Detection',
  headers: 'Security Headers',
  cors: 'CORS',
  cookies: 'Cookie Security',
  alive: 'Host Up / Down',
  tech: 'Tech Fingerprint',
  frontend_cve: 'Frontend CVEs',
  api_exposure: 'API Exposure',
  admin: 'Admin Panel Discovery',
  exposed: 'Exposed Files',
  js_secrets: 'JS Secrets',
  secret_verification: 'Secret Verification',
  wayback: 'Wayback Secrets',
  cloud_storage: 'Cloud Storage',
  breach: 'Breaches & Leaks',
  nuclei: 'Nuclei Templates',
  kev: 'Known Exploited (KEV)',
  email: 'Email Security',
  mobile_apps: 'Mobile Apps',
  reverse_ip: 'Reverse IP',
  subdomain_eval: 'Chained Evaluation',
  smart_fuzz: 'Smart Fuzzing',
}

const moduleLabel = (key: string) =>
  MODULE_LABELS[key] ?? key.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())

function Switch({ checked, disabled, onChange }: {
  checked: boolean
  disabled?: boolean
  onChange: (next: boolean) => void
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={clsx(
        'relative inline-flex h-5 w-9 shrink-0 rounded-full transition-colors duration-200',
        checked ? 'bg-cyber-600' : 'bg-dark-700',
        disabled && 'opacity-50 cursor-not-allowed',
      )}
    >
      <span
        className={clsx(
          'absolute top-[3px] h-3.5 w-3.5 rounded-full bg-white shadow transition-transform duration-200',
          checked ? 'translate-x-[19px]' : 'translate-x-[3px]',
        )}
      />
    </button>
  )
}

function StatusChip({ ok, okLabel, badLabel }: { ok: boolean; okLabel: string; badLabel: string }) {
  return (
    <span className={clsx(
      'chip',
      ok
        ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
        : 'bg-amber-50 text-amber-700 border-amber-200',
    )}>
      {ok && <BadgeCheck className="w-3 h-3" />}
      {ok ? okLabel : badLabel}
    </span>
  )
}

export default function SettingsView() {
  const { t, i18n } = useTranslation()
  const [settings, setSettings] = useState<AppSettings | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [stepsInput, setStepsInput] = useState('')
  const [savingSteps, setSavingSteps] = useState(false)
  const [uaInput, setUaInput] = useState('')
  const [savingUa, setSavingUa] = useState(false)
  const [retentionInput, setRetentionInput] = useState('')
  const [savingRetention, setSavingRetention] = useState(false)

  useEffect(() => {
    let cancelled = false
    axios.get<AppSettings>('/api/settings')
      .then(({ data }) => {
        if (cancelled) return
        setSettings(data)
        setStepsInput(String(data.agent_default_steps ?? ''))
        setUaInput(data.user_agent ?? '')
        setRetentionInput(String(data.audit_retention_days ?? 90))
      })
      .catch((err) => {
        if (!cancelled) setError(errorMessage(err, t('settings.loadError')))
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => { cancelled = true }
  }, [])

  const toggleModule = async (key: string, enabled: boolean) => {
    if (!settings) return
    const prev = settings
    setSettings({ ...settings, enabled_modules: { ...settings.enabled_modules, [key]: enabled } })
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', { enabled_modules: { [key]: enabled } })
      setSettings(data)
      setError('')
    } catch (err) {
      setSettings(prev)
      setError(errorMessage(err, t('settings.moduleError', { module: moduleLabel(key) })))
    }
  }

  const saveSteps = async () => {
    if (!settings || savingSteps) return
    const n = Math.round(Number(stepsInput))
    if (!Number.isFinite(n) || n < 1 || n > 30) {
      setStepsInput(String(settings.agent_default_steps ?? ''))
      return
    }
    if (n === settings.agent_default_steps) return
    const prev = settings
    setSettings({ ...settings, agent_default_steps: n })
    setSavingSteps(true)
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', { agent_default_steps: n })
      setSettings(data)
      setStepsInput(String(data.agent_default_steps ?? n))
      setError('')
    } catch (err) {
      setSettings(prev)
      setStepsInput(String(prev.agent_default_steps ?? ''))
      setError(errorMessage(err, t('settings.stepsError')))
    } finally {
      setSavingSteps(false)
    }
  }

  const saveInterval = async (hours: number) => {
    if (!settings) return
    const prev = settings
    setSettings({ ...settings, default_interval_hours: hours })
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', { default_interval_hours: hours })
      setSettings(data)
      setError('')
    } catch (err) {
      setSettings(prev)
      setError(errorMessage(err, t('settings.intervalError')))
    }
  }

  // "" restores the built-in default. Same rule as the backend: one line of printable ASCII.
  const saveUserAgent = async (value: string) => {
    if (!settings) return
    const trimmed = value.trim()
    if (trimmed && (trimmed.length > 256 || !/^[\x20-\x7e]+$/.test(trimmed))) {
      setError(t('settings.userAgentInvalid'))
      return
    }
    setSavingUa(true)
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', { user_agent: trimmed })
      setSettings(data)
      setUaInput(data.user_agent ?? '')
      setError('')
    } catch (err) {
      setError(errorMessage(err, t('settings.userAgentError')))
    } finally {
      setSavingUa(false)
    }
  }

  const saveChainEval = async (patch: {
    chain_eval_enabled?: boolean
    chain_eval_max_targets?: number
    chain_eval_fuzz?: boolean
    chain_eval_scope?: 'new' | 'all'
    ai_domain_suggestions?: boolean
    mobile_apps_by_name?: boolean
    browser_detect_enabled?: boolean
    triage_enabled?: boolean
    learned_auto_approve?: boolean
    constellation_enabled?: boolean
  }) => {
    if (!settings) return
    const prev = settings
    setSettings({ ...settings, ...patch } as AppSettings)
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', patch)
      setSettings(data)
      setError('')
    } catch (err) {
      setSettings(prev)
      setError(errorMessage(err, t('settings.chainError')))
    }
  }

  const saveFanout = async (patch: {
    fanout_enabled?: boolean
    fanout_max_targets?: number
    fanout_scope?: 'new' | 'changed' | 'new_or_changed' | 'all_alive'
    fanout_ips_with_host?: boolean
  }) => {
    if (!settings) return
    const prev = settings
    setSettings({ ...settings, ...patch } as AppSettings)
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', patch)
      setSettings(data)
      setError('')
    } catch (err) {
      setSettings(prev)
      setError(errorMessage(err, t('settings.fanoutError')))
    }
  }

  const saveCoverage = async (patch: Partial<Pick<AppSettings,
    'coverage_auto_enabled' | 'coverage_window_start' | 'coverage_window_end' | 'coverage_timezone'
    | 'coverage_daily_cap' | 'coverage_batch' | 'coverage_stale_days' | 'coverage_include_ips'
    | 'coverage_recheck_down_days' | 'coverage_company_cap'>>) => {
    if (!settings) return
    const prev = settings
    setSettings({ ...settings, ...patch } as AppSettings)
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', patch)
      setSettings(data)
      setError('')
    } catch (err) {
      setSettings(prev)
      setError(errorMessage(err, t('settings.coverageError')))
    }
  }

  const saveVulnFeed = async (hours: number) => {
    if (!settings) return
    const prev = settings
    setSettings({ ...settings, vuln_feed_interval_hours: hours })
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', { vuln_feed_interval_hours: hours })
      setSettings(data)
      setError('')
    } catch (err) {
      setSettings(prev)
      setError(errorMessage(err, t('settings.vulnFeedError')))
    }
  }

  const saveVulnVerifyAuto = async (enabled: boolean) => {
    if (!settings) return
    const prev = settings
    setSettings({ ...settings, vuln_verify_auto: enabled })
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', { vuln_verify_auto: enabled })
      setSettings(data)
      setError('')
    } catch (err) {
      setSettings(prev)
      setError(errorMessage(err, t('settings.vulnFeedError')))
    }
  }

  const saveVulnVerify = async (enabled: boolean) => {
    if (!settings) return
    const prev = settings
    setSettings({ ...settings, vuln_verify_enabled: enabled })
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', { vuln_verify_enabled: enabled })
      setSettings(data)
      setError('')
    } catch (err) {
      setSettings(prev)
      setError(errorMessage(err, t('settings.vulnFeedError')))
    }
  }

  const saveIntelx = async (patch: Partial<AppSettings>) => {
    if (!settings) return
    const prev = settings
    setSettings({ ...settings, ...patch })
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', patch)
      setSettings(data)
      setError('')
    } catch (err) {
      setSettings(prev)
      setError(errorMessage(err, t('settings.intelxError')))
    }
  }

  const saveBreachSource = async (name: string, enabled: boolean) => {
    if (!settings) return
    const prev = settings
    setSettings({ ...settings, breach_sources: { ...settings.breach_sources, [name]: enabled } })
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', { breach_sources: { [name]: enabled } })
      setSettings(data)
      setError('')
    } catch (err) {
      setSettings(prev)
      setError(errorMessage(err, t('settings.breachError')))
    }
  }

  const saveRetention = async () => {
    if (!settings || savingRetention) return
    const n = Math.round(Number(retentionInput))
    if (!Number.isFinite(n) || n < 1) {
      setRetentionInput(String(settings.audit_retention_days ?? 90))
      return
    }
    if (n === settings.audit_retention_days) return
    const prev = settings
    setSettings({ ...settings, audit_retention_days: n })
    setSavingRetention(true)
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', { audit_retention_days: n })
      setSettings(data)
      setRetentionInput(String(data.audit_retention_days ?? n))
      setError('')
    } catch (err) {
      setSettings(prev)
      setRetentionInput(String(prev.audit_retention_days ?? 90))
      setError(errorMessage(err, t('settings.auditError')))
    } finally {
      setSavingRetention(false)
    }
  }

  const saveScanning = async (patch: {
    vuln_scan_enabled?: boolean
    discovery_enabled?: boolean
    default_discover_interval_hours?: number
    skip_discovery_default?: boolean
  }) => {
    if (!settings) return
    const prev = settings
    setSettings({ ...settings, ...patch } as AppSettings)
    try {
      const { data } = await axios.put<AppSettings>('/api/settings', patch)
      setSettings(data)
      setError('')
    } catch (err) {
      setSettings(prev)
      setError(errorMessage(err, t('settings.scanningError')))
    }
  }

  const enabledModules = settings?.enabled_modules ?? {}
  const knownKeys = new Set(MODULE_GROUPS.flatMap((g) => g.modules))
  const otherKeys = Object.keys(enabledModules).filter((k) => !knownKeys.has(k)).sort()
  const groups = [
    ...MODULE_GROUPS.map((g) => ({
      ...g,
      label: t(`settings.groups.${g.key}`),
      modules: g.modules.filter((m) => m in enabledModules),
    })).filter((g) => g.modules.length > 0),
    ...(otherKeys.length > 0
      ? [{ label: t('settings.groups.other'), icon: Puzzle, modules: otherKeys }]
      : []),
  ]

  return (
    <div className="max-w-4xl mx-auto space-y-4">
      <h2 className="text-xl font-semibold tracking-tight text-dark-100">{t('settings.title')}</h2>

      {error && (
        <div className="card border-red-200 bg-red-50 text-red-700 text-sm flex items-center justify-between gap-4">
          <span>{error}</span>
          <button
            onClick={() => setError('')}
            className="text-red-400 hover:text-red-600 shrink-0 transition-colors"
            title={t('common.dismiss')}
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {loading ? (
        <div className="card text-center text-dark-500 py-12 text-sm animate-pulse">
          {t('settings.loading')}
        </div>
      ) : !settings ? null : (
        <>
          {/* Language */}
          <SectionCard title={t('settings.languageTitle')} icon={<Languages />}>
            <p className="text-xs text-dark-500 mb-4">
              {t('settings.languageDesc')}
            </p>
            <div className="flex flex-wrap items-center gap-3">
              <label className="text-sm text-dark-500" htmlFor="language-select">
                {t('nav.language')}
              </label>
              <select
                id="language-select"
                value={i18n.language}
                onChange={(e) => i18n.changeLanguage(e.target.value)}
                className="bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-200 focus:outline-none focus:border-cyber-500 transition-colors duration-150"
              >
                <option value="en">{t('settings.english')}</option>
                <option value="es">{t('settings.spanish')}</option>
              </select>
            </div>
          </SectionCard>

          {/* Scan modules */}
          <SectionCard title={t('settings.modulesTitle')} icon={<Puzzle />}>
            <p className="text-xs text-dark-500 mb-4">
              {t('settings.modulesDesc')}
            </p>
            <div className="space-y-5">
              {groups.map((g) => (
                <div key={g.label}>
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-dark-500 mb-2">
                    <g.icon className="w-3.5 h-3.5" />
                    {g.label}
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-2">
                    {g.modules.map((key) => (
                      <div key={key} className="flex items-center gap-2.5 py-1 min-w-0">
                        <Switch
                          checked={!!enabledModules[key]}
                          onChange={(next) => toggleModule(key, next)}
                        />
                        <span className="text-sm text-dark-200 truncate" title={key}>
                          {moduleLabel(key)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
              {groups.length === 0 && (
                <p className="text-sm text-dark-500 italic">{t('settings.noModules')}</p>
              )}
            </div>
          </SectionCard>

          {/* AI Agent */}
          <SectionCard title={t('settings.aiTitle')} icon={<Bot />}>
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-3">
                <StatusChip
                  ok={!!settings.ai?.configured}
                  okLabel={`${t('settings.configured')}${settings.ai?.model ? ` — ${settings.ai.model}` : ''}`}
                  badLabel={t('settings.notConfigured')}
                />
                {!settings.ai?.configured && (
                  <span className="text-xs text-amber-700">
                    {t('settings.setAiKey')}
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <label className="text-sm text-dark-500" htmlFor="agent-steps">
                  {t('settings.defaultMaxSteps')}
                </label>
                <input
                  id="agent-steps"
                  type="number"
                  min={1}
                  max={30}
                  value={stepsInput}
                  disabled={savingSteps}
                  onChange={(e) => setStepsInput(e.target.value)}
                  onBlur={saveSteps}
                  onKeyDown={(e) => { if (e.key === 'Enter') (e.target as HTMLInputElement).blur() }}
                  className="w-20 bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-100 font-mono focus:outline-none focus:border-cyber-500 focus:ring-2 focus:ring-cyber-500/20 transition-colors duration-150 disabled:opacity-50"
                />
                <span className="text-xs text-dark-500">{t('settings.stepsHint')}</span>
              </div>
            </div>
          </SectionCard>

          {/* Chained Evaluation */}
          <SectionCard title={t('settings.chainTitle')} icon={<Network />}>
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-3">
                <Switch
                  checked={settings.chain_eval_enabled ?? true}
                  onChange={(next) => saveChainEval({ chain_eval_enabled: next })}
                />
                <span className="text-sm text-dark-200">
                  {t('settings.chainToggle')}
                </span>
              </div>
              <p className="text-xs text-dark-500 leading-relaxed">
                {t('settings.chainDesc')}
              </p>
              <div className="flex flex-wrap items-center gap-3">
                <label className="text-sm text-dark-500" htmlFor="chain-max">
                  {t('settings.chainMax')}
                </label>
                <input
                  id="chain-max"
                  type="number"
                  min={1}
                  max={50}
                  defaultValue={settings.chain_eval_max_targets ?? 10}
                  onBlur={(e) => {
                    const n = Math.round(Number(e.target.value))
                    if (Number.isFinite(n) && n >= 1 && n <= 50) saveChainEval({ chain_eval_max_targets: n })
                  }}
                  className="w-20 bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-100 font-mono focus:outline-none focus:border-cyber-500 focus:ring-2 focus:ring-cyber-500/20 transition-colors duration-150"
                />
                <span className="text-xs text-dark-500">{t('settings.chainMaxHint')}</span>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <Switch
                  checked={settings.chain_eval_fuzz ?? true}
                  onChange={(next) => saveChainEval({ chain_eval_fuzz: next })}
                />
                <div>
                  <span className="text-sm text-dark-200">{t('settings.chainFuzzToggle')}</span>
                  <p className="text-xs text-dark-500 leading-relaxed">{t('settings.chainFuzzDesc')}</p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <label className="text-sm text-dark-500" htmlFor="chain-scope">
                  {t('settings.chainScope')}
                </label>
                <select
                  id="chain-scope"
                  value={settings.chain_eval_scope ?? 'new'}
                  onChange={(e) => saveChainEval({ chain_eval_scope: e.target.value as 'new' | 'all' })}
                  className="bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-200 focus:outline-none focus:border-cyber-500 transition-colors duration-150"
                >
                  <option value="new">{t('settings.chainScopeNew')}</option>
                  <option value="all">{t('settings.chainScopeAll')}</option>
                </select>
                <span className="text-xs text-dark-500">{t('settings.chainScopeHint')}</span>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <Switch
                  checked={settings.ai_domain_suggestions ?? false}
                  onChange={(next) => saveChainEval({ ai_domain_suggestions: next })}
                />
                <div>
                  <span className="text-sm text-dark-200">{t('settings.aiDomainSuggToggle')}</span>
                  <p className="text-xs text-dark-500 leading-relaxed">{t('settings.aiDomainSuggDesc')}</p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <Switch
                  checked={settings.mobile_apps_by_name ?? true}
                  onChange={(next) => saveChainEval({ mobile_apps_by_name: next })}
                />
                <div>
                  <span className="text-sm text-dark-200">{t('settings.mobileAppsByNameToggle')}</span>
                  <p className="text-xs text-dark-500 leading-relaxed">{t('settings.mobileAppsByNameDesc')}</p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <Switch
                  checked={settings.browser_detect_enabled ?? false}
                  onChange={(next) => saveChainEval({ browser_detect_enabled: next })}
                />
                <div>
                  <span className="text-sm text-dark-200">{t('settings.browserDetectToggle')}</span>
                  <p className="text-xs text-dark-500 leading-relaxed">{t('settings.browserDetectDesc')}</p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <Switch
                  checked={settings.triage_enabled ?? false}
                  onChange={(next) => saveChainEval({ triage_enabled: next })}
                />
                <div>
                  <span className="text-sm text-dark-200">{t('settings.triageToggle')}</span>
                  <p className="text-xs text-dark-500 leading-relaxed">
                    {t('settings.triageDesc')}
                    {!settings.ai?.configured && <span className="text-amber-600"> {t('settings.triageNeedsAi')}</span>}
                  </p>
                </div>
              </div>
            </div>
          </SectionCard>

          {/* Paths the LLM found that no wordlist has, awaiting approval */}
          <SectionCard title={t('settings.learned.title')} icon={<Sparkles />}>
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-3">
                <Switch
                  checked={settings.learned_auto_approve ?? false}
                  onChange={(next) => saveChainEval({ learned_auto_approve: next })}
                />
                <div>
                  <span className="text-sm text-dark-200">{t('settings.learned.autoToggle')}</span>
                  <p className="text-xs text-dark-500 leading-relaxed">{t('settings.learned.autoDesc')}</p>
                </div>
              </div>
              <LearnedPathsPanel />
            </div>
          </SectionCard>

          {/* Fan-out: deep host scans queued automatically after a full scan */}
          <SectionCard title={t('settings.fanoutTitle')} icon={<GitFork />}>
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-3">
                <Switch
                  checked={settings.fanout_enabled ?? false}
                  onChange={(next) => saveFanout({ fanout_enabled: next })}
                />
                <span className="text-sm text-dark-200">
                  {t('settings.fanoutToggle')}
                </span>
              </div>
              <p className="text-xs text-dark-500 leading-relaxed">
                {t('settings.fanoutDesc')}
              </p>
              <div className="flex flex-wrap items-center gap-3">
                <label className="text-sm text-dark-500" htmlFor="fanout-max">
                  {t('settings.fanoutMax')}
                </label>
                <input
                  id="fanout-max"
                  type="number"
                  min={1}
                  max={30}
                  defaultValue={settings.fanout_max_targets ?? 5}
                  onBlur={(e) => {
                    const n = Math.round(Number(e.target.value))
                    if (Number.isFinite(n) && n >= 1 && n <= 30) saveFanout({ fanout_max_targets: n })
                  }}
                  className="w-20 bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-100 font-mono focus:outline-none focus:border-cyber-500 focus:ring-2 focus:ring-cyber-500/20 transition-colors duration-150"
                />
                <span className="text-xs text-dark-500">{t('settings.fanoutMaxHint')}</span>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <label className="text-sm text-dark-500" htmlFor="fanout-scope">
                  {t('settings.fanoutScope')}
                </label>
                <select
                  id="fanout-scope"
                  value={settings.fanout_scope ?? 'new_or_changed'}
                  onChange={(e) => saveFanout({
                    fanout_scope: e.target.value as 'new' | 'changed' | 'new_or_changed' | 'all_alive',
                  })}
                  className="bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-200 focus:outline-none focus:border-cyber-500 transition-colors duration-150"
                >
                  <option value="new">{t('settings.fanoutScopeNew')}</option>
                  <option value="changed">{t('settings.fanoutScopeChanged')}</option>
                  <option value="new_or_changed">{t('settings.fanoutScopeNewOrChanged')}</option>
                  <option value="all_alive">{t('settings.fanoutScopeAllAlive')}</option>
                </select>
                <span className="text-xs text-dark-500">{t('settings.fanoutScopeHint')}</span>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <Switch
                  checked={settings.fanout_ips_with_host ?? false}
                  onChange={(next) => saveFanout({ fanout_ips_with_host: next })}
                />
                <span className="text-sm text-dark-200">{t('settings.fanoutIpsWithHost')}</span>
              </div>
              <p className="text-xs text-dark-500 leading-relaxed">{t('settings.fanoutIpsWithHostDesc')}</p>
            </div>
          </SectionCard>

          {/* Automatic coverage scan: host scans for what never had one, in the maintenance window */}
          <SectionCard title={t('settings.coverageTitle')} icon={<Radar />}>
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-3">
                <Switch
                  checked={settings.coverage_auto_enabled ?? false}
                  onChange={(next) => saveCoverage({ coverage_auto_enabled: next })}
                />
                <span className="text-sm text-dark-200">{t('settings.coverageToggle')}</span>
              </div>
              <p className="text-xs text-dark-500 leading-relaxed">{t('settings.coverageDesc')}</p>
              <div className="flex flex-wrap items-center gap-3">
                <label className="text-sm text-dark-500" htmlFor="coverage-start">{t('settings.coverageWindow')}</label>
                <input
                  id="coverage-start" type="time" defaultValue={settings.coverage_window_start ?? '22:00'}
                  onBlur={(e) => { if (e.target.value) saveCoverage({ coverage_window_start: e.target.value }) }}
                  className="bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-100 font-mono focus:outline-none focus:border-cyber-500"
                />
                <span className="text-sm text-dark-500">{t('settings.coverageTo')}</span>
                <input
                  id="coverage-end" type="time" defaultValue={settings.coverage_window_end ?? '06:00'}
                  onBlur={(e) => { if (e.target.value) saveCoverage({ coverage_window_end: e.target.value }) }}
                  className="bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-100 font-mono focus:outline-none focus:border-cyber-500"
                />
                <input
                  id="coverage-tz" type="text" spellCheck={false} defaultValue={settings.coverage_timezone ?? 'UTC'}
                  onBlur={(e) => { const v = e.target.value.trim(); if (v && v !== settings.coverage_timezone) saveCoverage({ coverage_timezone: v }) }}
                  title={t('settings.coverageTimezoneHint')}
                  className="w-48 bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-100 font-mono focus:outline-none focus:border-cyber-500"
                />
                <span className="text-xs text-dark-500">{t('settings.coverageWindowHint')}</span>
              </div>
              {([
                ['coverage_daily_cap', 1, 5000, 150, 'coverageDailyCap'],
                ['coverage_batch', 1, 30, 3, 'coverageBatch'],
                ['coverage_stale_days', 1, 365, 30, 'coverageStaleDays'],
                ['coverage_recheck_down_days', 1, 90, 7, 'coverageRecheckDown'],
                ['coverage_company_cap', 0, 5000, 0, 'coverageCompanyCap'],
              ] as const).map(([key, min, max, fallback, label]) => (
                <div key={key} className="flex flex-wrap items-center gap-3">
                  <label className="text-sm text-dark-500" htmlFor={`cov-${key}`}>{t(`settings.${label}`)}</label>
                  <input
                    id={`cov-${key}`} type="number" min={min} max={max} defaultValue={settings[key] ?? fallback}
                    onBlur={(e) => {
                      const n = Math.round(Number(e.target.value))
                      if (Number.isFinite(n) && n >= min && n <= max) saveCoverage({ [key]: n })
                    }}
                    className="w-24 bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-100 font-mono focus:outline-none focus:border-cyber-500 focus:ring-2 focus:ring-cyber-500/20"
                  />
                  <span className="text-xs text-dark-500">{t(`settings.${label}Hint`)}</span>
                </div>
              ))}
              <div className="flex flex-wrap items-center gap-3">
                <Switch
                  checked={settings.coverage_include_ips ?? false}
                  onChange={(next) => saveCoverage({ coverage_include_ips: next })}
                />
                <span className="text-sm text-dark-200">{t('settings.coverageIps')}</span>
              </div>
              <p className="text-xs text-dark-500 leading-relaxed">{t('settings.coverageIpsDesc')}</p>
            </div>
          </SectionCard>

          {/* Scanner identity: the User-Agent sent to scanned targets */}
          <SectionCard title={t('settings.userAgentTitle')} icon={<Fingerprint />}>
            <p className="text-xs text-dark-500 leading-relaxed mb-3">{t('settings.userAgentDesc')}</p>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={uaInput}
                onChange={(e) => setUaInput(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter') saveUserAgent(uaInput) }}
                placeholder={settings.user_agent_default ?? ''}
                maxLength={256}
                spellCheck={false}
                className="flex-1 min-w-[280px] bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm font-mono text-dark-200 placeholder:text-dark-600 focus:outline-none focus:border-cyber-500 focus:ring-2 focus:ring-cyber-500/20 transition-colors duration-150"
              />
              <button
                onClick={() => saveUserAgent(uaInput)}
                disabled={savingUa || uaInput.trim() === (settings.user_agent ?? '')}
                className="btn-secondary disabled:opacity-50"
              >
                {t('settings.userAgentSave')}
              </button>
              <button
                onClick={() => saveUserAgent('')}
                disabled={savingUa || !(settings.user_agent ?? '')}
                className="btn-secondary disabled:opacity-50"
              >
                {t('settings.userAgentReset')}
              </button>
            </div>
            <p className="text-[11px] text-dark-500 mt-2">
              {settings.user_agent
                ? t('settings.userAgentActive')
                : t('settings.userAgentDefaultInUse', { value: settings.user_agent_default ?? '' })}
            </p>
          </SectionCard>

          {/* Dashboard: optional visualizations */}
          <SectionCard title={t('settings.dashboardTitle')} icon={<Sparkles />}>
            <div className="flex flex-wrap items-center gap-3">
              <Switch
                checked={settings.constellation_enabled ?? false}
                onChange={(next) => saveChainEval({ constellation_enabled: next })}
              />
              <div>
                <span className="text-sm text-dark-200">{t('settings.constellationToggle')}</span>
                <p className="text-xs text-dark-500 leading-relaxed">{t('settings.constellationDesc')}</p>
              </div>
            </div>
          </SectionCard>

          {/* Scanning: vuln scans and asset discovery scheduled independently */}
          <SectionCard title={t('settings.scanningTitle')} icon={<Clock />}>
            <div className="space-y-5">
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-dark-500 mb-2">
                  {t('settings.vulnScansTitle')}
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  <Switch
                    checked={settings.vuln_scan_enabled ?? true}
                    onChange={(next) => saveScanning({ vuln_scan_enabled: next })}
                  />
                  <span className="text-sm text-dark-200">
                    {t('settings.vulnScansToggle')}
                  </span>
                </div>
                <p className="text-xs text-dark-500 mt-1 mb-3 leading-relaxed">
                  {t('settings.vulnScansDesc')}
                </p>
                <div className="flex flex-wrap items-center gap-3 mb-3">
                  <Switch
                    checked={settings.skip_discovery_default ?? false}
                    onChange={(next) => saveScanning({ skip_discovery_default: next })}
                  />
                  <div>
                    <span className="text-sm text-dark-200">{t('settings.skipDiscoveryToggle')}</span>
                    <p className="text-xs text-dark-500 leading-relaxed">{t('settings.skipDiscoveryDesc')}</p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  <label className="text-sm text-dark-500" htmlFor="default-interval">
                    {t('settings.defaultInterval')}
                  </label>
                  <select
                    id="default-interval"
                    value={settings.default_interval_hours ?? 24}
                    onChange={(e) => saveInterval(Number(e.target.value))}
                    className="bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-200 focus:outline-none focus:border-cyber-500 transition-colors duration-150"
                  >
                    <option value={24}>{t('settings.every24')}</option>
                    <option value={168}>{t('settings.weekly')}</option>
                    <option value={720}>{t('settings.monthly')}</option>
                  </select>
                  <span className="text-xs text-dark-500">{t('settings.intervalHint')}</span>
                </div>
              </div>
              <div className="pt-4 border-t border-dark-800">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-dark-500 mb-2">
                  {t('settings.discoveryBlockTitle')}
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  <Switch
                    checked={settings.discovery_enabled ?? true}
                    onChange={(next) => saveScanning({ discovery_enabled: next })}
                  />
                  <span className="text-sm text-dark-200">
                    {t('settings.discoveryToggle')}
                  </span>
                </div>
                <p className="text-xs text-dark-500 mt-1 mb-3 leading-relaxed">
                  {t('settings.discoveryDesc')}
                </p>
                <div className="flex flex-wrap items-center gap-3">
                  <label className="text-sm text-dark-500" htmlFor="default-discover-interval">
                    {t('settings.defaultDiscoverInterval')}
                  </label>
                  <select
                    id="default-discover-interval"
                    value={settings.default_discover_interval_hours ?? 720}
                    onChange={(e) => saveScanning({ default_discover_interval_hours: Number(e.target.value) })}
                    className="bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-200 focus:outline-none focus:border-cyber-500 transition-colors duration-150"
                  >
                    <option value={24}>{t('settings.every24')}</option>
                    <option value={168}>{t('settings.weekly')}</option>
                    <option value={720}>{t('settings.monthly')}</option>
                  </select>
                  <span className="text-xs text-dark-500">{t('settings.discoverIntervalHint')}</span>
                </div>
              </div>
            </div>
          </SectionCard>

          {/* Vulnerability alerts: how often the public feeds are queried */}
          <SectionCard title={t('settings.vulnFeedTitle')} icon={<ShieldAlert />}>
            <p className="text-xs text-dark-500 mb-4 leading-relaxed">{t('settings.vulnFeedDesc')}</p>
            <div className="flex flex-wrap items-center gap-3">
              <label className="text-sm text-dark-500" htmlFor="vuln-feed-interval">
                {t('settings.vulnFeedInterval')}
              </label>
              <select
                id="vuln-feed-interval"
                value={settings.vuln_feed_interval_hours ?? 6}
                onChange={(e) => saveVulnFeed(Number(e.target.value))}
                className="bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-200 focus:outline-none focus:border-cyber-500 transition-colors duration-150"
              >
                <option value={0}>{t('settings.vulnFeedManual')}</option>
                {[1, 3, 6, 12, 24, 168].map((h) => (
                  <option key={h} value={h}>{t('settings.vulnFeedEvery', { count: h })}</option>
                ))}
              </select>
            </div>
            <div className="mt-5 pt-4 border-t border-dark-800">
              <div className="flex flex-wrap items-center gap-3">
                <Switch checked={settings.vuln_verify_enabled ?? false} onChange={saveVulnVerify} />
                <span className="text-sm text-dark-200">{t('settings.vulnVerifyToggle')}</span>
              </div>
              <p className="text-xs text-dark-500 mt-1 leading-relaxed">
                {t('settings.vulnVerifyDesc')}
                {!settings.ai?.configured && ` ${t('settings.vulnVerifyNoAi')}`}
              </p>
              <div className={clsx('flex flex-wrap items-center gap-3 mt-3', !settings.vuln_verify_enabled && 'opacity-50')}>
                <Switch checked={(settings.vuln_verify_auto ?? false) && (settings.vuln_verify_enabled ?? false)}
                  onChange={settings.vuln_verify_enabled ? saveVulnVerifyAuto : () => {}} />
                <span className="text-sm text-dark-200">{t('settings.vulnVerifyAutoToggle')}</span>
              </div>
              <p className="text-xs text-dark-500 mt-1 leading-relaxed">{t('settings.vulnVerifyAutoDesc')}</p>
            </div>
          </SectionCard>

          {/* Breach & leak sources: only editable while the module is on */}
          {(() => {
            const breachOn = settings.enabled_modules?.breach !== false
            const sources = Object.keys(settings.breach_providers ?? {})
            return (
              <SectionCard title={t('settings.breachTitle')} icon={<Database />}>
                <p className="text-xs text-dark-500 mb-3 leading-relaxed">{t('settings.breachDesc')}</p>
                {!breachOn && (
                  <p className="text-xs rounded-md bg-amber-50 border border-amber-200 text-amber-800 px-2.5 py-1.5 mb-3">
                    {t('settings.breachModuleOff')}
                  </p>
                )}
                <div className="space-y-2.5">
                  {sources.map((name) => {
                    const info = settings.breach_providers![name]
                    const on = settings.breach_sources?.[name] ?? true
                    return (
                      <div key={name} className={clsx('flex items-start gap-3', !breachOn && 'opacity-60')}>
                        <div className="pt-0.5">
                          <Switch checked={on} disabled={!breachOn} onChange={(v) => saveBreachSource(name, v)} />
                        </div>
                        <div className="flex-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm text-dark-200">{t(`settings.breachSrc.${name}.name`)}</span>
                            {info.needs_key ? (
                              <StatusChip ok={info.configured} okLabel={t('settings.breachKeySet')} badLabel={t('settings.breachKeyMissing')} />
                            ) : (
                              <span className="chip bg-dark-900/60 text-dark-400 border-dark-800">{t('settings.breachNoKey')}</span>
                            )}
                          </div>
                          <p className="text-xs text-dark-500 leading-relaxed">{t(`settings.breachSrc.${name}.desc`)}</p>
                        </div>
                      </div>
                    )
                  })}
                </div>
                {/* IntelX has its own switch: it also completes the inventory and powers "View credentials", which do not depend on the module */}
                <div className="mt-4 border-t border-dark-800 pt-3">
                  <h4 className="text-sm font-medium text-dark-100 mb-1.5">{t('settings.intelxTitle')}</h4>
                  <p className="text-xs text-dark-500 mb-4 leading-relaxed">{t('settings.intelxDesc')}</p>
                  <div className="flex flex-wrap items-center gap-3">
                    <Switch checked={settings.intelx_enabled ?? true} onChange={(v) => saveIntelx({ intelx_enabled: v })} />
                    <span className="text-sm text-dark-200">{t('settings.intelxToggle')}</span>
                    <StatusChip
                      ok={!!settings.intelx?.configured}
                      okLabel={t('settings.configured')}
                      badLabel={t('settings.notConfigured')}
                    />
                    {!settings.intelx?.configured && (
                      <span className="text-xs text-dark-500">{t('settings.intelxSetKey')}</span>
                    )}
                  </div>
                  <div className="mt-4 flex flex-wrap items-center gap-3">
                    <label className="text-sm text-dark-500" htmlFor="intelx-max-emails">
                      {t('settings.intelxMax')}
                    </label>
                    <input
                      id="intelx-max-emails"
                      type="number"
                      min={1}
                      max={100}
                      value={settings.intelx_max_emails ?? 20}
                      disabled={!(settings.intelx_enabled ?? true)}
                      onChange={(e) => setSettings({ ...settings, intelx_max_emails: Number(e.target.value) })}
                      onBlur={(e) => {
                        const n = Math.min(100, Math.max(1, Math.round(Number(e.target.value) || 20)))
                        saveIntelx({ intelx_max_emails: n })
                      }}
                      className="w-24 bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-200 focus:outline-none focus:border-cyber-500 transition-colors duration-150 disabled:opacity-50"
                    />
                  </div>
                  <p className="text-xs text-dark-500 mt-1 leading-relaxed">{t('settings.intelxMaxHint')}</p>
                </div>
              </SectionCard>
            )
          })()}

          {/* Audit log retention */}
          <SectionCard title={t('settings.auditTitle')} icon={<ScrollText />}>
            <p className="text-xs text-dark-500 mb-4">
              {t('settings.auditDesc')}
            </p>
            <div className="flex flex-wrap items-center gap-3">
              <label className="text-sm text-dark-500" htmlFor="audit-retention">
                {t('settings.auditRetention')}
              </label>
              <input
                id="audit-retention"
                type="number"
                min={1}
                value={retentionInput}
                disabled={savingRetention}
                onChange={(e) => setRetentionInput(e.target.value)}
                onBlur={saveRetention}
                onKeyDown={(e) => { if (e.key === 'Enter') (e.target as HTMLInputElement).blur() }}
                className="w-24 bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-sm text-dark-100 font-mono focus:outline-none focus:border-cyber-500 focus:ring-2 focus:ring-cyber-500/20 transition-colors duration-150 disabled:opacity-50"
              />
              <span className="text-xs text-dark-500">{t('settings.auditRetentionHint')}</span>
            </div>
          </SectionCard>

          {/* Integrations (read-only) */}
          <SectionCard title={t('settings.integrationsTitle')} icon={<Network />}>
            <div className="divide-y divide-dark-800">
              <div className="flex flex-wrap items-center gap-3 py-2.5">
                <span className="text-sm text-dark-100 font-medium min-w-[140px]">{t('settings.proxyPool')}</span>
                <StatusChip
                  ok={!!settings.proxy?.enabled}
                  okLabel={t('settings.enabledProxies', { count: settings.proxy?.pool_size ?? 0 })}
                  badLabel={t('settings.disabled')}
                />
                {!settings.proxy?.enabled && (
                  <span className="text-xs text-dark-500">
                    {t('settings.setProxy')}
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-3 py-2.5">
                <span className="text-sm text-dark-100 font-medium min-w-[140px] inline-flex items-center gap-1.5">
                  <Bell className="w-3.5 h-3.5 text-dark-500" />
                  {t('settings.notifications')}
                </span>
                <StatusChip
                  ok={!!settings.notify?.configured}
                  okLabel={t('settings.configured')}
                  badLabel={t('settings.notConfigured')}
                />
                {!settings.notify?.configured && (
                  <span className="text-xs text-dark-500">
                    {t('settings.setNotify')}
                  </span>
                )}
              </div>
            </div>
            <p className="text-xs text-dark-500 mt-3">
              {t('settings.integrationsNote')}
            </p>
          </SectionCard>
        </>
      )}
    </div>
  )
}
