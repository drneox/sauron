// Copyright 2026 Carlos Ganoza
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState } from 'react'
import axios from 'axios'
import { useTranslation } from 'react-i18next'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { SectionCard, CategoryAxisTick, CategoryChartTooltip, SkeletonCard } from './ui'
import { BarChart3 } from 'lucide-react'

const SEV_COLORS: Record<string, string> = {
  critical: '#dc2626',
  high: '#ea580c',
  medium: '#d97706',
  low: '#94a3b8',
}
const CAT_COLORS: Record<string, string> = {
  vulnerability: '#dc2626',
  misconfiguration: '#d97706',
  exposure: '#7c3aed',
  info: '#64748b',
}
const SURFACE_COLORS: Record<string, string> = {
  subdomain: '#7c3aed',
  ip: '#0891b2',
  port: '#d97706',
  endpoint: '#059669',
  app: '#db2777',
  neighbor: '#64748b',
  technology: '#2563eb',
  admin_panel: '#dc2626',
  exposed_file: '#ea580c',
}
const COMPANY_COLORS = ['#7c3aed', '#0891b2', '#059669', '#d97706', '#db2777', '#64748b', '#dc2626', '#2563eb']

interface Analytics {
  scope_company: string | null
  findings_by_severity: Record<string, number>
  findings_by_category: Record<string, number>
  per_company: { company: string; critical: number; high: number; medium: number; low: number; score: number | null; grade: string | null }[]
  surface_timeline: Record<string, unknown>[]
  rating_trend: { date: string; company: string; score: number }[]
  remediation: { company: string; open: number; accepted: number; fixed: number; false_positive?: number; offline?: number }[]
  assets_per_company: Record<string, string | number>[]
  /** Scans per company: in all, in the last 30 days, by kind, failed/interrupted, in flight, last start */
  scans_per_company?: ScanCount[]
  coverage: {
    days: number
    /** offline: every host confirmed down; *_offline: how many of the scanned ones are down */
    hosts: { total: number; scanned: number; recent: number; offline?: number; scanned_offline?: number; recent_offline?: number }
    ips: { total: number; scanned: number; loose: number; loose_scanned: number; offline?: number; scanned_offline?: number
           loose_offline?: number; loose_scanned_offline?: number }
  } | null
  /** Findings alive each day, by category (false positives never count) */
  category_timeline?: { date: string; vulnerability: number; misconfiguration: number; exposure: number; info: number }[]
}

interface ScanCount {
  company: string; company_id: number; total: number; recent: number; failed: number; running: number
  last_at: string | null; full: number; host: number; module: number; discover: number; agent: number
}
const SCAN_KIND_KEYS = ['full', 'host', 'module', 'discover', 'agent'] as const
const SCANS_SHOWN = 10

/** A table, not a chart: the figures are what one reads ("how many scans did X have?") */
function ScansPerCompany({ rows }: { rows: ScanCount[] }) {
  const { t } = useTranslation()
  const [all, setAll] = useState(false)
  const shown = all ? rows : rows.slice(0, SCANS_SHOWN)
  const sum = (k: keyof ScanCount) => rows.reduce((n, r) => n + (Number(r[k]) || 0), 0)
  const kinds = SCAN_KIND_KEYS.filter((k) => sum(k) > 0)
  const th = 'px-2 py-1 text-[10px] font-semibold text-dark-500 uppercase tracking-wider text-right whitespace-nowrap'
  const td = 'px-2 py-1 text-xs text-dark-300 tabular-nums text-right'
  return (
    <div className="border border-dark-800 rounded-xl p-3 md:col-span-2">
      <div className="flex items-baseline justify-between gap-2 mb-2">
        <h4 className="text-xs font-semibold text-dark-500 uppercase tracking-wider">{t('analytics.scans.title')}</h4>
        <span className="text-[11px] text-dark-500 tabular-nums">
          {t('analytics.scans.summary', { total: sum('total').toLocaleString(), recent: sum('recent').toLocaleString() })}
        </span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr className="border-b border-dark-800">
              <th className={clsxLeft(th)}>{t('analytics.scans.company')}</th>
              <th className={th} title={t('analytics.scans.totalTitle')}>{t('analytics.scans.total')}</th>
              <th className={th} title={t('analytics.scans.recentTitle')}>{t('analytics.scans.recent')}</th>
              {kinds.map((k) => <th key={k} className={th} title={t(`analytics.scans.kindTitle.${k}`)}>{t(`analytics.scans.kind.${k}`)}</th>)}
              <th className={th} title={t('analytics.scans.failedTitle')}>{t('analytics.scans.failed')}</th>
              <th className={th}>{t('analytics.scans.last')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-dark-800">
            {shown.map((r) => (
              <tr key={r.company_id}>
                <td className="px-2 py-1 text-xs text-dark-200 font-semibold break-all">
                  {r.company}
                  {r.running > 0 && <span className="ml-1.5 text-[10px] text-cyber-700 font-normal animate-pulse">{t('analytics.scans.running', { count: r.running })}</span>}
                </td>
                <td className={clsxStrong(td)}>{r.total.toLocaleString()}</td>
                <td className={td}>{r.recent.toLocaleString()}</td>
                {kinds.map((k) => <td key={k} className={td}>{r[k] ? r[k].toLocaleString() : '—'}</td>)}
                <td className={r.failed ? `${td} text-amber-700` : td}>{r.failed ? r.failed.toLocaleString() : '—'}</td>
                <td className={`${td} whitespace-nowrap`} title={r.last_at ?? undefined}>{r.last_at ? new Date(r.last_at).toLocaleDateString() : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > SCANS_SHOWN && (
        <button onClick={() => setAll(!all)} className="mt-1 text-[11px] text-cyber-700 hover:underline">
          {all ? t('analytics.scans.less') : t('analytics.scans.more', { count: rows.length })}
        </button>
      )}
    </div>
  )
}
const clsxLeft = (c: string) => c.replace('text-right', 'text-left')
const clsxStrong = (c: string) => `${c} font-semibold text-dark-200`

const pct = (n: number, total: number) => (total > 0 ? Math.round((n / total) * 100) : 0)

// Three parts of a coverage bar that do not overlap: scanned and online | offline | left to scan.
// The links under the bar count with the same figures, so "N left" says what the bar says.
function coverageParts(value: number, total: number, offline = 0, scannedOffline = 0) {
  const online = Math.max(0, value - scannedOffline)
  return { online, pending: Math.max(0, total - online - offline) }
}

type BarAction = { text: string; onClick: () => void }

function CoverageBar({ label, hint, value, total, color, actions = [], offline = 0, scannedOffline = 0, pendingKey = 'pending' }: {
  label: string; hint?: string; value: number; total: number; color: string
  /** Links under the bar: open the list of what the bar leaves out */
  actions?: BarAction[]
  /** Every one that is offline (confirmed down), scanned or not: the grey part */
  offline?: number
  /** How many of the scanned (`value`) are offline: they move from the coloured part to the grey one */
  scannedOffline?: number
  /** Label of the empty part: never scanned, or not scanned lately */
  pendingKey?: string
}) {
  const { t } = useTranslation()
  const { online, pending } = coverageParts(value, total, offline, scannedOffline)
  const p = pct(online, total)
  const po = offline > 0 ? Math.max(1, Math.min(100 - p, pct(offline, total))) : 0
  return (
    <div title={hint}>
      <div className="flex items-baseline justify-between gap-2 text-xs">
        <span className="text-dark-300">{label}</span>
        <span className="text-dark-500 tabular-nums">{t('analytics.coverage.total', { count: total.toLocaleString() })}</span>
      </div>
      <div className="h-2 rounded-full bg-dark-900 overflow-hidden mt-1 flex" role="progressbar" aria-valuenow={p} aria-valuemin={0} aria-valuemax={100} aria-label={label}>
        <div className="h-full" style={{ width: `${p}%`, background: color }} />
        {po > 0 && <div className="h-full" style={{ width: `${po}%`, background: '#cbd5e1' }} title={t('analytics.coverage.offlineHint')} />}
      </div>
      <div className="mt-1 text-[11px] text-dark-500 tabular-nums">
        <span className="font-semibold" style={{ color }}>{t('analytics.coverage.online', { count: online.toLocaleString(), pct: p })}</span>
        {offline > 0 && (
          <span className="text-slate-400" title={t('analytics.coverage.offlineHint')}>
            {' '}· {t('analytics.coverage.offline', { count: offline.toLocaleString(), pct: pct(offline, total) })}
          </span>
        )}
        {' '}· {t(`analytics.coverage.${pendingKey}`, { count: pending.toLocaleString(), pct: pct(pending, total) })}
      </div>
      {actions.length > 0 && (
        <div className="mt-1 flex flex-wrap gap-x-3 text-[11px]">
          {actions.map((a) => (
            <button key={a.text} onClick={a.onClick} className="text-cyber-700 hover:underline">{a.text}</button>
          ))}
        </div>
      )}
    </div>
  )
}

const chartText = { fontSize: 11, fill: '#64748b' }

const TIMELINE_KEYS = ['vulnerability', 'misconfiguration', 'exposure', 'info'] as const
type TimelineKey = typeof TIMELINE_KEYS[number]

/** Findings alive each day by category, one line each; a checkbox per category turns it on or off.
 *  Info starts off: it is an order of magnitude larger and would flatten the other lines. */
function CategoryTimeline({ rows, labelOf }: { rows: NonNullable<Analytics['category_timeline']>; labelOf: (k: string) => string }) {
  const { t } = useTranslation()
  const [shown, setShown] = useState<Set<TimelineKey>>(new Set(['vulnerability', 'misconfiguration', 'exposure']))
  const toggle = (k: TimelineKey) => setShown((prev) => {
    const next = new Set(prev)
    if (next.has(k)) next.delete(k)
    else next.add(k)
    return next
  })
  const last = rows[rows.length - 1]
  return (
    <div className="border border-dark-800 rounded-xl p-3 md:col-span-2">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
        <h4 className="text-xs font-semibold text-dark-500 uppercase tracking-wider">{t('analytics.categoryTimeline')}</h4>
        <div className="flex flex-wrap items-center gap-3" role="group" aria-label={t('analytics.categoryTimeline')}>
          {TIMELINE_KEYS.map((k) => (
            <label key={k} className="inline-flex items-center gap-1.5 text-xs text-dark-300 cursor-pointer select-none">
              <input type="checkbox" checked={shown.has(k)} onChange={() => toggle(k)}
                     className="w-3.5 h-3.5 rounded" style={{ accentColor: CAT_COLORS[k] }} />
              <span className="inline-block w-2.5 h-2.5 rounded-full" style={{ background: CAT_COLORS[k] }} />
              {labelOf(k)}
              {last && <span className="font-mono text-dark-500">{last[k].toLocaleString()}</span>}
            </label>
          ))}
        </div>
      </div>
      <p className="text-[11px] text-dark-500 mb-2">{t('analytics.categoryTimelineHint')}</p>
      {shown.size === 0 ? (
        <p className="text-xs text-dark-500 italic py-10 text-center">{t('analytics.categoryTimelineNone')}</p>
      ) : (
        <ResponsiveContainer width="100%" height={220}>
          <LineChart data={rows}>
            <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
            <XAxis dataKey="date" tick={chartText} minTickGap={24} />
            <YAxis tick={chartText} allowDecimals={false} />
            <Tooltip formatter={(v, name) => [Number(v).toLocaleString(), labelOf(String(name))]} />
            {TIMELINE_KEYS.filter((k) => shown.has(k)).map((k) => (
              <Line key={k} type="monotone" dataKey={k} name={k} stroke={CAT_COLORS[k]} strokeWidth={2} dot={false} />
            ))}
          </LineChart>
        </ResponsiveContainer>
      )}
    </div>
  )
}

interface AutoCoverage {
  enabled: boolean
  in_window: boolean
  window: { start: string; end: string; timezone: string }
  today: number
  daily_cap: number
  pending: { never: number; stale: number; unprobed: number; down: number; fresh: number }
  to_scan: number
  eta_hours: number
  last_host: string | null
  last_at: string | null
}

/** One line under the coverage bars: is the automatic scan on, what is left, what ran last. */
function AutoCoverageLine({ canControl }: { canControl: boolean }) {
  const { t } = useTranslation()
  const [auto, setAuto] = useState<AutoCoverage | null>(null)
  const [busy, setBusy] = useState(false)
  const load = () => axios.get<AutoCoverage>('/api/coverage/auto').then(({ data }) => setAuto(data)).catch(() => setAuto(null))
  useEffect(() => { load() }, [])
  if (!auto) return null
  const toggle = async () => {
    setBusy(true)
    try {
      await axios.put('/api/settings', { coverage_auto_enabled: !auto.enabled })
      await load()
    } catch { /* only an admin can change it: the line stays as it was */ } finally { setBusy(false) }
  }
  const p = auto.pending
  return (
    <div className="md:col-span-2 text-xs text-dark-400 flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-dark-800 pt-2">
      <span className={auto.enabled ? 'text-emerald-700 font-semibold' : 'text-dark-500 font-semibold'}>
        {t(auto.enabled ? (auto.in_window ? 'analytics.auto.running' : 'analytics.auto.waiting') : 'analytics.auto.off')}
      </span>
      {auto.enabled && (
        <span>{t('analytics.auto.window', { start: auto.window.start, end: auto.window.end, tz: auto.window.timezone })}</span>
      )}
      <span>{t('analytics.auto.today', { done: auto.today, cap: auto.daily_cap })}</span>
      <span>
        {t('analytics.auto.pending', { n: auto.to_scan, never: p.never, stale: p.stale })}
        {auto.to_scan > 0 && auto.eta_hours > 0 && <> · {t('analytics.auto.eta', { hours: auto.eta_hours })}</>}
      </span>
      {(p.unprobed > 0 || p.down > 0) && <span>{t('analytics.auto.probe', { unprobed: p.unprobed, down: p.down })}</span>}
      {auto.last_host && (
        <span>{t('analytics.auto.last', { host: auto.last_host, at: auto.last_at ? new Date(auto.last_at).toLocaleString() : '' })}</span>
      )}
      {canControl && (
        <button onClick={toggle} disabled={busy} className="btn-secondary ml-auto disabled:opacity-50">
          {t(auto.enabled ? 'analytics.auto.pause' : 'analytics.auto.enable')}
        </button>
      )}
    </div>
  )
}

export default function DashboardAnalytics({ companyId, domain = null, onShowHosts, canControl = false }: {
  companyId: number | null
  domain?: string | null
  onShowHosts?: (mode: 'never' | 'stale' | 'offline', kind?: 'hosts' | 'ips') => void
  canControl?: boolean
}) {
  const { t } = useTranslation()
  const [data, setData] = useState<Analytics | null>(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    setData(null)
    setFailed(false)
    axios.get<Analytics>('/api/dashboard/analytics', {
      params: { ...(companyId ? { company_id: companyId } : {}), ...(domain ? { domain } : {}) },
    })
      .then(({ data }) => setData(data))
      .catch(() => { setData(null); setFailed(true) })
  }, [companyId, domain])

  if (!data) return failed ? null : <SkeletonCard lines={4} />

  const sevData = Object.entries(data.findings_by_severity)
    .filter(([, v]) => v > 0)
    .map(([name, value]) => ({ name, value }))
  const catData = Object.entries(data.findings_by_category)
    .map(([name, value]) => ({ name, key: name, value }))
  const catLabel = (key: string) => t(`companyReport.category.${key}`, { defaultValue: key })
  const surfaceKeys = Array.from(new Set(
    data.surface_timeline.flatMap((row) => Object.keys(row).filter((k) => k !== 'date')),
  ))
  const assetTypeKeys = Array.from(new Set(
    data.assets_per_company.flatMap((row) => Object.keys(row).filter((k) => k !== 'company')),
  ))
  const ASSET_TYPE_CATEGORY: Record<string, string> = {
    subdomain: 'subdomains', ip: 'ips', port: 'ports', endpoint: 'endpoints',
    app: 'apps', neighbor: 'neighbors', technology: 'technologies',
    admin_panel: 'admin_panels', exposed_file: 'exposed_files',
  }
  const assetLabel = (key: string) => t(`dashboard.categories.${ASSET_TYPE_CATEGORY[key] ?? key}`, { defaultValue: key })
  const ratingCompanies = Array.from(new Set(data.rating_trend.map((p) => p.company)))
  // Pivot rating trend: one row per date, one key per company
  const ratingByDate = new Map<string, Record<string, unknown>>()
  for (const p of data.rating_trend) {
    const row = ratingByDate.get(p.date) ?? { date: p.date }
    row[p.company] = p.score
    ratingByDate.set(p.date, row)
  }
  const ratingRows = Array.from(ratingByDate.values()).sort((a, b) => String(a.date).localeCompare(String(b.date)))

  const hasFindings = sevData.length > 0
  const hasSurface = data.surface_timeline.length > 0
  const hasRatings = ratingRows.length > 1
  const hasRemediation = data.remediation.length > 0
  const hasAssetsPerCompany = data.assets_per_company.length > 1
  const scanCounts = data.scans_per_company ?? []
  const hasScans = scanCounts.length > 0
  const cov = data.coverage
  const hasCoverage = !!cov && cov.hosts.total > 0
  const neverHosts = cov ? coverageParts(cov.hosts.scanned, cov.hosts.total, cov.hosts.offline, cov.hosts.scanned_offline).pending : 0
  const staleHosts = cov ? coverageParts(cov.hosts.recent, cov.hosts.total, cov.hosts.offline, cov.hosts.recent_offline).pending : 0
  const neverIps = cov ? coverageParts(cov.ips.scanned, cov.ips.total, cov.ips.offline, cov.ips.scanned_offline).pending : 0
  const barActions = (pending: number, offline: number, showPending: () => void, showOffline: () => void): BarAction[] => {
    if (!onShowHosts) return []
    const out: BarAction[] = []
    if (pending > 0) out.push({ text: t('analytics.coverage.showNever', { count: pending.toLocaleString() }), onClick: showPending })
    if (offline > 0) out.push({ text: t('analytics.coverage.showOffline', { count: offline.toLocaleString() }), onClick: showOffline })
    return out
  }
  if (!hasCoverage && !hasFindings && !hasSurface && !hasRatings && !hasRemediation && !hasAssetsPerCompany && !hasScans) return null

  return (
    <SectionCard title={t('analytics.title')} icon={<BarChart3 />}>
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {hasCoverage && cov && (
          <div className="border border-dark-800 rounded-xl p-3 space-y-3 md:col-span-2">
            <div>
              <h4 className="text-xs font-semibold text-dark-500 uppercase tracking-wider">{t('analytics.coverage.title')}</h4>
              <p className="text-[11px] text-dark-500 mt-0.5">{t('analytics.coverage.hint')}</p>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-3">
              <CoverageBar label={t('analytics.coverage.hosts')} hint={t('analytics.coverage.hostsHint')}
                value={cov.hosts.scanned} total={cov.hosts.total} color="#7c3aed"
                offline={cov.hosts.offline} scannedOffline={cov.hosts.scanned_offline}
                actions={barActions(neverHosts, cov.hosts.offline ?? 0, () => onShowHosts?.('never'), () => onShowHosts?.('offline'))} />
              <CoverageBar label={t('analytics.coverage.hostsRecent', { days: cov.days })}
                value={cov.hosts.recent} total={cov.hosts.total} color="#059669" pendingKey="pendingRecent"
                offline={cov.hosts.offline} scannedOffline={cov.hosts.recent_offline}
                actions={onShowHosts && staleHosts > 0
                  ? [{ text: t('analytics.coverage.showStale', { days: cov.days }), onClick: () => onShowHosts('stale') }]
                  : []} />
              {cov.ips.total > 0 && (
                <CoverageBar label={t('analytics.coverage.ips')} hint={t('analytics.coverage.ipsHint')}
                  value={cov.ips.scanned} total={cov.ips.total} color="#0891b2"
                  offline={cov.ips.offline} scannedOffline={cov.ips.scanned_offline}
                  actions={onShowHosts && neverIps > 0
                    ? [{ text: t('analytics.coverage.showIps', { count: neverIps.toLocaleString() }), onClick: () => onShowHosts('never', 'ips') }]
                    : []} />
              )}
              {cov.ips.loose > 0 && (
                <CoverageBar label={t('analytics.coverage.loose')} hint={t('analytics.coverage.looseHint')}
                  value={cov.ips.loose_scanned} total={cov.ips.loose} color="#d97706"
                  offline={cov.ips.loose_offline} scannedOffline={cov.ips.loose_scanned_offline} />
              )}
              <AutoCoverageLine canControl={canControl} />
            </div>
          </div>
        )}

        {hasFindings && (
          <div className="border border-dark-800 rounded-xl p-3">
            <h4 className="text-xs font-semibold text-dark-500 uppercase tracking-wider mb-2">{t('analytics.bySeverity')}</h4>
            <ResponsiveContainer width="100%" height={180}>
              <PieChart>
                <Pie data={sevData} dataKey="value" nameKey="name" innerRadius={45} outerRadius={70} paddingAngle={2}>
                  {sevData.map((s) => <Cell key={s.name} fill={SEV_COLORS[s.name]} />)}
                </Pie>
                <Tooltip />
                <Legend formatter={(v) => <span style={chartText}>{v}</span>} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}

        {hasFindings && (
          <div className="border border-dark-800 rounded-xl p-3">
            <h4 className="text-xs font-semibold text-dark-500 uppercase tracking-wider mb-2">{t('analytics.byCategory')}</h4>
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={catData} layout="vertical">
                <XAxis type="number" tick={chartText} />
                <YAxis
                  type="category"
                  dataKey="key"
                  width={110}
                  tick={(p) => <CategoryAxisTick {...p} labelOf={catLabel} fill={chartText.fill} />}
                />
                <Tooltip content={(p) => <CategoryChartTooltip {...p} labelOf={catLabel} />} />
                <Bar dataKey="value" radius={[0, 4, 4, 0]}>
                  {catData.map((c) => <Cell key={c.name} fill={CAT_COLORS[c.name]} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}

        {(data.category_timeline?.length ?? 0) > 1 && (
          <CategoryTimeline rows={data.category_timeline!} labelOf={catLabel} />
        )}

        {data.per_company.length > 1 && (
          <div className="border border-dark-800 rounded-xl p-3">
            <h4 className="text-xs font-semibold text-dark-500 uppercase tracking-wider mb-2">{t('analytics.perCompany')}</h4>
            <ResponsiveContainer width="100%" height={200}>
              <BarChart data={data.per_company}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="company" tick={chartText} />
                <YAxis tick={chartText} />
                <Tooltip />
                <Legend formatter={(v) => <span style={chartText}>{v}</span>} />
                <Bar dataKey="critical" stackId="s" fill={SEV_COLORS.critical} />
                <Bar dataKey="high" stackId="s" fill={SEV_COLORS.high} />
                <Bar dataKey="medium" stackId="s" fill={SEV_COLORS.medium} />
                <Bar dataKey="low" stackId="s" fill={SEV_COLORS.low} radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}

        {hasSurface && (
          <div className="border border-dark-800 rounded-xl p-3">
            <h4 className="text-xs font-semibold text-dark-500 uppercase tracking-wider mb-2">{t('analytics.surfaceOverTime')}</h4>
            <ResponsiveContainer width="100%" height={200}>
              <AreaChart data={data.surface_timeline}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="date" tick={chartText} />
                <YAxis tick={chartText} />
                <Tooltip />
                <Legend formatter={(v) => <span style={chartText}>{v}</span>} />
                {surfaceKeys.map((k) => (
                  <Area key={k} type="monotone" dataKey={k} stackId="1"
                    stroke={SURFACE_COLORS[k] ?? '#94a3b8'} fill={SURFACE_COLORS[k] ?? '#94a3b8'} fillOpacity={0.35} />
                ))}
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}

        {hasRatings && (
          <div className="border border-dark-800 rounded-xl p-3">
            <h4 className="text-xs font-semibold text-dark-500 uppercase tracking-wider mb-2">{t('analytics.ratingTrend')}</h4>
            <ResponsiveContainer width="100%" height={200}>
              <LineChart data={ratingRows}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="date" tick={chartText} />
                <YAxis domain={[0, 100]} tick={chartText} />
                <Tooltip />
                <Legend formatter={(v) => <span style={chartText}>{v}</span>} />
                {ratingCompanies.map((c, i) => (
                  <Line key={c} type="monotone" dataKey={c} stroke={COMPANY_COLORS[i % COMPANY_COLORS.length]}
                    strokeWidth={2} dot={false} connectNulls />
                ))}
              </LineChart>
            </ResponsiveContainer>
          </div>
        )}

        {hasAssetsPerCompany && (
          <div className="border border-dark-800 rounded-xl p-3">
            <h4 className="text-xs font-semibold text-dark-500 uppercase tracking-wider mb-2">{t('analytics.assetsPerCompany')}</h4>
            <ResponsiveContainer width="100%" height={Math.max(160, data.assets_per_company.length * 32)}>
              <BarChart data={data.assets_per_company} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis type="number" allowDecimals={false} tick={chartText} />
                <YAxis type="category" dataKey="company" width={110} tick={chartText} />
                <Tooltip />
                <Legend formatter={(v) => <span style={chartText}>{assetLabel(v)}</span>} />
                {assetTypeKeys.map((k, i) => (
                  <Bar key={k} dataKey={k} stackId="a" name={k} fill={SURFACE_COLORS[k] ?? COMPANY_COLORS[i % COMPANY_COLORS.length]}
                    radius={i === assetTypeKeys.length - 1 ? [0, 4, 4, 0] : undefined} />
                ))}
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}

        {hasScans && <ScansPerCompany rows={scanCounts} />}

        {hasRemediation && (
          <div className="border border-dark-800 rounded-xl p-3">
            <h4 className="text-xs font-semibold text-dark-500 uppercase tracking-wider mb-2">{t('analytics.remediation')}</h4>
            <ResponsiveContainer width="100%" height={200}>
              <BarChart data={data.remediation} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis type="number" tick={chartText} />
                <YAxis type="category" dataKey="company" width={110} tick={chartText} />
                <Tooltip />
                <Legend formatter={(v) => <span style={chartText}>{v}</span>} />
                <Bar dataKey="fixed" stackId="r" fill="#059669" />
                <Bar dataKey="accepted" stackId="r" fill="#d97706" />
                <Bar dataKey="false_positive" stackId="r" fill="#94a3b8" />
                <Bar dataKey="offline" stackId="r" fill="#cbd5e1" />
                <Bar dataKey="open" stackId="r" fill="#dc2626" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </SectionCard>
  )
}
