import { Fragment, useEffect, useState } from 'react'
import axios from 'axios'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import { Link, useSearchParams } from 'react-router-dom'
import OfflineTag, { type OfflineMark } from './OfflineTag'
import CveRescanProgress from './CveRescanProgress'
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import {
  ArrowLeft,
  ChevronDown,
  ClipboardCheck,
  Cpu,
  Download,
  FileWarning,
  Globe,
  Lock,
  Network,
  Radio,
  Route,
  ScanSearch,
  ShieldAlert,
  Smartphone,
  Users,
  type LucideIcon,
} from 'lucide-react'
import { AssetSummary, Company } from '../types/report'
import { getToken } from '../auth'
import { CategoryAxisTick, CategoryChartTooltip, LinkifyText, PAGE_SIZE, Pager, RiskBadge } from './ui'

interface FindingRow {
  id?: number
  module: string
  finding: string
  risk: 'low' | 'medium' | 'high' | 'critical' | 'info'
  category?: 'vulnerability' | 'misconfiguration' | 'exposure' | 'info'
  /** The asset that owns it (a host or IP; the apex for a domain-level finding) */
  host?: string | null
  status?: 'open' | 'accepted' | 'offline'
  /** Its host is down: listed, but out of the counts */
  offline?: OfflineMark | null
  /** A domain-level finding that names the asset shown: listed, counted in the domain */
  related?: boolean
  /** About the domain as a whole (mail, whois, leaks…): it belongs to no host */
  domain_level?: boolean
}

type Sev = 'critical' | 'high' | 'medium' | 'low' | 'info'
const SEVS: Sev[] = ['critical', 'high', 'medium', 'low', 'info']

/** The consolidated state of one level (company, domain or asset): open findings count */
interface LevelSummary {
  grade: string | null
  score: number | null
  overall_risk: string | null
  open: Record<Sev, number>
  open_total: number
  accepted: number
  offline: number
}

interface HostRow extends LevelSummary {
  host: string
  evaluated_at: string | null
}

interface DomainFindings {
  domain: string
  /** the hidden domain that holds the IPs no name points to */
  holder?: boolean
  /** its latest full scan, to open that scan's report */
  scan_id: string | null
  grade: string | null
  score: number | null
  overall_risk: string | null
  /** when it, or any of its assets, was last really scanned */
  completed_at: string | null
  summary: LevelSummary
  /** how many of `findings` belong to the domain as a whole (not to a host) */
  domain_findings: number
  hosts: HostRow[]
  findings: FindingRow[]
}

interface CategoryTotals {
  vulnerability: number
  misconfiguration: number
  exposure: number
}

interface CompanyFindingsResponse {
  company_id: number
  company_name: string
  generated_at: string
  host: string | null
  summary: LevelSummary
  totals: Record<Sev, number>
  category_totals: CategoryTotals
  domains: DomainFindings[]
}

// Same categories the scoring model weighs (vulnerability 1.0 / misconfiguration
// 0.6 / exposure 0.25) — `info` findings never affect the score and are
// deliberately left out of this chart.
const CATEGORY_COLORS: Record<keyof CategoryTotals, string> = {
  vulnerability: '#e11d48',
  misconfiguration: '#d97706',
  exposure: '#0891b2',
}

interface Props {
  company: Company
  onBack: () => void
  onOpenReport: (scanId: string) => void
}

const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

// What counts first (open, by severity), then what is only listed: accepted, offline, related
const heldRank = (f: FindingRow) => (f.related ? 3 : f.offline || f.status === 'offline' ? 2 : f.status === 'accepted' ? 1 : 0)

function FindingsList({ findings, showHost = false }: { findings: FindingRow[]; showHost?: boolean }) {
  const { t } = useTranslation()
  const [page, setPage] = useState(1)
  const sorted = [...findings].sort((a, b) => heldRank(a) - heldRank(b) || (RANK[a.risk] ?? 9) - (RANK[b.risk] ?? 9))
  const pageItems = sorted.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE)
  return (
    <div className="space-y-2">
      <ul className="divide-y divide-dark-800">
        {pageItems.map((f, i) => {
          const held = heldRank(f) > 0
          return (
            <li key={f.id ?? i} className={clsx('py-2 flex items-start gap-3', held && 'opacity-60')}>
              <RiskBadge risk={f.risk} />
              <span className="text-[10px] px-1.5 py-0.5 rounded-full border bg-dark-900 text-dark-500 border-dark-700 font-mono whitespace-nowrap">
                {f.module}
              </span>
              {showHost && f.host && (
                <span className="text-[10px] px-1.5 py-0.5 rounded-full border bg-white text-cyber-700 border-cyber-200 font-mono whitespace-nowrap">
                  {f.host}
                </span>
              )}
              <LinkifyText text={f.finding} baseUrl={`https://${f.host ?? ''}`} className="text-sm text-dark-200 flex-1" />
              {f.offline && <OfflineTag mark={f.offline} />}
              {f.status === 'accepted' && (
                <span className="text-[10px] px-1.5 py-0.5 rounded-full border bg-amber-50 text-amber-700 border-amber-200 font-semibold whitespace-nowrap"
                      title={t('companyReport.notCounted')}>{t('remediation.status.accepted')}</span>
              )}
              {f.related && (
                <span className="text-[10px] px-1.5 py-0.5 rounded-full border border-dashed bg-white text-dark-500 border-dark-700 font-semibold whitespace-nowrap"
                      title={t('companyReport.relatedHint')}>{t('companyReport.related')}</span>
              )}
            </li>
          )
        })}
      </ul>
      <Pager page={page} total={findings.length} onPage={setPage} />
    </div>
  )
}

/** Open findings by severity, then accepted / offline (listed, not counted) */
function SevCounts({ s, compact = false }: { s: LevelSummary; compact?: boolean }) {
  const { t } = useTranslation()
  return (
    <div className={clsx('flex flex-wrap items-center', compact ? 'gap-2' : 'gap-3')}>
      {SEVS.map((r) => (
        <span key={r} className={clsx('inline-flex items-center gap-1', compact ? 'text-[11px]' : 'text-xs')} title={`${s.open[r]} ${r}`}>
          <RiskBadge risk={r} />
          <span className="font-mono font-semibold text-dark-200">{s.open[r]}</span>
        </span>
      ))}
      {(s.accepted > 0 || s.offline > 0) && (
        <span className="text-[11px] text-dark-500" title={t('companyReport.notCounted')}>
          {s.accepted > 0 && t('companyReport.acceptedN', { count: s.accepted })}
          {s.accepted > 0 && s.offline > 0 && ' · '}
          {s.offline > 0 && t('companyReport.offlineN', { count: s.offline })}
        </span>
      )}
    </div>
  )
}

const gradeChipBig = (g: string | null) =>
  clsx(
    'inline-flex items-center justify-center w-11 h-11 rounded-xl text-lg font-bold border shrink-0',
    g === 'A' && 'bg-emerald-50 text-emerald-700 border-emerald-200',
    g === 'B' && 'bg-cyan-50 text-cyan-700 border-cyan-200',
    g === 'C' && 'bg-amber-50 text-amber-700 border-amber-200',
    g === 'D' && 'bg-orange-50 text-orange-700 border-orange-200',
    g === 'F' && 'bg-red-50 text-red-700 border-red-200',
    !g && 'bg-dark-900 text-dark-500 border-dark-800',
  )

interface CveReport {
  totals: { cves: number; findings: number; open: number; accepted: number; fixed: number; false_positive: number
            offline?: number; retired?: number; kev_open: number; affected_open: number; progress: number | null }
  cves: { cve_id: string; title: string; cvss: number | null; epss: number | null; kev: boolean
          open: number; accepted: number; fixed: number; false_positive: number
          /** hosts that are down (on hold) or retired: neither open nor fixed, out of the progress */
          offline?: number; retired?: number; progress: number | null }[]
}

// CVEs that touch the company's hosts: how many, how far remediation is, the worst ones first
/** What the asset is: the host-level facts of the inventory (not findings) */
interface HostFacts {
  host: {
    kind: string; value: string; domain: string; ips: string[]; http_status: number | null
    first_seen: string | null; last_seen: string | null; scanned_at: string | null
    technologies: { name: string; category: string; version?: string | null }[]
    open_ports: { port: number; service?: string | null }[]
    endpoints: unknown[]; admin_panels: unknown[]; exposed_files: unknown[]
  }
  alive: { status: string; http_status?: number | null; at?: string | null; offline?: unknown } | null
  waf: { status: string; names: string[]; manual?: boolean } | null
}

function HostFactsCard({ facts, companyId }: { facts: HostFacts; companyId: number }) {
  const { t } = useTranslation()
  const h = facts.host
  const alive = facts.alive?.status
  const fact = (label: string, value: React.ReactNode) => (
    <div className="min-w-0">
      <div className="text-[11px] text-dark-500">{label}</div>
      <div className="text-sm text-dark-100 break-words">{value}</div>
    </div>
  )
  const waf = facts.waf
  return (
    <div className="card space-y-3">
      <div className="flex items-center gap-2 flex-wrap">
        <h3 className="text-[15px] font-semibold tracking-tight text-dark-100 flex-1">{t('companyReport.hostFacts')}</h3>
        <Link to={`/companies/${companyId}/assets/${encodeURIComponent(h.value)}`} className="text-xs text-cyber-700 hover:underline">
          {t('companyReport.hostFactsDetail')}
        </Link>
      </div>
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {fact(t('companyReport.factKind'), h.kind === 'ip' ? 'IP' : h.domain && h.value.toLowerCase() === h.domain.toLowerCase() ? t('companyReport.factApex') : t('companyReport.factSub'))}
        {fact(t('companyReport.factDomain'), h.domain || '—')}
        {fact(t('companyReport.factState'),
          <span className={clsx(alive === 'up' ? 'text-emerald-600' : alive === 'down' ? 'text-red-600' : 'text-dark-400')}>
            {t(`companyReport.alive.${alive === 'up' || alive === 'down' ? alive : 'unchecked'}`)}
            {(facts.alive?.http_status ?? h.http_status) ? ` · HTTP ${facts.alive?.http_status ?? h.http_status}` : ''}
          </span>)}
        {fact('WAF', waf?.status === 'yes' ? (waf.names.join(', ') || t('vulnAlerts.waf.yes'))
          : waf?.status === 'no' ? t('vulnAlerts.waf.no') : t('vulnAlerts.waf.unchecked'))}
        {fact('IPs', h.ips.length ? <span className="font-mono text-xs">{h.ips.join(', ')}</span> : '—')}
        {fact(t('companyReport.factPorts'), h.open_ports.length
          ? <span className="font-mono text-xs">{h.open_ports.map((p) => p.service ? `${p.port}/${p.service}` : String(p.port)).join(', ')}</span> : '—')}
        {fact(t('companyReport.factFirstSeen'), fmtDate(h.first_seen) ?? '—')}
        {fact(t('companyReport.factLastScan'), fmtDate(h.scanned_at) ?? '—')}
      </div>
      {h.technologies.length > 0 && (
        <div className="space-y-1">
          <div className="text-[11px] text-dark-500">{t('companyReport.factTech', { count: h.technologies.length })}</div>
          <div className="flex flex-wrap gap-1.5">
            {h.technologies.map((tech) => (
              <span key={`${tech.name}-${tech.version ?? ''}`} className="text-[11px] px-1.5 py-0.5 rounded border border-dark-800 bg-dark-900/40 text-dark-200">
                {tech.name}{tech.version ? <span className="font-mono text-dark-400"> {tech.version}</span> : null}
              </span>
            ))}
          </div>
        </div>
      )}
      <div className="text-[11px] text-dark-500">
        {t('companyReport.factCounts', { endpoints: h.endpoints.length, admin: h.admin_panels.length, files: h.exposed_files.length })}
      </div>
    </div>
  )
}

function CveSection({ companyId, companyName, host }: { companyId: number; companyName: string; host: string }) {
  const { t } = useTranslation()
  const [report, setReport] = useState<CveReport | null>(null)
  const [all, setAll] = useState(false)
  const [rescanMsg, setRescanMsg] = useState('')
  const [rescanning, setRescanning] = useState(false)
  const [rescanNonce, setRescanNonce] = useState(0)
  // Every host of this company with a CVE to settle: one light scan each (version, WAF, host status)
  const rescanAll = async () => {
    setRescanMsg('')
    try {
      const { data: plan } = await axios.post<{ hosts: number; max: number }>(
        '/api/vuln-alerts/rescan-all', { companies: [companyName], dry_run: true })
      if (!plan.hosts) { setRescanMsg(t('vulnAlerts.rescanAll.none')); return }
      if (!window.confirm(t('vulnAlerts.rescanAll.confirm', { count: plan.hosts, max: plan.max }))) return
      setRescanning(true)
      const { data: out } = await axios.post<{ queued: number; already_running: number; not_queued: number }>(
        '/api/vuln-alerts/rescan-all', { companies: [companyName] })
      setRescanNonce((n) => n + 1)
      if (out.not_queued) setRescanMsg(t('vulnAlerts.rescanAll.leftOut', { count: out.not_queued }))
    } catch (err) {
      setRescanMsg(axios.isAxiosError(err) ? String(err.response?.data?.detail || err.message) : t('vulnAlerts.loadError'))
    }
    setRescanning(false)
  }
  const [reloadKey, setReloadKey] = useState(0)
  useEffect(() => {
    axios.get<CveReport>(`/api/companies/${companyId}/cve-report`, { params: host ? { host } : {} })
      .then(({ data }) => setReport(data))
      .catch(() => setReport(null))
  }, [companyId, host, reloadKey])
  if (!report || report.totals.cves === 0) return null
  const tt = report.totals
  const shown = all ? report.cves : report.cves.slice(0, 10)
  const tile = (label: string, value: string | number, tone = 'text-dark-100') => (
    <div className="rounded-lg border border-dark-800 bg-dark-900/40 px-3 py-2.5">
      <div className="text-[11px] text-dark-500">{label}</div>
      <div className={clsx('text-lg font-bold font-mono mt-0.5', tone)}>{value}</div>
    </div>
  )
  return (
    <div className="card space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <ShieldAlert className="w-4 h-4 text-red-600" />
        <h3 className="text-[15px] font-semibold tracking-tight text-dark-100 flex-1">{t('companyReport.cve.title')}</h3>
        {!host && (
          <button onClick={rescanAll} disabled={rescanning} title={t('vulnAlerts.rescanAll.title')}
                  className="text-xs text-cyber-700 hover:underline disabled:opacity-50">
            {t('vulnAlerts.rescanAll.button')}
          </button>
        )}
        <Link to={`/companies/${companyId}/remediations`} className="text-xs text-cyber-700 hover:underline">
          {t('companyReport.cve.openRemediation')}
        </Link>
      </div>
      {rescanMsg && <p className="text-xs text-cyber-700">{rescanMsg}</p>}
      {!host && <CveRescanProgress nonce={rescanNonce} onFinished={() => setReloadKey((k) => k + 1)} />}
      <p className="text-xs text-dark-500">{t('companyReport.cve.hint')}</p>
      <div className={clsx('grid grid-cols-2 gap-3', tt.offline ? 'sm:grid-cols-6' : 'sm:grid-cols-5')}>
        {tile(t('companyReport.cve.cves'), tt.cves)}
        {tile(t('companyReport.cve.open'), tt.open, tt.open ? 'text-red-700' : 'text-dark-100')}
        {tile(t('companyReport.cve.kevOpen'), tt.kev_open, tt.kev_open ? 'text-red-700' : 'text-dark-100')}
        {tile(t('companyReport.cve.fixed'), tt.fixed, 'text-emerald-700')}
        {!!tt.offline && tile(t('companyReport.cve.offline'), tt.offline, 'text-slate-500')}
        {tile(t('companyReport.cve.progress'), tt.progress != null ? `${tt.progress}%` : '—')}
      </div>
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left text-[10px] uppercase tracking-wider text-dark-500">
            <th className="px-2 py-1.5">CVE</th><th className="px-2 py-1.5">CVSS</th><th className="px-2 py-1.5">EPSS</th>
            <th className="px-2 py-1.5">{t('companyReport.cve.status')}</th><th className="px-2 py-1.5">{t('companyReport.cve.progress')}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-dark-800">
          {shown.map((e) => (
            <tr key={e.cve_id}>
              <td className="px-2 py-1.5">
                <Link to={`/companies/${companyId}/remediations?cve=${encodeURIComponent(e.cve_id)}`}
                      className="font-mono text-xs text-cyber-700 hover:underline">{e.cve_id}</Link>
                {e.kev && <span className="ml-1.5 text-[10px] px-1.5 py-0.5 rounded-full font-semibold border bg-red-600 text-white border-red-600">KEV</span>}
                <div className="text-xs text-dark-400 line-clamp-1">{e.title}</div>
              </td>
              <td className="px-2 py-1.5 font-mono text-xs">{e.cvss != null ? e.cvss.toFixed(1) : '—'}</td>
              <td className="px-2 py-1.5 font-mono text-xs">{e.epss != null ? `${(e.epss * 100).toFixed(1)}%` : '—'}</td>
              <td className="px-2 py-1.5 text-xs text-dark-300 whitespace-nowrap">
                {t('companyReport.cve.counts', { open: e.open, accepted: e.accepted, fixed: e.fixed })}
                {!!e.offline && (
                  <span className="ml-1.5 text-slate-500" title={t('remediation.offline.hint')}>
                    · {t('remediation.offline.count', { n: e.offline })}
                  </span>
                )}
              </td>
              <td className="px-2 py-1.5">
                {e.progress == null && e.offline ? (
                  <span className="text-xs text-slate-500">{t('companyReport.cve.noneOnline')}</span>
                ) : (
                  <div className="flex items-center gap-2">
                    <div className="h-1.5 w-24 rounded-full bg-dark-800 overflow-hidden">
                      <div className="h-full bg-emerald-500" style={{ width: `${e.progress ?? 0}%` }} />
                    </div>
                    <span className="text-xs font-mono text-dark-300">{e.progress != null ? `${e.progress}%` : '—'}</span>
                  </div>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {report.cves.length > 10 && (
        <button onClick={() => setAll((v) => !v)} className="text-xs text-cyber-700 hover:underline">
          {all ? t('vulnAlerts.less') : t('vulnAlerts.more', { count: report.cves.length })}
        </button>
      )}
    </div>
  )
}

function CategoryBreakdownCard({ totals }: { totals: CategoryTotals }) {
  const { t } = useTranslation()
  const labelOf = (key: string) => t(`companyReport.category.${key}`)
  const chartData = (['vulnerability', 'misconfiguration', 'exposure'] as const).map((key) => ({
    key,
    label: labelOf(key),
    value: totals[key],
  }))
  const total = chartData.reduce((sum, c) => sum + c.value, 0)

  return (
    <div className="card space-y-3">
      <div className="flex items-center gap-2">
        <ShieldAlert className="w-4 h-4 text-cyber-600" />
        <h3 className="text-[15px] font-semibold tracking-tight text-dark-100 flex-1">
          {t('companyReport.categoryBreakdown')}
        </h3>
        <span className="text-xs text-dark-500 font-mono">{total}</span>
      </div>
      <p className="text-xs text-dark-500">{t('companyReport.categoryBreakdownHint')}</p>
      {total === 0 ? (
        <p className="text-sm text-dark-500 text-center py-4">{t('companyReport.categoryNone')}</p>
      ) : (
        <div className="h-32">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData} layout="vertical" margin={{ top: 0, right: 16, bottom: 0, left: 0 }}>
              <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: '#6b7280' }} tickLine={false} axisLine={{ stroke: '#e6e9f0' }} />
              <YAxis
                type="category"
                dataKey="key"
                width={110}
                tickLine={false}
                axisLine={false}
                tick={(p) => <CategoryAxisTick {...p} labelOf={labelOf} />}
              />
              <Tooltip
                cursor={{ fill: '#f8fafc' }}
                content={(p) => <CategoryChartTooltip {...p} labelOf={labelOf} />}
              />
              <Bar dataKey="value" radius={[0, 4, 4, 0]} barSize={18} isAnimationActive={false}>
                {chartData.map((c) => (
                  <Cell key={c.key} fill={CATEGORY_COLORS[c.key]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  )
}

const fmtDate = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleDateString() : null)

/** One row per asset of a domain; a row opens that asset's own findings */
function AssetsTable({ hosts, findings, companyId }: { hosts: HostRow[]; findings: FindingRow[]; companyId: number }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState<string | null>(null)
  const [page, setPage] = useState(1)
  const th = 'px-2 py-1.5 text-left text-[10px] uppercase tracking-wider text-dark-500 whitespace-nowrap'
  const td = 'px-2 py-1.5 text-xs text-dark-300 font-mono'
  const sorted = [...hosts].sort((a, b) => (b.open.critical - a.open.critical) || (b.open.high - a.open.high)
    || (b.open_total - a.open_total) || a.host.localeCompare(b.host))
  const rows = sorted.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE)
  return (
    <div className="space-y-2">
      <table className="w-full">
        <thead>
          <tr className="border-b border-dark-800">
            <th className={th}>{t('companyReport.assetCol')}</th>
            <th className={th}>{t('companyReport.gradeCol')}</th>
            {(['critical', 'high', 'medium', 'low'] as Sev[]).map((r) => <th key={r} className={th}><RiskBadge risk={r} /></th>)}
            <th className={th} title={t('companyReport.notCounted')}>{t('companyReport.heldCol')}</th>
            <th className={th}>{t('companyReport.lastScanCol')}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-dark-800">
          {rows.map((h) => {
            const mine = findings.filter((f) => !f.related && !f.domain_level && f.host === h.host)
            const isOpen = open === h.host
            return (
              <Fragment key={h.host}>
                <tr className={clsx(mine.length > 0 && 'cursor-pointer hover:bg-dark-800/40')}
                    onClick={() => mine.length > 0 && setOpen(isOpen ? null : h.host)}>
                  <td className="px-2 py-1.5 text-xs">
                    <span className="inline-flex items-center gap-1">
                      {mine.length > 0 && <ChevronDown className={clsx('w-3 h-3 text-dark-500 transition-transform', !isOpen && '-rotate-90')} />}
                      <Link to={`/companies/${companyId}/assets/${encodeURIComponent(h.host)}`} onClick={(e) => e.stopPropagation()}
                            className="font-mono text-cyber-700 hover:underline break-all">{h.host}</Link>
                    </span>
                  </td>
                  <td className="px-2 py-1.5">
                    {h.grade
                      ? <span className={gradeChipSmall(h.grade)} title={h.score != null ? `${h.score}/100` : undefined}>{h.grade}</span>
                      : <span className="text-[11px] text-dark-500" title={t('companyReport.notEvaluatedHint')}>{t('companyReport.notEvaluated')}</span>}
                  </td>
                  {(['critical', 'high', 'medium', 'low'] as Sev[]).map((r) => (
                    <td key={r} className={clsx(td, h.open[r] === 0 && 'text-dark-600')}>{h.open[r]}</td>
                  ))}
                  <td className={clsx(td, 'text-dark-500')}>{h.accepted + h.offline || '—'}</td>
                  <td className="px-2 py-1.5 text-[11px] text-dark-500 whitespace-nowrap">{fmtDate(h.evaluated_at) ?? '—'}</td>
                </tr>
                {isOpen && (
                  <tr className="bg-dark-900/40">
                    <td colSpan={8} className="px-4 py-2"><FindingsList findings={mine} /></td>
                  </tr>
                )}
              </Fragment>
            )
          })}
        </tbody>
      </table>
      <Pager page={page} total={hosts.length} onPage={setPage} />
    </div>
  )
}

const gradeChipSmall = (g: string | null) => clsx(gradeChipBig(g), '!w-7 !h-7 !text-xs !rounded-lg')

/** A domain: its grade over its own findings and its assets', the domain-level findings, the assets */
function DomainCard({ d, companyId, onOpenReport }: { d: DomainFindings; companyId: number; onOpenReport: (id: string) => void }) {
  const { t } = useTranslation()
  const domainLevel = d.findings.filter((f) => f.domain_level && !f.related)
  const evaluated = !!d.grade || d.findings.length > 0
  return (
    <div className="card space-y-3">
      <div className="flex items-center gap-3 flex-wrap">
        <span className={gradeChipBig(d.grade)} title={d.score != null ? `${d.score}/100` : undefined}>{d.grade ?? '—'}</span>
        <div>
          <div className="font-mono font-semibold text-dark-100">{d.holder ? t('companyReport.ipsWithoutHost') : d.domain}</div>
          <div className="text-xs text-dark-500">
            {d.score != null && <span className="font-mono">{d.score}/100 · </span>}
            {t('companyReport.assetsN', { count: d.hosts.length })}
            {' · '}
            {d.completed_at ? t('companyReport.lastEvaluated', { date: new Date(d.completed_at).toLocaleString() }) : t('companyReport.neverScanned')}
          </div>
        </div>
        {d.overall_risk && d.grade && <RiskBadge risk={d.overall_risk as FindingRow['risk']} />}
        <span className="flex-1" />
        <SevCounts s={d.summary} compact />
        {d.scan_id && (
          <button onClick={() => onOpenReport(d.scan_id!)} className="btn-secondary inline-flex items-center gap-1.5"
                  title={t('companyReport.lastFullScanHint')}>
            <FileWarning className="w-4 h-4" /> {t('companyReport.viewLastFullScan')}
          </button>
        )}
      </div>
      {!evaluated ? (
        <p className="text-sm text-dark-500">{t('companyReport.domainNotEvaluated')}</p>
      ) : (
        <>
          {domainLevel.length > 0 && (
            <div className="space-y-1">
              <h4 className="text-xs font-semibold text-dark-400 uppercase tracking-wider">
                {t('companyReport.domainFindings', { count: domainLevel.length })}
              </h4>
              <p className="text-[11px] text-dark-500">{t('companyReport.domainFindingsHint')}</p>
              <FindingsList findings={domainLevel} />
            </div>
          )}
          {d.hosts.length > 0 && (
            <div className="space-y-1">
              <h4 className="text-xs font-semibold text-dark-400 uppercase tracking-wider">{t('companyReport.assetsTitle', { count: d.hosts.length })}</h4>
              <AssetsTable hosts={d.hosts} findings={d.findings} companyId={companyId} />
            </div>
          )}
          {domainLevel.length === 0 && d.hosts.length === 0 && (
            <p className="text-sm text-dark-500">{t('companyReport.noCurrentFindings')}</p>
          )}
        </>
      )}
    </div>
  )
}

const ASSET_CARDS: { key: keyof AssetSummary; labelKey: string; icon: LucideIcon }[] = [
  { key: 'subdomains', labelKey: 'subdomains', icon: Globe },
  { key: 'ips', labelKey: 'ips', icon: Network },
  { key: 'endpoints', labelKey: 'endpoints', icon: Route },
  { key: 'technologies', labelKey: 'technologies', icon: Cpu },
  { key: 'admin_panels', labelKey: 'admin_panels', icon: Lock },
  { key: 'exposed_files', labelKey: 'exposed_files', icon: FileWarning },
  { key: 'open_ports', labelKey: 'ports', icon: Radio },
  { key: 'apps', labelKey: 'apps', icon: Smartphone },
  { key: 'neighbors', labelKey: 'neighbors', icon: Users },
]

export default function CompanyReportView({ company, onBack, onOpenReport }: Props) {
  const { t } = useTranslation()
  const [searchParams, setSearchParams] = useSearchParams()
  const hostFilter = searchParams.get('host') ?? ''
  const [data, setData] = useState<CompanyFindingsResponse | null>(null)
  const [assets, setAssets] = useState<AssetSummary | null>(null)
  const [facts, setFacts] = useState<HostFacts | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [downloadingPdf, setDownloadingPdf] = useState(false)

  const handleDownloadPdf = async () => {
    setDownloadingPdf(true)
    try {
      const res = await fetch(`/api/companies/${company.id}/report.pdf${hostFilter ? `?host=${encodeURIComponent(hostFilter)}` : ''}`, {
        headers: { Authorization: `Bearer ${getToken() ?? ''}` },
      })
      if (!res.ok) {
        let detail = `HTTP ${res.status}`
        try { const j = await res.json(); detail = j.detail || detail } catch {}
        throw new Error(detail)
      }
      const blob = await res.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `sauron_${(hostFilter ? `${company.name}_${hostFilter}` : company.name).replace(/[^a-z0-9.]+/gi, '_')}.pdf`
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      alert(t('report.pdfError', { msg: e instanceof Error ? e.message : String(e) }))
    } finally {
      setDownloadingPdf(false)
    }
  }

  const load = async () => {
    setLoading(true)
    setError('')
    // A host report describes that asset; the company one, the whole inventory
    const [findingsRes, assetsRes] = await Promise.allSettled([
      axios.get<CompanyFindingsResponse>(`/api/companies/${company.id}/findings`, { params: hostFilter ? { host: hostFilter } : {} }),
      hostFilter
        ? axios.get<HostFacts>(`/api/companies/${company.id}/hosts/${encodeURIComponent(hostFilter)}`)
        : axios.get<{ summary: AssetSummary }>(`/api/companies/${company.id}/assets`),
    ])
    if (findingsRes.status === 'fulfilled') {
      setData(findingsRes.value.data)
    } else {
      const err = findingsRes.reason
      setError(axios.isAxiosError(err) ? err.response?.data?.detail || err.message : t('companyReport.loadError'))
    }
    setFacts(null)
    setAssets(null)
    if (assetsRes.status === 'fulfilled') {
      if (hostFilter) setFacts(assetsRes.value.data as HostFacts)
      else setAssets((assetsRes.value.data as { summary: AssetSummary }).summary)
    }
    setLoading(false)
  }

  useEffect(() => { load() }, [company.id, hostFilter]) // eslint-disable-line react-hooks/exhaustive-deps

  const evaluatedDomains = data?.domains.filter((d) => !d.holder && (d.completed_at || d.findings.length > 0)) ?? []
  const anything = !!data && data.domains.some((d) => d.completed_at || d.findings.length > 0)
  const hostDomain = hostFilter ? data?.domains[0] : undefined
  const hostRow = hostDomain?.hosts[0]
  const ownFindings = hostDomain?.findings.filter((f) => !f.related) ?? []
  const relatedFindings = hostDomain?.findings.filter((f) => f.related) ?? []

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center gap-3">
        <button onClick={onBack} className="btn-secondary inline-flex items-center gap-1.5">
          <ArrowLeft className="w-4 h-4" /> {t('common.back')}
        </button>
        <div className="flex-1 min-w-[200px]">
          <h2 className="text-xl font-semibold tracking-tight text-dark-100">
            {hostFilter ? t('companyReport.hostReportTitle', { host: hostFilter, name: company.name }) : t('companyReport.reportTitle', { name: company.name })}
          </h2>
          {hostFilter && (
            <button
              onClick={() => setSearchParams({})}
              title={t('remediation.hostFilterClear')}
              className="mt-1 inline-flex items-center gap-1 rounded-full border border-cyber-300 bg-cyber-50 px-2 py-0.5 font-mono text-xs text-cyber-700 hover:bg-cyber-100"
            >
              {t('companyReport.backToCompany')} ✕
            </button>
          )}
          {data && (
            <div className="text-xs text-dark-500">
              {t(hostFilter ? 'companyReport.currentStateHost' : 'companyReport.currentState')} · {t('companyReport.generated', { date: new Date(data.generated_at).toLocaleString() })}
            </div>
          )}
        </div>
        <Link
          to={`/companies/${company.id}/remediations${hostFilter ? `?host=${encodeURIComponent(hostFilter)}` : ''}`}
          className="btn-secondary inline-flex items-center gap-1.5"
          title={t('report.openRemediationTitle')}
        >
          <ClipboardCheck className="w-4 h-4" /> {t('dashboard.remediation')}
        </Link>
        <button
          onClick={handleDownloadPdf}
          disabled={downloadingPdf || !anything}
          className="btn-secondary inline-flex items-center gap-1.5 disabled:opacity-50"
        >
          <Download className="w-4 h-4" /> {t('companyReport.downloadPdf')}
        </button>
      </div>

      {error && (
        <div className="card border-red-200 bg-red-50 text-red-700 text-sm">{error}</div>
      )}

      {loading && !data && (
        <div className="space-y-4">
          {[0, 1].map((i) => (
            <div key={i} className="card space-y-3 animate-pulse">
              <div className="flex items-center gap-3">
                <div className="w-11 h-11 rounded-xl bg-dark-800" />
                <div className="h-4 w-40 rounded bg-dark-800" />
              </div>
              <div className="h-3 w-full rounded bg-dark-800" />
              <div className="h-3 w-2/3 rounded bg-dark-800" />
            </div>
          ))}
        </div>
      )}

      {data && !anything && !error && (
        <div className="card text-center text-dark-500 py-12 text-sm space-y-3">
          <ScanSearch className="w-8 h-8 mx-auto text-dark-600" />
          <p>{t(hostFilter ? 'companyReport.hostNotEvaluated' : 'companyReport.nothingEvaluated')}</p>
          <p className="text-xs">{t(hostFilter ? 'companyReport.hostNotEvaluatedHint' : 'companyReport.nothingEvaluatedHint')}</p>
        </div>
      )}

      {/* The level shown: its grade (scoring model over its open findings) and what it holds */}
      {data && anything && (
        <div className="card flex flex-wrap items-center gap-4">
          <span className={clsx(gradeChipBig(data.summary.grade), '!w-16 !h-16 !text-3xl')}>{data.summary.grade ?? '—'}</span>
          <div className="space-y-1 flex-1 min-w-[220px]">
            <div className="text-sm text-dark-200">
              {data.summary.score != null && <span className="font-mono font-semibold">{data.summary.score}/100 · </span>}
              {t('companyReport.openN', { count: data.summary.open_total })}
              {!hostFilter && <> · {t('companyReport.domainsEvaluated', { evaluated: evaluatedDomains.length, total: data.domains.filter((d) => !d.holder).length })}</>}
            </div>
            <p className="text-[11px] text-dark-500">{t(hostFilter ? 'companyReport.hostHint' : 'companyReport.consolidatedHint')}</p>
          </div>
          <SevCounts s={data.summary} />
        </div>
      )}

      {hostFilter && facts && <HostFactsCard facts={facts} companyId={company.id} />}

      {data && anything && <CategoryBreakdownCard totals={data.category_totals} />}
      {data && <CveSection companyId={company.id} companyName={company.name} host={hostFilter} />}

      {/* One asset: its own findings (they count), then the domain-level ones that name it */}
      {hostFilter && hostDomain && (
        <div className="card space-y-3">
          <div className="flex items-center gap-2 flex-wrap">
            <h3 className="text-[15px] font-semibold tracking-tight text-dark-100 flex-1">
              {t('companyReport.hostFindings', { host: hostFilter })}
            </h3>
            {hostRow?.evaluated_at && <span className="text-xs text-dark-500">{t('companyReport.lastEvaluated', { date: new Date(hostRow.evaluated_at).toLocaleString() })}</span>}
          </div>
          {ownFindings.length > 0 ? <FindingsList findings={ownFindings} /> : <p className="text-sm text-dark-500">{t('companyReport.noCurrentFindings')}</p>}
          {relatedFindings.length > 0 && (
            <div className="space-y-1 pt-2 border-t border-dark-800">
              <h4 className="text-xs font-semibold text-dark-400 uppercase tracking-wider">{t('companyReport.relatedTitle', { count: relatedFindings.length })}</h4>
              <p className="text-[11px] text-dark-500">{t('companyReport.relatedHint')}</p>
              <FindingsList findings={relatedFindings} />
            </div>
          )}
        </div>
      )}

      {/* Company: one card per domain (and the IPs no name points to) */}
      {!hostFilter && data?.domains.map((d) => (
        <DomainCard key={d.domain} d={d} companyId={company.id} onOpenReport={onOpenReport} />
      ))}

      {/* Asset inventory summary (company report only) */}
      {!hostFilter && assets && (
        <div className="card space-y-3">
          <div className="flex items-center gap-2">
            <h3 className="text-[15px] font-semibold tracking-tight text-dark-100 flex-1">
              {t('companyReport.assetSummary')}
            </h3>
            {assets.new_last_cycle > 0 && (
              <span className="text-[10px] px-1.5 py-0.5 rounded-full font-semibold border bg-emerald-50 text-emerald-700 border-emerald-200">
                {t('common.newItems', { count: assets.new_last_cycle })}
              </span>
            )}
          </div>
          <div className="grid grid-cols-3 sm:grid-cols-5 gap-3">
            {ASSET_CARDS.map(({ key, labelKey, icon: Icon }) => (
              <div key={key} className="rounded-lg border border-dark-800 bg-dark-900/40 px-3 py-2.5">
                <div className="flex items-center gap-1.5 text-dark-500 text-[11px]">
                  <Icon className="w-3.5 h-3.5" />
                  {t(`dashboard.categories.${labelKey}`)}
                </div>
                <div className="text-lg font-bold font-mono text-dark-100 mt-0.5">
                  {assets[key] ?? 0}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
