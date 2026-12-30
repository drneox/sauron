import { Fragment, useEffect, useMemo, useRef, useState } from 'react'
import axios from 'axios'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import IntelxReveal from './IntelxReveal'
import {
  ArrowLeft,
  Bot,
  Check,
  ChevronDown,
  ChevronRight,
  ClipboardCheck,
  Download,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  Undo2,
} from 'lucide-react'
import { Company } from '../types/report'
import { LinkifyText, PAGE_SIZE, Pager, RiskBadge, SkeletonTable, downloadCsv } from './ui'
import { hostSearch } from './hostSearch'

/** AI triage suggestion stored beside a finding. Only a suggestion: it never
 * changes the status or the score; a person accepts it or ignores it. */
export interface Triage {
  verdict: 'confirmed' | 'public_by_design' | 'noise'
  reason: string
  model?: string
  at?: string
}

export interface RemediationFinding {
  id: number
  module: string
  text: string
  /** The specific host the finding is about (may be a subdomain of `domain`
   * below, when it came from a fanned-out host scan); null when no single
   * host applies (e.g. a secret-verification note). */
  host: string | null
  /** Extra structured context the module's own result had (e.g. a leak
   * source, an HTTP status/size, a response snippet) — plain key/value,
   * shown in the expanded row when the one-line text isn't enough. */
  evidence: Record<string, string | number | boolean | string[]> | null
  triage?: Triage | null
  /** `frontend_cve` findings only: what the line says (library, version, CVE, fix) plus the scores when the CVE is also an alert */
  cve_info?: { cve: string | null; technology: string; version: string; fix: string | null
    cvss?: number | null; epss?: number | null; kev?: boolean; kev_added?: string | null } | null
  /** CVE findings only: is the host up, from its latest `alive` probe. Down is only a mark */
  alive?: { status: 'up' | 'down' | 'unchecked'; reason?: string | null; http_status?: number | null; at?: string | null
            /** Set once the outage is confirmed: the host's findings are then on hold */
            offline?: { since: string | null; reason: string | null; retire_suggested?: boolean } | null } | null
  /** CVE findings only: the WAF verdict of the host (scan or manual mark) */
  waf?: { status: 'yes' | 'no' | 'unchecked'; names: string[]; manual?: boolean; at?: string | null } | null
  risk: 'low' | 'medium' | 'high' | 'critical' | 'info'
  category: string
  frameworks: string[]
  /** offline: Sauron put it on hold because its host is down (status_before says what it was);
   * retired: closed with its host, which a person retired. Neither is open nor fixed. */
  status: 'open' | 'accepted' | 'fixed' | 'false_positive' | 'offline' | 'retired'
  status_before?: 'open' | 'accepted' | null
  offline_since?: string | null
  /** Findings on hold: the outage of the host (only while it is still down) */
  outage?: { since: string | null; reason: string | null; checked_at: string | null; retire_suggested: boolean } | null
  notes: string
  first_seen_scan_id: string
  last_seen_scan_id: string
  first_seen_at: string | null
  last_seen_at: string | null
  fixed_at: string | null
}

interface RemediationDomain {
  domain: string
  /** Set in the all-companies list */
  company_id?: number
  company_name?: string
  counts: Record<string, number>
  findings: RemediationFinding[]
}

interface RemediationsResponse {
  company_id: number | null
  company_name: string | null
  generated_at: string
  totals: {
    open: number
    accepted: number
    fixed: number
    false_positive: number
    offline: number
    retired: number
    by_risk: Record<string, number>
    auto_fixed_week: number
  }
  domains: RemediationDomain[]
  triage?: { running: boolean; pending: number; done: number } | null
}

type AiVerdict = 'confirmed' | 'public_by_design' | 'noise'
const AI_VERDICTS: AiVerdict[] = ['confirmed', 'public_by_design', 'noise']
// Every filter starts with all its boxes ticked (= show everything); "none" is a finding the AI has not judged
const AI_KEYS: string[] = [...AI_VERDICTS, 'none']
const STATUS_KEYS: string[] = ['open', 'accepted', 'offline', 'false_positive', 'fixed', 'retired']
const CATEGORY_KEYS: string[] = ['vulnerability', 'misconfiguration', 'exposure', 'info']
const SORT_DEFAULT: string[] = ['risk']
const AI_STYLE: Record<AiVerdict, string> = {
  confirmed: 'bg-rose-50 text-rose-700 border-rose-200',
  public_by_design: 'bg-fuchsia-50 text-fuchsia-700 border-fuchsia-200',
  noise: 'bg-fuchsia-50 text-fuchsia-700 border-fuchsia-200',
}
const aiVerdictOf = (r: { status: string; triage?: Triage | null }): AiVerdict | null =>
  r.status === 'open' && r.triage && (AI_VERDICTS as string[]).includes(r.triage.verdict) ? (r.triage.verdict as AiVerdict) : null
const confirmedByAi = (r: { status: string; triage?: Triage | null }) => aiVerdictOf(r) === 'confirmed'
// The filter groups by what the detail shows: a closed finding keeps the verdict the AI gave it
const aiKeyOf = (r: { status: string; triage?: Triage | null }): string =>
  r.triage && (AI_VERDICTS as string[]).includes(r.triage.verdict) ? r.triage.verdict : 'none'
const suggestsDismissal = (r: { status: string; triage?: Triage | null }) =>
  r.status === 'open' && !!r.triage && (r.triage.verdict === 'public_by_design' || r.triage.verdict === 'noise')

interface Props {
  /** null = every company at once */
  company: Company | null
  readOnly?: boolean
  onBack: () => void
}

interface LeakcheckResult {
  status: 'ok' | 'not_configured' | 'error'
  found?: number
  records?: Record<string, unknown>[]
  error?: string
}

// One row's worth of manual LeakCheck lookup state, keyed by finding id so
// each expanded row remembers its own term/result independently.
function LeakcheckLookup({ available }: { available: boolean }) {
  const { t } = useTranslation()
  const [term, setTerm] = useState('')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState<LeakcheckResult | null>(null)

  const run = async () => {
    const clean = term.trim()
    if (!clean) return
    setLoading(true)
    setResult(null)
    try {
      const { data } = await axios.get<LeakcheckResult>('/api/leakcheck/query', { params: { term: clean } })
      setResult(data)
    } catch (err) {
      setResult({ status: 'error', error: axios.isAxiosError(err) ? err.response?.data?.detail || err.message : String(err) })
    }
    setLoading(false)
  }

  if (!available) {
    return <p className="text-[11px] text-dark-500 italic">{t('remediation.leakcheck.unavailable')}</p>
  }

  return (
    <div className="rounded-md bg-dark-900/50 border border-dark-800 px-3 py-2 mt-1 space-y-2">
      <div className="flex items-center gap-1.5">
        <Search className="w-3.5 h-3.5 text-dark-500 shrink-0" />
        <span className="text-[11px] text-dark-500">{t('remediation.leakcheck.label')}</span>
      </div>
      <div className="flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
        <input
          type="text"
          value={term}
          onChange={(e) => setTerm(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') run() }}
          placeholder={t('remediation.leakcheck.placeholder')}
          spellCheck={false}
          className="flex-1 min-w-0 bg-white border border-dark-700 rounded-lg px-2.5 py-1 text-xs font-mono text-dark-200 placeholder:text-dark-600 focus:outline-none focus:border-cyber-500"
        />
        <button
          onClick={run}
          disabled={loading || !term.trim()}
          className="btn-secondary text-[11px] px-2.5 py-1 disabled:opacity-50 disabled:cursor-wait"
        >
          {loading ? t('common.loading') : t('remediation.leakcheck.check')}
        </button>
      </div>
      <p className="text-[10px] text-dark-600">{t('remediation.leakcheck.disclaimer')}</p>
      {result?.status === 'not_configured' && (
        <p className="text-[11px] text-amber-600">{t('remediation.leakcheck.notConfigured')}</p>
      )}
      {result?.status === 'error' && (
        <p className="text-[11px] text-red-600">{t('remediation.leakcheck.error', { msg: result.error })}</p>
      )}
      {result?.status === 'ok' && (result.found ?? 0) === 0 && (
        <p className="text-[11px] text-emerald-600">{t('remediation.leakcheck.clean')}</p>
      )}
      {result?.status === 'ok' && (result.records ?? []).length > 0 && (
        <div className="space-y-1.5">
          {(result.records ?? []).map((rec, i) => (
            <dl key={i} className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5 border border-dark-800 rounded px-2 py-1.5">
              {Object.entries(rec).map(([key, value]) => (
                <Fragment key={key}>
                  <dt className="text-dark-500 whitespace-nowrap">{key}</dt>
                  <dd className="text-dark-200 font-mono break-all">
                    {typeof value === 'object' ? JSON.stringify(value) : String(value)}
                  </dd>
                </Fragment>
              ))}
            </dl>
          ))}
        </div>
      )}
    </div>
  )
}

/** Both kinds of CVE finding (the monitored alerts and the libraries the page loads) read the same way */
const CVE_MODULES = ['vuln_alert', 'frontend_cve']
interface CveFacts {
  cve: string; technology: string; version: string; fix: string | null
  cvss: number | null; epss: number | null; kev: boolean; kevAdded: string | null
}
function cveFacts(r: RemediationFinding): CveFacts | null {
  if (r.module === 'frontend_cve' && r.cve_info) {
    const i = r.cve_info
    return { cve: i.cve ?? '', technology: i.technology, version: i.version, fix: i.fix,
      cvss: i.cvss ?? null, epss: i.epss ?? null, kev: i.kev === true, kevAdded: i.kev_added ?? null }
  }
  const ev = r.evidence
  if (r.module === 'vuln_alert' && ev && typeof ev.technology === 'string') {
    return { cve: typeof ev.cve === 'string' ? ev.cve : '', technology: ev.technology,
      version: ev.version != null ? String(ev.version) : '', fix: null,
      cvss: typeof ev.cvss === 'number' ? ev.cvss : null, epss: typeof ev.epss === 'number' ? ev.epss : null,
      kev: ev.exploited === true, kevAdded: typeof ev.kev_added === 'string' ? ev.kev_added : null }
  }
  return null
}
/** The detail rows of a finding: its stored evidence, or for a library finding what its line says */
function evidenceOf(r: RemediationFinding): Record<string, string | number | boolean | string[]> | null {
  if (r.evidence && Object.keys(r.evidence).length) return r.evidence
  const f = r.module === 'frontend_cve' ? cveFacts(r) : null
  if (!f) return null
  const out: Record<string, string | number | boolean | string[]> = { technology: f.technology, version: f.version }
  if (f.cve) out.cve = f.cve
  if (f.fix) out.fixed_in = f.fix
  if (f.cvss != null) out.cvss = f.cvss
  if (f.epss != null) out.epss = f.epss
  if (f.cvss != null || f.kev) out.exploited = f.kev
  if (f.kevAdded) out.kev_added = f.kevAdded
  return out
}

export type AliveInfo = NonNullable<RemediationFinding['alive']>
/** "Active · 200", "Down (no DNS)", "Not checked" */
export function aliveText(a: AliveInfo, t: (key: string, opts?: Record<string, unknown>) => string): string {
  if (a.status === 'up') return `${t('remediation.alive.up')}${a.http_status ? ` · ${a.http_status}` : ''}`
  const why = t(`remediation.alive.reason.${a.reason || 'no_response'}`)
  if (a.status === 'down' && a.offline) {
    // Confirmed outage: say since when, since that is when its findings went on hold
    const since = a.offline.since ? ` ${t('remediation.offline.since', { date: new Date(a.offline.since).toLocaleDateString() })}` : ''
    return `${t('remediation.status.offline')}${since} (${why})`
  }
  if (a.status === 'down') return `${t('remediation.alive.down')} (${why})`
  return t('remediation.alive.unchecked')
}

type WafInfo = NonNullable<RemediationFinding['waf']>
/** The WAF of a host as text: its name(s) when there is one, "(manual)" when set by hand */
function wafText(waf: WafInfo, t: (key: string) => string): string {
  const base = waf.status === 'yes' ? (waf.names.join(', ') || t('vulnAlerts.waf.yes'))
    : waf.status === 'no' ? t('vulnAlerts.waf.no') : t('vulnAlerts.waf.unchecked')
  return waf.manual ? `${base} · ${t('vulnAlerts.waf.manual')}` : base
}

interface FilterOption { key: string; label: string; count?: number; help?: string }

/** One filter button with a menu of checkboxes. All boxes ticked (the default) shows everything;
 * unticking narrows it. The same control serves status, type, AI verdict and sorting. */
function MultiFilter({ label, title, options, value, onChange, tone, clearLabel, noneLabel, ordered, defaults }: {
  label: string
  title?: string
  options: FilterOption[]
  value: string[]
  onChange: (next: string[]) => void
  tone: string
  clearLabel: string
  /** When given, the menu also offers "untick all" so the filter can be built up from nothing */
  noneLabel?: string
  /** The order the boxes were ticked matters (sorting): show it as 1, 2, 3… */
  ordered?: boolean
  /** What the boxes go back to (everything ticked, unless said otherwise) */
  defaults?: string[]
}) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false) }
    document.addEventListener('mousedown', close)
    return () => document.removeEventListener('mousedown', close)
  }, [open])
  const counted = options.some((o) => o.count !== undefined)
  const reset = defaults ?? options.map((o) => o.key)
  const changed = ordered
    ? value.join('|') !== reset.join('|')
    : value.length !== reset.length || reset.some((k) => !value.includes(k))
  const picked = ordered
    ? value.map((k) => options.find((o) => o.key === k)).filter((o): o is FilterOption => !!o)
    : options.filter((o) => value.includes(o.key))
  return (
    <div className="relative" ref={ref}>
      <button
        onClick={() => setOpen((v) => !v)}
        title={title}
        className={clsx(
          'inline-flex items-center gap-1.5 text-xs px-3 py-1.5 border rounded-lg transition-colors duration-150',
          changed ? `${tone} font-medium` : 'bg-white hover:bg-dark-900 border-dark-700 text-dark-200',
        )}
      >
        {label}
        {changed && picked.length > 0 && (
          <span className="max-w-[12rem] truncate">: {picked.map((o) => o.label).join(', ')}</span>
        )}
        {counted && (
          <span className="font-mono text-[10px] text-dark-500">
            {picked.reduce((n, o) => n + (o.count ?? 0), 0)}
          </span>
        )}
        <ChevronDown className="w-3 h-3" />
      </button>
      {open && (
        <div className="absolute z-20 mt-1 min-w-[15rem] rounded-lg border border-dark-700 bg-white shadow-lg py-1">
          {options.map((o) => (
            <label
              key={o.key}
              title={o.help || undefined}
              className="flex items-center gap-2 px-3 py-1.5 text-xs text-dark-200 hover:bg-dark-900 cursor-pointer"
            >
              <input
                type="checkbox"
                checked={value.includes(o.key)}
                onChange={() => onChange(value.includes(o.key) ? value.filter((x) => x !== o.key) : [...value, o.key])}
              />
              <span className="flex-1">{o.label}</span>
              {ordered && value.includes(o.key) && (
                <span className="font-mono text-[10px] text-dark-500">{value.indexOf(o.key) + 1}</span>
              )}
              {o.count !== undefined && <span className="font-mono text-[10px] text-dark-500">{o.count}</span>}
            </label>
          ))}
          {(changed || noneLabel) && (
            <div className="flex border-t border-dark-800">
              {changed && (
                <button
                  onClick={() => onChange(reset)}
                  className="flex-1 text-left px-3 py-1.5 text-xs text-dark-500 hover:bg-dark-900"
                >
                  {clearLabel}
                </button>
              )}
              {noneLabel && value.length > 0 && (
                <button
                  onClick={() => onChange([])}
                  className="flex-1 text-left px-3 py-1.5 text-xs text-dark-500 hover:bg-dark-900"
                >
                  {noneLabel}
                </button>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}


type Row = RemediationFinding & { domain: string; companyId?: number; company?: string }

// The agent tags each finding with the tool that produced it ("[mine_js] JS
// bundle exposes..."); split that off so the text reads naturally and the
// tool becomes its own badge instead of bracket noise in the sentence.
const AGENT_TOOL_RE = /^\[(\w+)\] (.*)$/s
function splitAgentTool(module: string, text: string): { tool: string | null; text: string } {
  if (module !== 'agent') return { tool: null, text }
  const m = AGENT_TOOL_RE.exec(text)
  return m ? { tool: m[1], text: m[2] } : { tool: null, text }
}

/** One evidence value: a short list inlines, a longer one collapses behind
 * "+N more"; a plain scalar just renders as text. */
function EvidenceValue({ name, value }: { name?: string; value: string | number | boolean | string[] }) {
  const { t } = useTranslation()
  const [expanded, setExpanded] = useState(false)
  // A boolean renders as nothing in React; the CVE probability and score read better formatted
  if (typeof value === 'boolean') return <>{value ? t('remediation.evidenceYes') : t('remediation.evidenceNo')}</>
  if (name === 'epss' && typeof value === 'number') return <>{`${(value * 100).toFixed(1)}%`}</>
  if (name === 'cvss' && typeof value === 'number') return <>{value.toFixed(1)}</>
  if ((name === 'state' || name === 'state_override') && typeof value === 'string')
    return <>{t(`remediation.cve.state.${value}`, { defaultValue: value })}</>
  if (!Array.isArray(value)) return <>{value}</>
  const shown = expanded ? value : value.slice(0, 8)
  const hidden = value.length - shown.length
  // Long entries (a secret with its file and line) read as lines, short ones inline.
  const asLines = value.some((v) => v.length > 40)
  return (
    <span>
      {asLines ? shown.map((v, i) => <span key={i} className="block">{v}</span>) : shown.join(', ')}
      {hidden > 0 && (
        <button
          type="button"
          onClick={(e) => { e.stopPropagation(); setExpanded(true) }}
          className="ml-1 text-cyber-700 hover:underline font-sans"
        >
          {t('remediation.evidenceMore', { count: hidden })}
        </button>
      )}
      {expanded && value.length > 8 && (
        <button
          type="button"
          onClick={(e) => { e.stopPropagation(); setExpanded(false) }}
          className="ml-1 text-cyber-700 hover:underline font-sans"
        >
          {t('remediation.evidenceLess')}
        </button>
      )}
    </span>
  )
}

const STATUS_STYLE: Record<string, string> = {
  open: 'bg-red-50 text-red-700 border-red-200',
  accepted: 'bg-amber-50 text-amber-700 border-amber-200',
  false_positive: 'bg-slate-100 text-slate-600 border-slate-300',
  fixed: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  offline: 'bg-slate-50 text-slate-500 border-dashed border-slate-300',
  retired: 'bg-slate-100 text-slate-500 border-slate-300',
}

const FRAMEWORK_STYLE = 'bg-violet-50 text-violet-700 border-violet-200'

const fmtDate = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString() : '—')

export default function RemediationView({ company, readOnly = false, onBack }: Props) {
  const { t } = useTranslation()
  const [searchParams, setSearchParams] = useSearchParams()
  const hostFilter = searchParams.get('host') ?? ''
  // ?finding=ID (from the ATT&CK view): open that finding, whatever its status or page
  const focusId = Number(searchParams.get('finding')) || null
  const focusedRef = useRef<number | null>(null)
  const [data, setData] = useState<RemediationsResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [leakcheckAvailable, setLeakcheckAvailable] = useState(false)
  const [aiConfigured, setAiConfigured] = useState(false)
  const [aiFilter, setAiFilter] = useState<string[]>(AI_KEYS)
  const [triageNotice, setTriageNotice] = useState('')
  const [statusFilter, setStatusFilter] = useState<string[]>(STATUS_KEYS)
  const [categoryFilter, setCategoryFilter] = useState<string[]>(CATEGORY_KEYS)
  const [page, setPage] = useState(1)
  const [expanded, setExpanded] = useState<number | null>(null)
  const [busy, setBusy] = useState<number | null>(null)

  const load = async (silent = false) => {
    if (!silent) setLoading(true)
    setError('')
    try {
      const { data } = await axios.get<RemediationsResponse>(company ? `/api/companies/${company.id}/remediations` : '/api/remediations', { params: hostFilter ? { host: hostFilter } : {} })
      setData(data)
    } catch (err) {
      setError(axios.isAxiosError(err) ? err.response?.data?.detail || err.message : t('remediation.loadError'))
    }
    setLoading(false)
  }

  useEffect(() => { load() }, [company?.id, hostFilter]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    axios.get<{ leakcheck?: { configured: boolean }; ai?: { configured: boolean } }>('/api/settings')
      .then(({ data }) => {
        setLeakcheckAvailable(data.leakcheck?.configured === true)
        setAiConfigured(data.ai?.configured === true)
      })
      .catch(() => { setLeakcheckAvailable(false); setAiConfigured(false) })
  }, [])

  // While the AI triage runs in the background, follow its progress.
  const triageRunning = data?.triage?.running === true
  useEffect(() => {
    if (!triageRunning) return
    const timer = setInterval(() => { load(true) }, 3000)
    return () => clearInterval(timer)
  }, [triageRunning, company?.id]) // eslint-disable-line react-hooks/exhaustive-deps

  // "Refresh" also asks for the CVE feed (CISA KEV, NVD, EPSS). It runs in the background and
  // ends by syncing the CVE findings, so follow it and reload the list when it is done.
  const [feedBusy, setFeedBusy] = useState(false)
  const refreshAll = async () => {
    load()
    if (readOnly) return
    try {
      await axios.post('/api/vuln-alerts/refresh')
      setFeedBusy(true)
    } catch { /* the list reloaded anyway; a role that cannot start the feed just skips it */ }
  }
  useEffect(() => {
    if (!feedBusy) return
    const timer = setInterval(async () => {
      try {
        const { data: feed } = await axios.get<{ running?: boolean; queued?: boolean; verifying?: boolean }>('/api/vuln-alerts')
        if (feed.running || feed.queued || feed.verifying) return
      } catch { /* give up following it */ }
      setFeedBusy(false)
      load(true)
    }, 5000)
    return () => clearInterval(timer)
  }, [feedBusy, company?.id]) // eslint-disable-line react-hooks/exhaustive-deps

  // Per asset: re-read the version and the WAF of the host (queued like any scan). When it ends every CVE
  // crossing that host is recomputed, and a finding resolves itself if the version is no longer affected.
  const [rescanNotice, setRescanNotice] = useState('')
  const rescanHost = async (row: Row) => {
    if (!row.host) return
    const same = rows.filter((r) => CVE_MODULES.includes(r.module) && r.status === 'open' && r.host === row.host).length
    if (!window.confirm(t('remediation.rescan.confirm', { host: row.host, count: same }))) return
    setBusy(row.id)
    try {
      const { data: out } = await axios.post<{ queued: number; already_running: number }>(
        `/api/hosts/${encodeURIComponent(row.host)}/rescan-cves`, { frontend: row.module === 'frontend_cve' })
      setRescanNotice(out.queued ? t('remediation.rescan.queued', { host: row.host })
        : t('remediation.rescan.running', { host: row.host }))
      setTimeout(() => load(true), 45000)
    } catch (err) {
      alert(axios.isAxiosError(err) ? err.response?.data?.detail || err.message : t('remediation.rescan.error'))
    }
    setBusy(null)
  }

  const startTriage = async () => {
    try {
      setTriageNotice('')
      // One company, or (in the all-companies list) each one that has findings
      const ids = company ? [company.id] : [...new Set((data?.domains ?? []).map((d) => d.company_id).filter((x): x is number => x != null))]
      if (!company && !window.confirm(t('remediation.triage.confirmAll', { count: ids.length }))) return
      const outs = await Promise.all(ids.map((id) =>
        axios.post<{ started: boolean; running: boolean }>(`/api/companies/${id}/triage`).then((x) => x.data)))
      if (!outs.some((o) => o.started || o.running)) setTriageNotice(t('remediation.triage.nothingToAnalyze'))
      await load(true)
    } catch (err) {
      alert(axios.isAxiosError(err) ? err.response?.data?.detail || err.message : t('remediation.triage.error'))
    }
  }

  const [companyPick, setCompanyPick] = useState<string[] | null>(null)   // all-companies list: null = every company ticked
  const [assetQuery, setAssetQuery] = useState(searchParams.get('cve') ?? '')   // ?cve=CVE-… (from the CVE alerts)
  const [sortBy, setSortBy] = useState<string[]>(SORT_DEFAULT)   // criteria in the order they were ticked; risk is always the last tie-break
  const rows = useMemo<Row[]>(() => {
    if (!data) return []
    // One list ordered by risk across all domains: grouped by domain, the first page showed
    // only what the first domain had (no "high" at all if it had none) while the rest sat on later pages
    const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
    // CVE scores live in the evidence; a finding without one goes last (-1)
    const num = (r: RemediationFinding, k: string) => (typeof r.evidence?.[k] === 'number' ? (r.evidence[k] as number) : -1)
    const exploited = (r: RemediationFinding) => Number(r.evidence?.exploited === true)
    const by: Record<string, (a: RemediationFinding, b: RemediationFinding) => number> = {
      risk: (a, b) => (rank[a.risk] ?? 9) - (rank[b.risk] ?? 9),
      cvss: (a, b) => num(b, 'cvss') - num(a, 'cvss'),
      epss: (a, b) => num(b, 'epss') - num(a, 'epss'),
      kev: (a, b) => exploited(b) - exploited(a),
      recent: (a, b) => (b.last_seen_at ?? '').localeCompare(a.last_seen_at ?? ''),
    }
    const byChosen = (a: RemediationFinding, b: RemediationFinding) => {
      for (const k of sortBy) { const d = by[k]?.(a, b); if (d) return d }
      return 0
    }
    return data.domains
      .flatMap((d) => d.findings.map((f) => ({ ...f, domain: d.domain, companyId: d.company_id, company: d.company_name })))
      .sort((a, b) => byChosen(a, b)
        || (rank[a.risk] ?? 9) - (rank[b.risk] ?? 9)
        || Number(a.status !== 'open') - Number(b.status !== 'open')
        || a.domain.localeCompare(b.domain) || a.text.localeCompare(b.text))
  }, [data, sortBy])

  const assetNeedle = assetQuery.trim().toLowerCase()
  const assetOptions = useMemo(() => {
    const counts = new Map<string, number>()
    rows.forEach((r) => { const h = r.host ?? r.domain; counts.set(h, (counts.get(h) ?? 0) + 1) })
    return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([h]) => h)
  }, [rows])
  // Same rules as the host list: an exact host name is that host only (not its subdomains),
  // "*.acme.com" its subdomains, any other text (a CVE, a word) is searched by substring
  const assetMatch = useMemo(() => hostSearch(assetQuery, assetOptions), [assetQuery, assetOptions])
  // Every filter as a test on one row. The boxes of a filter count the rows that pass all the
  // OTHER filters (a funnel): pick a company and the statuses, types and verdicts show that
  // company's numbers, while the boxes of the company filter itself keep showing every company.
  const passes = {
    status: (r: Row) => statusFilter.includes(r.status),
    company: (r: Row) => company != null || companyPick === null || companyPick.includes(String(r.companyId)),
    asset: (r: Row) => !assetNeedle || assetMatch(r.host ?? r.domain, [r.domain, r.text]),
    category: (r: Row) => categoryFilter.includes(r.category),
    ai: (r: Row) => aiFilter.includes(aiKeyOf(r)),
  }
  type Facet = keyof typeof passes
  const facets = Object.keys(passes) as Facet[]
  const without = (skip?: Facet): Row[] => rows.filter((r) => facets.every((k) => k === skip || passes[k](r)))
  const countBy = (skip: Facet, keyOf: (r: Row) => string, init: string[] = []): Record<string, number> =>
    without(skip).reduce<Record<string, number>>((acc, r) => { const k = keyOf(r); acc[k] = (acc[k] ?? 0) + 1; return acc },
      Object.fromEntries(init.map((k) => [k, 0])))
  const statusCounts = countBy('status', (r) => r.status, STATUS_KEYS)
  const categoryCounts = countBy('category', (r) => r.category, CATEGORY_KEYS)
  const aiCounts = countBy('ai', aiKeyOf, AI_KEYS)
  const companyCounts = countBy('company', (r) => String(r.companyId))
  const aiAny = rows.some((r) => aiKeyOf(r) !== 'none')
  const companyOptions: FilterOption[] = useMemo(() => {
    const names = new Map<string, string>()
    rows.forEach((r) => { if (r.companyId != null) names.set(String(r.companyId), r.company ?? '') })
    return [...names.entries()].sort((a, b) => a[1].localeCompare(b[1])).map(([k, name]) => ({ key: k, label: name }))
  }, [rows]).map((o) => ({ ...o, count: companyCounts[o.key] ?? 0 }))
  const companyTicked = companyPick ?? companyOptions.map((o) => o.key)
  const filtered = without()
  // Open findings by risk (the chips in the header): the server's totals, until a filter other
  // than the status narrows the list; then the same funnel as the boxes.
  const narrowed = without('status').length !== rows.length
  const openByRisk = (r: string): number => narrowed
    ? without('status').filter((x) => x.status === 'open' && x.risk === r).length
    : (data?.totals.by_risk[r] ?? 0)

  // Accepts every AI-suggested dismissal at once, keeping the AI's reason as
  // the note so the decision stays explainable.
  const acceptSuggested = async () => {
    const toAccept = filtered.filter(suggestsDismissal)
    if (!toAccept.length || !window.confirm(t('remediation.triage.confirmAcceptAll', { count: toAccept.length }))) return
    setBusy(-1)
    const results = await Promise.allSettled(toAccept.map((r) =>
      axios.put(`/api/findings/${r.id}/status`, { status: 'false_positive', notes: `IA: ${r.triage?.reason ?? ''}`.trim() })))
    const failed = results.filter((x) => x.status === 'rejected').length
    if (failed) alert(t('remediation.triage.acceptAllPartial', { failed }))
    setAiFilter(AI_KEYS)
    await load(true)
    setBusy(null)
  }
  const pageItems = filtered.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE)

  useEffect(() => {
    if (!focusId || focusedRef.current === focusId || rows.length === 0) return
    const index = rows.findIndex((r) => r.id === focusId)
    if (index < 0) return
    focusedRef.current = focusId
    // Clear every filter so the finding is in the list, then land on its page.
    setStatusFilter(STATUS_KEYS); setCategoryFilter(CATEGORY_KEYS); setAiFilter(AI_KEYS); setAssetQuery(''); setCompanyPick(null)
    setPage(Math.floor(index / PAGE_SIZE) + 1)
    setExpanded(focusId)
    window.setTimeout(() => document.getElementById(`finding-${focusId}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 150)
  }, [focusId, rows])

  const updateStatus = async (row: Row, status: 'accepted' | 'false_positive' | 'fixed' | 'open') => {
    const plainText = splitAgentTool(row.module, row.text).text.slice(0, 120)
    const confirmMsg = status === 'fixed'
      ? t('remediation.confirmFixed', { text: plainText })
      : status === 'accepted'
        ? t('remediation.confirmAccept', { text: plainText })
        : status === 'false_positive'
          ? t('remediation.confirmFalsePositive', { text: plainText })
          : t('remediation.confirmReopen', { text: plainText })
    if (!window.confirm(confirmMsg)) return
    setBusy(row.id)
    try {
      const note = status === 'false_positive' && suggestsDismissal(row) ? `IA: ${row.triage?.reason ?? ''}`.trim() : undefined
      const { data: updated } = await axios.put<RemediationFinding>(
        `/api/findings/${row.id}/status`, { status, ...(note ? { notes: note } : {}) })
      setData((prev) => {
        if (!prev) return prev
        const before = prev.domains.flatMap((d) => d.findings).find((f) => f.id === row.id)
        const totals = { ...prev.totals }
        if (before && before.status !== updated.status) {
          totals[before.status] = Math.max(0, (totals[before.status] ?? 0) - 1)
          totals[updated.status] = (totals[updated.status] ?? 0) + 1
        }
        return {
          ...prev,
          totals,
          domains: prev.domains.map((d) => ({
            ...d,
            findings: d.findings.map((f) => (f.id === row.id ? { ...f, ...updated } : f)),
          })),
        }
      })
    } catch (err) {
      alert(axios.isAxiosError(err) ? err.response?.data?.detail || err.message : t('remediation.updateError'))
    }
    setBusy(null)
  }

  // The host is gone for good: its findings that need it close as "retired" (never as fixed)
  const retireHost = async (row: Row) => {
    const companyId = row.companyId ?? company?.id
    if (!row.host || companyId == null) return
    if (!window.confirm(t('remediation.offline.confirmRetire', { host: row.host }))) return
    setBusy(row.id)
    try {
      await axios.post(`/api/companies/${companyId}/hosts/${encodeURIComponent(row.host)}/retire`)
      await load(true)
    } catch (err) {
      alert(axios.isAxiosError(err) ? err.response?.data?.detail || err.message : t('remediation.updateError'))
    }
    setBusy(null)
  }

  const statusOptions: FilterOption[] = STATUS_KEYS.map((k) => ({
    key: k,
    label: t(`remediation.status.${k}`),
    count: statusCounts[k] ?? 0,
  }))
  const categoryOptions: FilterOption[] = CATEGORY_KEYS.map((k) => ({
    key: k,
    label: t(`remediation.category.${k}`),
    count: categoryCounts[k] ?? 0,
    help: t(`categoryHelp.${k}`, { defaultValue: '' }),
  }))
  const aiOptions: FilterOption[] = AI_KEYS.map((v) => ({
    key: v, label: v === 'none' ? t('remediation.triage.none') : t(`remediation.triage.verdict.${v}`), count: aiCounts[v],
  }))

  // Exports exactly what the filters leave (every page, not just the one on screen)
  const exportCsv = () => {
    const day = new Date().toISOString().slice(0, 10)
    // CVE findings: what the row shows (technology, version, WAF, CVSS, KEV, EPSS); other rows leave them empty
    const cveCols = (r: RemediationFinding): (string | number)[] => {
      const f = cveFacts(r)
      if (!f) return Array(9).fill('')
      return [
        f.cve, f.technology, f.version, r.alive ? aliveText(r.alive, t) : '', r.waf ? wafText(r.waf, t) : '', f.cvss ?? '',
        f.kev ? t('remediation.evidenceYes') : t('remediation.evidenceNo'), f.kevAdded ?? '',
        f.epss != null ? `${(f.epss * 100).toFixed(1)}%` : '',
      ]
    }
    const ai = (r: RemediationFinding) => (r.triage ? t(`remediation.triage.verdict.${r.triage.verdict}`) : '')
    downloadCsv(
      `${t('remediation.csv.file')}-${company?.name ?? t('remediation.allCompanies')}-${day}.csv`.replace(/[^\w.-]+/g, '_'),
      [...(company ? [] : ['company']), 'domain', 'host', 'risk', 'category', 'status', 'module', 'finding', 'cve', 'technology', 'version', 'alive', 'waf', 'cvss', 'kev', 'kevSince', 'epss',
        'ai', 'aiReason', 'notes', 'firstSeen', 'lastSeen', 'fixedAt']
        .map((k) => t(`remediation.csv.${k}`)),
      filtered.map((r) => [
        ...(company ? [] : [r.company ?? '']),
        r.domain, r.host ?? '', r.risk, t(`remediation.category.${r.category}`, { defaultValue: r.category }),
        t(`remediation.status.${r.status}`), r.module, r.text, ...cveCols(r),
        ai(r), r.triage?.reason ?? '', r.notes,
        r.first_seen_at ?? '', r.last_seen_at ?? '', r.fixed_at ?? '',
      ]),
    )
  }

  const th = 'text-left text-[10px] font-semibold text-dark-500 uppercase tracking-wider px-3 py-2'

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center gap-3">
        <button onClick={onBack} className="btn-secondary inline-flex items-center gap-1.5">
          <ArrowLeft className="w-4 h-4" /> {t('common.back')}
        </button>
        <div className="flex-1 min-w-[200px]">
          <h2 className="text-xl font-semibold tracking-tight text-dark-100 flex items-center gap-2">
            <ClipboardCheck className="w-5 h-5 text-cyber-600" />
            {company ? t('remediation.title', { name: company.name }) : t('remediation.titleAll')}
          </h2>
          {hostFilter && (
            <button
              onClick={() => setSearchParams({})}
              title={t('remediation.hostFilterClear')}
              className="mt-1 inline-flex items-center gap-1 rounded-full border border-cyber-300 bg-cyber-50 px-2 py-0.5 font-mono text-xs text-cyber-700 hover:bg-cyber-100"
            >
              {t('remediation.hostFilter', { host: hostFilter })} ✕
            </button>
          )}
          {data && (
            <div className="text-xs text-dark-500">
              {t('remediation.counts', {
                open: data.totals.open,
                accepted: data.totals.accepted,
                fixed: data.totals.auto_fixed_week,
              })}
              {(data.totals.offline ?? 0) > 0 && (
                <span title={t('remediation.offline.hint')}> · {t('remediation.offline.count', { n: data.totals.offline })}</span>
              )}
            </div>
          )}
        </div>
        {data && (
          <div className="flex items-center gap-2">
            {(['critical', 'high', 'medium', 'low', 'info'] as const).map((r) => (
              <span key={r} className="inline-flex items-center gap-1.5 text-xs" title={t('remediation.openByRisk')}>
                <RiskBadge risk={r} />
                <span className="font-mono font-semibold text-dark-200">{openByRisk(r)}</span>
              </span>
            ))}
          </div>
        )}
        {!readOnly && aiConfigured && (
          <button
            onClick={startTriage}
            disabled={triageRunning}
            title={t('remediation.triage.buttonTitle')}
            className="btn-secondary disabled:cursor-wait"
          >
            <Sparkles className={clsx('w-3.5 h-3.5', triageRunning && 'animate-pulse')} />
            {triageRunning
              ? t('remediation.triage.running', { done: data?.triage?.done ?? 0, total: data?.triage?.pending ?? 0 })
              : t('remediation.triage.button')}
          </button>
        )}
        <button
          onClick={refreshAll}
          disabled={loading || feedBusy}
          title={readOnly ? undefined : t('remediation.refreshTitle')}
          className="btn-secondary disabled:cursor-wait"
        >
          <RefreshCw className={clsx('w-3.5 h-3.5', (loading || feedBusy) && 'animate-spin')} />
          {t('dashboard.refresh')}
        </button>
      </div>

      {error && <div className="card border-red-200 bg-red-50 text-red-700 text-sm">{error}</div>}
      {rescanNotice && (
        <div className="card border-cyber-200 bg-cyber-50 text-cyber-800 text-sm flex items-start justify-between gap-3">
          <span>{rescanNotice}</span>
          <button onClick={() => setRescanNotice('')} className="text-cyber-600 hover:text-cyber-800" aria-label="close">✕</button>
        </div>
      )}
      {triageNotice && (
        <div className="card border-violet-200 bg-violet-50 text-violet-800 text-sm flex items-start justify-between gap-3">
          <span>{triageNotice}</span>
          <button onClick={() => setTriageNotice('')} className="text-violet-500 hover:text-violet-800" aria-label="close">✕</button>
        </div>
      )}

      {/* Filters: every one is the same checkbox menu (nothing ticked = all) */}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-dark-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="search"
            list="remediation-assets"
            value={assetQuery}
            onChange={(e) => { setAssetQuery(e.target.value); setPage(1) }}
            placeholder={t('remediation.assetSearch')}
            title={t('remediation.assetSearchTitle')}
            className="text-xs pl-8 pr-3 py-1.5 w-56 border rounded-lg bg-white border-dark-700 text-dark-200 placeholder:text-dark-500"
          />
          <datalist id="remediation-assets">
            {assetOptions.map((h) => <option key={h} value={h} />)}
          </datalist>
        </div>
        {!company && companyOptions.length > 1 && (
          <MultiFilter
            label={t('remediation.filterCompany')}
            options={companyOptions}
            value={companyTicked}
            onChange={(v) => { setCompanyPick(v.length === companyOptions.length ? null : v); setPage(1) }}
            tone="bg-cyber-50 border-cyber-400 text-cyber-700"
            clearLabel={t('remediation.filterClear')}
            noneLabel={t('remediation.filterNone')}
          />
        )}
        <MultiFilter
          label={t('remediation.filterStatus')}
          options={statusOptions}
          value={statusFilter}
          onChange={(v) => { setStatusFilter(v); setPage(1) }}
          tone="bg-cyber-50 border-cyber-400 text-cyber-700"
          clearLabel={t('remediation.filterClear')}
        />
        <MultiFilter
          label={t('remediation.filterType')}
          options={categoryOptions}
          value={categoryFilter}
          onChange={(v) => { setCategoryFilter(v); setPage(1) }}
          tone="bg-violet-50 border-violet-400 text-violet-700"
          clearLabel={t('remediation.filterClear')}
        />
        {aiAny && (
          <div className="flex items-center gap-1.5">
            <MultiFilter
              label={t('remediation.triage.filter')}
              title={t('remediation.triage.filterTitle')}
              options={aiOptions}
              value={aiFilter}
              onChange={(v) => { setAiFilter(v); setPage(1) }}
              tone="bg-fuchsia-50 border-fuchsia-400 text-fuchsia-700"
              clearLabel={t('remediation.triage.clearFilter')}
            />
            {!readOnly && !aiFilter.includes('confirmed') && !aiFilter.includes('none') && filtered.some(suggestsDismissal) && (
              <button
                onClick={acceptSuggested}
                disabled={busy === -1}
                className="text-xs px-3 py-1.5 border rounded-lg border-amber-300 bg-amber-50 text-amber-700 hover:bg-amber-100 disabled:opacity-50"
              >
                {t('remediation.triage.acceptAll', { count: filtered.filter(suggestsDismissal).length })}
              </button>
            )}
          </div>
        )}
        {data && (
          <MultiFilter
            ordered
            label={t('remediation.sort.label')}
            title={t('remediation.sort.title')}
            options={(['risk', 'cvss', 'epss', 'kev', 'recent'] as const).map((k) => ({ key: k, label: t(`remediation.sort.${k}`) }))}
            value={sortBy}
            defaults={SORT_DEFAULT}
            onChange={(v) => { setSortBy(v); setPage(1) }}
            tone="bg-amber-50 border-amber-400 text-amber-700"
            clearLabel={t('remediation.sort.clear')}
          />
        )}
        {data && (
          <div className="ml-auto flex items-center gap-3">
            <span className="text-xs text-dark-400" data-testid="remediation-count">
              {t('remediation.resultCount', { count: filtered.length, total: rows.length })}
            </span>
            <button
              onClick={exportCsv}
              disabled={filtered.length === 0}
              title={t('remediation.exportCsvTitle')}
              className="inline-flex items-center gap-1.5 text-xs px-3 py-1.5 border rounded-lg bg-white hover:bg-dark-900 border-dark-700 text-dark-200 disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              {t('remediation.exportCsv')}
            </button>
          </div>
        )}
      </div>

      {loading && !data && (
        <div className="card"><SkeletonTable rows={10} cols={5} /></div>
      )}

      {data && filtered.length === 0 && !loading && (
        <div className="card text-center text-dark-500 py-12 text-sm space-y-2">
          <ShieldCheck className="w-8 h-8 mx-auto text-dark-600" />
          <p>{t('remediation.empty')}</p>
        </div>
      )}

      {data && filtered.length > 0 && (
        <div className="card p-0 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead className="bg-dark-900/40 border-b border-dark-800">
                <tr>
                  <th className={th}></th>
                  <th className={th}>{t('remediation.col.risk')}</th>
                  <th className={th}>{t('remediation.col.category')}</th>
                  <th className={th}>{t('remediation.col.finding')}</th>
                  <th className={th}>{t('remediation.col.module')}</th>
                  <th className={th}>{t('remediation.col.domain')}</th>
                  <th className={th}>{t('remediation.col.frameworks')}</th>
                  <th className={th}>{t('remediation.col.firstSeen')}</th>
                  <th className={th}>{t('remediation.col.lastSeen')}</th>
                  <th className={th}>{t('remediation.col.status')}</th>
                  {!readOnly && <th className={th}></th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-800">
                {pageItems.map((row) => {
                  const agentTag = splitAgentTool(row.module, row.text)
                  return (
                  <Fragment key={row.id}>
                    <tr
                      id={`finding-${row.id}`}
                      onClick={() => setExpanded(expanded === row.id ? null : row.id)}
                      className={clsx('hover:bg-dark-900/40 cursor-pointer transition-colors duration-100', row.id === focusId && 'bg-cyber-50/60')}
                    >
                      <td className="px-2 py-2 text-dark-500">
                        {expanded === row.id ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                      </td>
                      <td className="px-3 py-2"><RiskBadge risk={row.risk} /></td>
                      <td className="px-3 py-2">
                        <button
                          type="button"
                          onClick={(e) => { e.stopPropagation(); setCategoryFilter([row.category]); setPage(1) }}
                          title={t(`categoryHelp.${row.category}`, { defaultValue: '' })}
                          className="text-[10px] px-1.5 py-0.5 rounded-full border bg-dark-900 text-dark-500 border-dark-700 whitespace-nowrap cursor-help hover:bg-violet-50 hover:text-violet-700 hover:border-violet-300"
                        >
                          {t(`remediation.category.${row.category}`, { defaultValue: row.category })}
                        </button>
                      </td>
                      <td className="px-3 py-2 text-xs text-dark-200 max-w-md">
                        <span className="line-clamp-2">
                          <LinkifyText text={agentTag.text} baseUrl={`https://${row.host ?? row.domain}`} />
                        </span>
                        {(() => {
                          const f = cveFacts(row)
                          if (!f) return null
                          return (
                          <span className="mt-1 mr-1 inline-flex flex-wrap items-center gap-1 align-middle">
                            <span className="inline-flex flex-col rounded-md border border-dark-700 bg-dark-900 px-1.5 py-0.5 leading-tight">
                              <span className="flex items-center justify-between gap-3">
                                <span className="text-[10px] font-semibold text-dark-200">{f.technology}</span>
                                {!readOnly && row.host && (
                                  <button
                                    type="button"
                                    onClick={(e) => { e.stopPropagation(); rescanHost(row) }}
                                    disabled={busy === row.id}
                                    title={t('remediation.rescan.title')}
                                    className="inline-flex items-center gap-1 whitespace-nowrap text-[10px] text-cyber-700 hover:underline disabled:opacity-40"
                                  >
                                    <RefreshCw className={clsx('w-3 h-3', busy === row.id && 'animate-spin')} />
                                    {t('remediation.rescan.button')}
                                  </button>
                                )}
                              </span>
                              <span
                                title={f.version ? undefined : t('remediation.cve.versionUnknownHint')}
                                className={clsx('text-[10px] font-mono', f.version ? 'text-dark-400' : 'text-amber-700')}
                              >
                                {t('remediation.cve.version')}: {f.version || t('remediation.cve.versionUnknown')}
                              </span>
                              {row.alive && (
                                <span
                                  title={row.alive.status === 'unchecked' ? t('remediation.alive.hintUnchecked')
                                    : `${t('remediation.alive.checkedAt')} ${row.alive.at?.slice(0, 10) ?? ''}`}
                                  className={clsx(
                                    'text-[10px]',
                                    row.alive.status === 'up' ? 'text-emerald-700'
                                      : row.alive.status === 'down' ? 'font-semibold text-slate-500' : 'text-dark-400',
                                  )}
                                >
                                  {t('remediation.alive.label')}: {aliveText(row.alive, t)}
                                </span>
                              )}
                              {f.fix && (
                                <span className="text-[10px] font-mono text-emerald-700">{t('remediation.cve.fixedIn')}: {f.fix}</span>
                              )}
                              {row.waf && (
                                <span
                                  title={row.waf.status === 'unchecked' ? t('vulnAlerts.waf.hintUnchecked') : row.waf.at?.slice(0, 10)}
                                  className={clsx(
                                    'text-[10px]',
                                    row.waf.status === 'yes' ? 'text-emerald-700' : row.waf.status === 'no' ? 'text-amber-700' : 'text-dark-400',
                                  )}
                                >
                                  WAF: {wafText(row.waf, t)}
                                </span>
                              )}
                            </span>
                            {f.cvss != null && (
                              <span className="text-[10px] px-1.5 py-0.5 rounded-full border font-semibold bg-orange-50 text-orange-700 border-orange-200">
                                CVSS {f.cvss.toFixed(1)}
                              </span>
                            )}
                            {f.kev && (
                              <span
                                title={f.kevAdded ? t('vulnAlerts.metrics.kevSince', { date: f.kevAdded }) : t('vulnAlerts.metrics.kevHint')}
                                className="text-[10px] px-1.5 py-0.5 rounded-full border font-semibold bg-red-600 text-white border-red-600"
                              >
                                KEV
                              </span>
                            )}
                            {f.epss != null && (
                              <span title={t('vulnAlerts.metrics.epssHint')} className="text-[10px] px-1.5 py-0.5 rounded-full border bg-dark-900 text-dark-300 border-dark-700">
                                EPSS {(f.epss * 100).toFixed(1)}%
                              </span>
                            )}
                          </span>
                          )
                        })()}
                        {aiVerdictOf(row) && (
                          <span
                            title={row.triage?.reason}
                            className={clsx(
                              'mt-1 inline-flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded-full border whitespace-nowrap',
                              AI_STYLE[aiVerdictOf(row) as AiVerdict],
                            )}
                          >
                            <Sparkles className="w-3 h-3" /> {t(`remediation.triage.verdict.${row.triage?.verdict}`)}
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex flex-wrap items-center gap-1">
                          {agentTag.tool && (
                            <span
                              title={t('remediation.agentFoundThis')}
                              className="inline-flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded-full border bg-violet-50 text-violet-700 border-violet-200 whitespace-nowrap"
                            >
                              <Bot className="w-3 h-3" /> {t('remediation.agent')}
                            </span>
                          )}
                          <span className="text-[10px] px-1.5 py-0.5 rounded-full border bg-dark-900 text-dark-500 border-dark-700 font-mono whitespace-nowrap">
                            {agentTag.tool ?? row.module}
                          </span>
                        </div>
                      </td>
                      <td className="px-3 py-2 text-xs font-mono text-dark-300 whitespace-nowrap">
                        {row.host && row.host !== row.domain ? (
                          <span title={t('remediation.hostVsDomain', { domain: row.domain })}>{row.host}</span>
                        ) : row.domain}
                        {!company && row.company && <div className="text-[10px] text-dark-500 font-sans">{row.company}</div>}
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex flex-wrap gap-1">
                          {(row.frameworks ?? []).map((fw) => (
                            <span key={fw} className={clsx('text-[10px] px-1.5 py-0.5 rounded-full border font-medium whitespace-nowrap', FRAMEWORK_STYLE)}>
                              {fw}
                            </span>
                          ))}
                          {(row.frameworks ?? []).length === 0 && <span className="text-dark-600 text-xs">—</span>}
                        </div>
                      </td>
                      <td className="px-3 py-2 text-xs text-dark-500 whitespace-nowrap">{fmtDate(row.first_seen_at)}</td>
                      <td className="px-3 py-2 text-xs text-dark-500 whitespace-nowrap">{fmtDate(row.last_seen_at)}</td>
                      <td className="px-3 py-2">
                        <span
                          title={row.status === 'offline' ? t('remediation.offline.hint') : undefined}
                          className={clsx('text-[10px] px-2 py-0.5 rounded-full border font-semibold uppercase tracking-wide whitespace-nowrap', STATUS_STYLE[row.status])}>
                          {row.status === 'offline' && '⏸ '}{t(`remediation.status.${row.status}`)}
                        </span>
                        {(row.status === 'offline' || row.status === 'retired') && (
                          <div className="mt-1 text-[10px] text-dark-500 whitespace-nowrap">
                            {row.offline_since && <div>{t('remediation.offline.since', { date: fmtDate(row.offline_since) })}</div>}
                            {row.status === 'offline' && row.outage?.reason && (
                              <div>{t(`remediation.alive.reason.${row.outage.reason}`)}</div>
                            )}
                            {row.status === 'offline' && row.outage?.retire_suggested && (
                              <div className="text-slate-600 font-medium">{t('remediation.offline.retireSuggested')}</div>
                            )}
                            {row.status_before && <div>{t('remediation.offline.before', { status: t(`remediation.status.${row.status_before}`) })}</div>}
                          </div>
                        )}
                      </td>
                      {!readOnly && (
                        <td className="px-3 py-2 whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                          <div className="flex items-center gap-1">
                            {row.status === 'open' && (
                              <>
                                <button
                                  onClick={() => updateStatus(row, 'accepted')}
                                  disabled={busy === row.id}
                                  className="text-[11px] px-2 py-1 rounded-md border border-dark-700 text-dark-300 hover:bg-amber-50 hover:text-amber-700 hover:border-amber-200 transition-colors duration-150 disabled:opacity-40"
                                >
                                  {t('remediation.accept')}
                                </button>
                                <button
                                  onClick={() => updateStatus(row, 'false_positive')}
                                  disabled={busy === row.id}
                                  title={t('remediation.falsePositiveTitle')}
                                  className={clsx(
                                    'text-[11px] px-2 py-1 rounded-md border transition-colors duration-150 disabled:opacity-40 hover:bg-slate-100 hover:text-slate-700 hover:border-slate-300',
                                    suggestsDismissal(row) ? 'border-violet-300 text-violet-700' : 'border-dark-700 text-dark-300',
                                  )}
                                >
                                  {t('remediation.falsePositive')}
                                </button>
                                <button
                                  onClick={() => updateStatus(row, 'fixed')}
                                  disabled={busy === row.id}
                                  className="text-[11px] px-2 py-1 rounded-md border border-dark-700 text-dark-300 hover:bg-emerald-50 hover:text-emerald-700 hover:border-emerald-200 transition-colors duration-150 disabled:opacity-40 inline-flex items-center gap-1"
                                >
                                  <Check className="w-3 h-3" /> {t('remediation.markFixed')}
                                </button>
                              </>
                            )}
                            {row.status === 'offline' && (
                              <>
                                <button
                                  onClick={() => updateStatus(row, 'false_positive')}
                                  disabled={busy === row.id}
                                  title={t('remediation.falsePositiveTitle')}
                                  className="text-[11px] px-2 py-1 rounded-md border border-dark-700 text-dark-300 transition-colors duration-150 disabled:opacity-40 hover:bg-slate-100 hover:text-slate-700 hover:border-slate-300"
                                >
                                  {t('remediation.falsePositive')}
                                </button>
                                {row.outage?.retire_suggested && row.host && (row.companyId ?? company?.id) != null && (
                                  <button
                                    onClick={() => retireHost(row)}
                                    disabled={busy === row.id}
                                    title={t('remediation.offline.retireHint')}
                                    className="text-[11px] px-2 py-1 rounded-md border border-slate-300 text-slate-600 hover:bg-slate-100 transition-colors duration-150 disabled:opacity-40"
                                  >
                                    {t('remediation.offline.retire')}
                                  </button>
                                )}
                              </>
                            )}
                            {row.status !== 'open' && row.status !== 'offline' && (
                              <button
                                onClick={() => updateStatus(row, 'open')}
                                disabled={busy === row.id}
                                className="text-[11px] px-2 py-1 rounded-md border border-dark-700 text-dark-300 hover:bg-red-50 hover:text-red-700 hover:border-red-200 transition-colors duration-150 disabled:opacity-40 inline-flex items-center gap-1"
                              >
                                <Undo2 className="w-3 h-3" /> {t('remediation.reopen')}
                              </button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                    {expanded === row.id && (
                      <tr key={`${row.id}-detail`} className="bg-dark-900/30">
                        <td colSpan={readOnly ? 10 : 11} className="px-6 py-3">
                          <div className="text-xs space-y-1.5">
                            {agentTag.tool && (
                              <p className="inline-flex items-center gap-1 text-[11px] text-violet-700">
                                <Bot className="w-3.5 h-3.5" /> {t('remediation.agentFoundThis')}
                              </p>
                            )}
                            <p className="text-dark-200 leading-relaxed">
                              <LinkifyText text={agentTag.text} baseUrl={`https://${row.host ?? row.domain}`} />
                            </p>
                            {row.host && (
                              <p className="text-dark-500">
                                {t('remediation.col.host')}: <span className="font-mono text-dark-300">{row.host}</span>
                                {row.host !== row.domain && <span> ({t('remediation.hostVsDomain', { domain: row.domain })})</span>}
                              </p>
                            )}
                            {row.triage && (
                              <p className="inline-flex flex-wrap items-center gap-1.5 text-[11px] text-fuchsia-700">
                                <Sparkles className="w-3.5 h-3.5" />
                                <span className="font-semibold">{t(`remediation.triage.verdict.${row.triage.verdict}`)}</span>
                                {row.triage.reason && <span className="text-dark-500">— {row.triage.reason}</span>}
                                <span className="text-dark-600">({t('remediation.triage.suggestionOnly')})</span>
                              </p>
                            )}
                            {row.module === 'breach' && <LeakcheckLookup available={leakcheckAvailable} />}
                            {row.module === 'breach' && !readOnly && Array.isArray(row.evidence?.leaked_emails) && (
                              <div className="rounded-md bg-dark-900/50 border border-dark-800 px-3 py-2 mt-1 space-y-2">
                                <p className="text-[11px] text-dark-500">{t('remediation.intelx.label')}</p>
                                {(row.evidence?.leaked_emails as string[]).map((email) => (
                                  <div key={email} className="flex flex-wrap items-start gap-3">
                                    <span className="font-mono text-dark-200 break-all min-w-[200px]">{email}</span>
                                    <IntelxReveal email={email} />
                                  </div>
                                ))}
                              </div>
                            )}
                            {evidenceOf(row) && (
                              <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5 rounded-md bg-dark-900/50 border border-dark-800 px-3 py-2 mt-1">
                                {Object.entries(evidenceOf(row) ?? {}).map(([key, value]) => (
                                  <Fragment key={key}>
                                    <dt className="text-dark-500 whitespace-nowrap">{t(`remediation.evidence.${key}`, { defaultValue: key })}</dt>
                                    <dd className="text-dark-200 font-mono break-all"><EvidenceValue name={key} value={value} /></dd>
                                  </Fragment>
                                ))}
                              </dl>
                            )}
                            <div className="flex flex-wrap gap-x-6 gap-y-1 text-dark-500">
                              <span>{t('remediation.col.firstSeen')}: <span className="font-mono">{row.first_seen_at ? new Date(row.first_seen_at).toLocaleString() : '—'}</span></span>
                              <span>{t('remediation.col.lastSeen')}: <span className="font-mono">{row.last_seen_at ? new Date(row.last_seen_at).toLocaleString() : '—'}</span></span>
                              {row.fixed_at && (
                                <span>{t('remediation.fixedAt')}: <span className="font-mono">{new Date(row.fixed_at).toLocaleString()}</span></span>
                              )}
                              <span>Scan: <span className="font-mono">{row.last_seen_scan_id.slice(0, 8)}…</span></span>
                            </div>
                            {row.notes && <p className="text-dark-400 italic">{t('remediation.notes')}: {row.notes}</p>}
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                )})}
              </tbody>
            </table>
          </div>
          <div className="px-3 py-2 border-t border-dark-800 flex justify-end">
            <Pager page={page} total={filtered.length} onPage={setPage} />
          </div>
        </div>
      )}
    </div>
  )
}
