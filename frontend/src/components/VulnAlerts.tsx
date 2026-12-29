import { Fragment, useCallback, useEffect, useRef, useState } from 'react'
import axios from 'axios'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import CveRescanProgress from './CveRescanProgress'
import { AlertTriangle, Check, Download, Minus, Plus, RefreshCw, ScanSearch, ShieldAlert, X } from 'lucide-react'
import { VulnAlert, VulnAlertFeed, VulnHost } from '../types/report'
import { fmtShort, td, th } from './assetTable'
import { downloadCsv } from './ui'
import VulnByCompany, { CompanyExposure, exposureByCompany } from './VulnByCompany'
import MultiSelect from './MultiSelect'

const COLLAPSED = 5

const errorText = (err: unknown, fallback: string) =>
  axios.isAxiosError(err) ? err.response?.data?.detail || err.message : fallback

/** Alerts plus the feed state; polls while a refresh is running. */
export function useVulnAlerts() {
  const { t } = useTranslation()
  const [feed, setFeed] = useState<VulnAlertFeed | null>(null)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      setFeed((await axios.get<VulnAlertFeed>('/api/vuln-alerts')).data)
    } catch (err) {
      setError(errorText(err, t('vulnAlerts.loadError')))
    }
  }, [t])

  useEffect(() => { load() }, [load])

  const busy = !!(feed?.running || feed?.queued || feed?.verifying)
  useEffect(() => {
    if (!busy) return
    const timer = setInterval(load, 5000)
    return () => clearInterval(timer)
  }, [busy, load])

  const act = async (request: () => Promise<unknown>) => {
    setError('')
    try {
      await request()
      await load()
      return true
    } catch (err) {
      setError(errorText(err, t('vulnAlerts.loadError')))
      return false
    }
  }

  return {
    feed,
    error,
    reload: load,
    refresh: () => act(() => axios.post('/api/vuln-alerts/refresh')),
    add: (cve_id: string) => act(() => axios.post('/api/vuln-alerts', { cve_id })),
    dismiss: (cveId: string) => act(() => axios.post(`/api/vuln-alerts/${cveId}/dismiss`)),
    /** The same refresh for every CVE at once: one light scan per host with a CVE to settle */
    rescanAll: async (companies: string[], dryRun = false) => {
      setError('')
      try {
        const { data } = await axios.post<{ queued?: number; already_running: number; not_queued?: number; hosts?: number; max?: number }>(
          '/api/vuln-alerts/rescan-all', { companies, dry_run: dryRun })
        if (!dryRun) await load()
        return data
      } catch (err) {
        setError(errorText(err, t('vulnAlerts.loadError')))
        return null
      }
    },
    /** Refreshes what the alert shows (version and WAF) on its hosts; resolves to what got queued */
    rescan: async (cveId: string, companies: string[], hosts: string[] = []) => {
      setError('')
      try {
        const { data } = await axios.post<{ queued: number; already_running: number; not_queued: number }>(
          `/api/vuln-alerts/${cveId}/rescan`, { companies, hosts })
        await load()
        return data
      } catch (err) {
        setError(errorText(err, t('vulnAlerts.loadError')))
        return null
      }
    },
    /** Confirms a host as affected by hand, or goes back to what the versions say */
    hostState: (findingId: number, state: 'affected' | 'auto') =>
      act(() => axios.put(`/api/vuln-alert-findings/${findingId}/state`, { state })),
    /** Says by hand whether a host has a WAF; null goes back to what the scans measured */
    markWaf: (host: string, status: 'yes' | 'no' | null, names: string[] = []) =>
      act(() => status
        ? axios.put(`/api/waf/${encodeURIComponent(host)}`, { status, names })
        : axios.delete(`/api/waf/${encodeURIComponent(host)}`)),
    /** Moves the remediation finding that tracks this CVE on a host */
    findingStatus: (findingId: number, status: 'open' | 'accepted' | 'fixed' | 'false_positive') =>
      act(() => axios.put(`/api/findings/${findingId}/status`, { status })),
    check: (cveId: string, step: 'prepare' | 'approve' | 'reject' | 'run', body?: object) =>
      act(() => axios.post(`/api/vuln-alerts/${cveId}/check/${step}`, body)),
  }
}

const SEEN_KEY = 'sauron.vulns.seen'

const saveSeen = (ids: string[]) => {
  try { localStorage.setItem(SEEN_KEY, JSON.stringify(ids)) } catch { /* storage unavailable */ }
}

/** Which alerts the user has not seen yet, remembered per browser. The first visit
 *  only records what exists (everything would otherwise be "new"); from then on an
 *  alert is new until the user dismisses the notice. The set is decided once per
 *  page load, so the "new" marks stay while the page is open. */
export function useNewVulns(alerts: VulnAlert[] | undefined) {
  const [newIds, setNewIds] = useState<Set<string>>(new Set())
  const [dismissed, setDismissed] = useState(false)
  const decided = useRef(false)

  useEffect(() => {
    if (decided.current || !alerts || alerts.length === 0) return
    decided.current = true
    let seen: unknown = null
    try { seen = JSON.parse(localStorage.getItem(SEEN_KEY) || 'null') } catch { seen = null }
    if (!Array.isArray(seen)) { saveSeen(alerts.map((a) => a.cve_id)); return }
    const known = new Set(seen as string[])
    setNewIds(new Set(alerts.filter((a) => !known.has(a.cve_id)).map((a) => a.cve_id)))
  }, [alerts])

  return {
    newIds,
    dismissed,
    dismiss: () => { saveSeen((alerts ?? []).map((a) => a.cve_id)); setDismissed(true) },
  }
}

/** Banner for vulnerabilities that appeared since the last visit and touch something in scope. */
export function NewVulnStrip({ alerts, newIds, company, onView, onDismiss }: {
  alerts: VulnAlert[]
  newIds: Set<string>
  company: string | null
  onView: () => void
  onDismiss: () => void
}) {
  const { t } = useTranslation()
  const fresh = alerts.filter((a) => newIds.has(a.cve_id) && hostsOf(a, company).length > 0)
  if (fresh.length === 0) return null
  const hosts = fresh.flatMap((a) => hostsOf(a, company))
  return (
    <div role="alert" className="card border-red-200 bg-red-50 text-red-800 flex flex-wrap items-center gap-3 py-3">
      <AlertTriangle className="w-4 h-4 shrink-0" />
      <div className="flex-1 min-w-[240px] text-sm">
        <span className="font-semibold">{t('vulnAlerts.new.strip', { count: fresh.length })}</span>
        {' · '}
        {t('vulnAlerts.new.detail', {
          kev: fresh.filter((a) => a.kev).length,
          companies: new Set(hosts.map((h) => h.company)).size,
          hosts: new Set(hosts.map((h) => `${h.company}|${h.host}`)).size,
        })}
      </div>
      <button onClick={onView} className="btn-secondary">{t('vulnAlerts.new.view')}</button>
      <button onClick={onDismiss} className="btn-secondary">{t('vulnAlerts.new.dismiss')}</button>
    </div>
  )
}

/** A cell that starts with = + - @ would run as a formula when the CSV is opened
 *  in a spreadsheet; titles come from public feeds and hosts from scans. */
const safeCell = (v: string | number | null | undefined) => {
  if (typeof v !== 'string') return v
  const flat = v.replace(/\s+/g, ' ').trim()  // one row per line in any editor
  return /^[=+\-@]/.test(flat) ? `'${flat}` : flat
}

const today = () => new Date().toISOString().slice(0, 10)

/** WAF verdict as text: "Cloudflare", "No WAF detected" or "Not checked". */
function wafText(t: (key: string) => string, h: VulnHost): string {
  const w = h.waf
  if (!w || w.status === 'unchecked') return t('vulnAlerts.waf.unchecked')
  if (w.status === 'yes') return w.names.length ? w.names.join(', ') : t('vulnAlerts.waf.yes')
  return t('vulnAlerts.waf.no')
}

/** These files are built in the browser, so the server never sees the download:
 *  tell it, for the audit log. A failure here must never block the download. */
function reportDownload(body: { kind: 'nuclei_template' | 'alerts_csv'; cve_id?: string; rows?: number }) {
  axios.post('/api/audit/download', body).catch(() => undefined)
}

/** One row per alert and exposed host (an alert with no host still gets a row). */
function exportAlerts(
  t: (key: string) => string, alerts: VulnAlert[], companies: string[], filename: string,
) {
  const headers = [
    t('vulnAlerts.csv.cve'), t('vulnAlerts.csv.title'), t('vulnAlerts.csv.cvss'), t('vulnAlerts.csv.exploited'),
    t('vulnAlerts.csv.epss'), t('vulnAlerts.csv.published'), t('vulnAlerts.csv.summary'),
    t('assets.col.host'), t('assets.col.company'), t('assets.col.technology'), t('assets.col.version'),
    t('vulnAlerts.status'), t('vulnAlerts.waf.column'), t('vulnAlerts.csv.notAffected'),
    t('vulnAlerts.csv.checkResult'), t('vulnAlerts.csv.checkDetail'), t('vulnAlerts.csv.checkedAt'),
    // New columns go last: sheets that read the columns by position keep working
    t('vulnAlerts.csv.remediation'), t('vulnAlerts.csv.statusBefore'), t('vulnAlerts.csv.hostStatus'),
    t('vulnAlerts.csv.offlineSince'),
  ]
  const rows: (string | number | null | undefined)[][] = []
  const hostStatus = (h: VulnHost) => !h.host_status ? ''
    : h.host_status.status === 'up' ? t('remediation.alive.up')
      : `${t('remediation.alive.down')} (${t(`remediation.alive.reason.${h.host_status.reason || 'no_response'}`)})`
  const remediation = (h?: VulnHost) => [
    h?.finding ? t(`remediation.status.${h.finding.status}`) : '',
    h?.finding?.status_before ? t(`remediation.status.${h.finding.status_before}`) : '',
    h ? hostStatus(h) : '',
    h?.finding?.offline_since?.slice(0, 10) ?? '',
  ]
  for (const a of alerts) {
    const base = [
      a.cve_id, a.title, a.cvss, a.kev ? t('vulnAlerts.csv.yes') : t('vulnAlerts.csv.no'),
      a.epss, a.published?.slice(0, 10), a.summary,
    ]
    const hosts = hostsFor(a, companies)
    const tail = (h?: VulnHost) => [
      h?.check ? t(`vulnAlerts.check.result.${h.check.status}`) : '', h?.check?.detail ?? '', h?.check?.at?.slice(0, 10) ?? '',
    ]
    if (hosts.length === 0) {
      rows.push([...base, '', '', '', '', '', '', a.not_affected, ...tail(), ...remediation()].map(safeCell))
    }
    for (const h of hosts) {
      rows.push([
        ...base, h.host, h.company, h.tech, h.version ?? '', t(`vulnAlerts.statusLabel.${h.status}`),
        wafText(t, h), a.not_affected, ...tail(h), ...remediation(h),
      ].map(safeCell))
    }
  }
  reportDownload({ kind: 'alerts_csv', rows: rows.length })
  downloadCsv(filename, headers, rows)
}

/** One row per company and vulnerability that could touch it. */
function exportByCompany(t: (key: string) => string, rows: CompanyExposure[], filename: string) {
  const headers = [
    t('assets.col.company'), t('vulnAlerts.co.assets'), t('vulnAlerts.co.exposed'), t('vulnAlerts.csv.cve'),
    t('vulnAlerts.csv.title'), t('vulnAlerts.csv.cvss'), t('vulnAlerts.csv.exploited'), t('vulnAlerts.csv.epss'),
    t('vulnAlerts.co.affectedHosts'), t('vulnAlerts.co.toVerify'),
  ]
  const out: (string | number | null | undefined)[][] = []
  for (const r of rows) {
    for (const { alert, affected, verify } of r.cves) {
      out.push([
        r.name, r.assets, r.exposedHosts, alert.cve_id, alert.title, alert.cvss,
        alert.kev ? t('vulnAlerts.csv.yes') : t('vulnAlerts.csv.no'), alert.epss, affected, verify,
      ].map(safeCell))
    }
  }
  reportDownload({ kind: 'alerts_csv', rows: out.length })
  downloadCsv(filename, headers, out)
}

/** Keep the warning and provenance outside the hashed template body. */
function downloadTemplate(alert: VulnAlert) {
  const c = alert.check
  if (!c.template || (c.status !== 'approved' && c.status !== 'manual')) return
  const manual = c.status === 'manual'
  const text = (manual ? [
    `# Sauron ASM — official nuclei template for ${alert.cve_id}, NOT verified by Sauron`,
    '# Source: official nuclei-templates repository, unchanged.',
    c.hash ? `# sha256 of the template below: ${c.hash}` : '',
    '# Sauron did not accept it as a read-only check and never runs it. It may send attack payloads:',
    '# review it first and run it manually only against assets you are authorized to test.',
    '',
    c.template,
  ] : [
    `# Sauron ASM — read-only detection check for ${alert.cve_id} (${alert.title.replace(/[\r\n]+/g, ' ')})`,
    `# Source: ${c.source === 'official' ? 'official nuclei template' : 'AI-written, human-approved'}` +
      (c.approved_by ? ` — approved by ${c.approved_by}` : ''),
    c.hash ? `# sha256 of the template below: ${c.hash}` : '',
    '# GET/HEAD only, no attack payload. "Not matched" does not mean the host is safe.',
    '# Run: nuclei -t <this file> -u https://host',
    '',
    c.template,
  ]).filter((l, i) => l !== '' || i > 4).join('\n')
  reportDownload({ kind: 'nuclei_template', cve_id: alert.cve_id })
  const url = URL.createObjectURL(new Blob([text], { type: 'text/yaml;charset=utf-8' }))
  const a = document.createElement('a')
  a.href = url
  a.download = `sauron-${manual ? 'official' : 'verify'}-${alert.cve_id.toLowerCase()}.yaml`
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

/** The alert's hosts inside the chosen companies (none chosen = every company). */
export const hostsFor = (alert: VulnAlert, companies: string[]): VulnHost[] =>
  companies.length ? alert.hosts.filter((h) => companies.includes(h.company)) : alert.hosts

export const hostsOf = (alert: VulnAlert, company: string | null): VulnHost[] =>
  hostsFor(alert, company ? [company] : [])

function Badges({ alert }: { alert: VulnAlert }) {
  const { t } = useTranslation()
  return (
    <>
      {alert.cvss != null && (
        <span className={clsx(
          'text-[10px] px-1.5 py-0.5 rounded-full font-semibold border whitespace-nowrap',
          alert.cvss >= 9 ? 'bg-red-50 text-red-700 border-red-200' : 'bg-orange-50 text-orange-700 border-orange-200',
        )}>
          CVSS {alert.cvss.toFixed(1)}
        </span>
      )}
      {alert.kev && (
        <span className="text-[10px] px-1.5 py-0.5 rounded-full font-semibold border bg-red-600 text-white border-red-600 whitespace-nowrap">
          {t('vulnAlerts.exploited')}
        </span>
      )}
    </>
  )
}

/** The three numbers an analyst reads first: severity (CVSS), is it exploited in the wild (CISA KEV)
 * and how likely it is to be (EPSS, FIRST.org). */
function Metrics({ alert }: { alert: VulnAlert }) {
  const { t } = useTranslation()
  const cell = 'rounded-md border border-dark-800 bg-dark-900/50 px-2.5 py-1.5'
  const label = 'text-[10px] uppercase tracking-wider text-dark-500'
  return (
    <div className="flex flex-wrap gap-2 mt-2">
      <div className={cell} title={t('vulnAlerts.metrics.cvssHint')}>
        <div className={label}>CVSS</div>
        <div className="text-sm font-semibold font-mono text-dark-200">{alert.cvss != null ? alert.cvss.toFixed(1) : '—'}</div>
      </div>
      <div className={cell} title={t('vulnAlerts.metrics.kevHint')}>
        <div className={label}>KEV (CISA)</div>
        <div className={clsx('text-sm font-semibold', alert.kev ? 'text-red-700' : 'text-dark-300')}>
          {alert.kev
            ? (alert.kev_added ? t('vulnAlerts.metrics.kevSince', { date: alert.kev_added }) : t('vulnAlerts.metrics.yes'))
            : t('vulnAlerts.metrics.no')}
        </div>
      </div>
      <div className={cell} title={t('vulnAlerts.metrics.epssHint')}>
        <div className={label}>EPSS (FIRST)</div>
        <div className="text-sm font-semibold font-mono text-dark-200">{alert.epss != null ? `${(alert.epss * 100).toFixed(1)}%` : '—'}</div>
      </div>
      {alert.published && (
        <div className={cell}>
          <div className={label}>{t('vulnAlerts.metrics.published')}</div>
          <div className="text-sm font-mono text-dark-200">{alert.published.slice(0, 10)}</div>
        </div>
      )}
    </div>
  )
}

/** How far one CVE is in the companies in scope: fixed out of what applies (false positives are not counted). */
function progressOf(alert: VulnAlert, companies: string[]) {
  const sum = { open: 0, accepted: 0, fixed: 0 }
  for (const [name, p] of Object.entries(alert.progress ?? {})) {
    if (companies.length && !companies.includes(name)) continue
    sum.open += p.open; sum.accepted += p.accepted; sum.fixed += p.fixed
  }
  return { ...sum, total: sum.open + sum.accepted + sum.fixed }
}

function ProgressChip({ alert, companies }: { alert: VulnAlert; companies: string[] }) {
  const { t } = useTranslation()
  const p = progressOf(alert, companies)
  if (!p.total) return null
  return (
    <div className="text-[11px] text-dark-400" title={t('vulnAlerts.progress.title')}>
      <span className={p.fixed === p.total ? 'text-emerald-700 font-semibold' : undefined}>
        {t('vulnAlerts.progress.fixed', { fixed: p.fixed, total: p.total })}
      </span>
      {p.accepted > 0 && <> · {t('vulnAlerts.progress.accepted', { count: p.accepted })}</>}
    </div>
  )
}

/** Where this CVE is worked on: Remediation, already filtered to it (one link per company). */
function RemediationLinks({ alert, companies }: { alert: VulnAlert; companies: { id: number; name: string }[] }) {
  const { t } = useTranslation()
  if (!companies.length) return null
  return (
    <>
      {companies.map((c) => (
        <Link key={c.id} to={`/companies/${c.id}/remediations?cve=${encodeURIComponent(alert.cve_id)}`}
              className="text-cyber-700 hover:underline whitespace-nowrap text-xs">
          {companies.length > 1 ? t('vulnAlerts.remediation.openCve', { company: c.name }) : t('vulnAlerts.remediation.openCveOne')}
        </Link>
      ))}
    </>
  )
}

function CveLink({ id }: { id: string }) {
  return (
    <a href={`https://nvd.nist.gov/vuln/detail/${id}`} target="_blank" rel="noopener noreferrer"
       className="font-mono text-xs text-cyber-700 hover:underline">
      {id}
    </a>
  )
}

export function VulnAlertPanel({ vulns, company, selected, onSelect, readOnly, assetCounts, onPickCompany, newIds, onScopeChange }: {
  vulns: ReturnType<typeof useVulnAlerts>
  company: string | null
  selected: string | null
  onSelect: (cveId: string | null, company?: string) => void
  readOnly: boolean
  /** Hosts per company name; with it the panel can filter and group by company */
  assetCounts?: Record<string, number>
  onPickCompany?: (companyId: number) => void
  /** Alerts not seen on the previous visit: marked and listed first */
  newIds?: Set<string>
  /** The companies the panel is looking at (its own filter included), so what is opened from it uses the same ones */
  onScopeChange?: (companies: string[]) => void
}) {
  const { t } = useTranslation()
  const [showAll, setShowAll] = useState(false)
  const [groupBy, setGroupBy] = useState<'vuln' | 'company'>('vuln')
  const [companyPick, setCompanyPick] = useState<string[]>(company ? [company] : [])
  const [cvePick, setCvePick] = useState<string[]>([])
  const [cve, setCve] = useState('')
  const [adding, setAdding] = useState(false)
  const { feed, error } = vulns
  // The dashboard's own company choice becomes the panel's starting selection
  useEffect(() => { setCompanyPick(company ? [company] : []) }, [company])

  const companyNames = Object.keys(assetCounts ?? {}).sort((a, b) => a.localeCompare(b))
  const canFilter = !company && companyNames.length > 1
  const scope = canFilter ? companyPick : company ? [company] : []
  const [rescanningAll, setRescanningAll] = useState(false)
  const [rescanAllMsg, setRescanAllMsg] = useState('')
  const [rescanNonce, setRescanNonce] = useState(0)
  // Every host with a CVE to settle, in the companies shown: asks first with the real count
  const rescanAll = async () => {
    setRescanAllMsg('')
    const plan = await vulns.rescanAll(scope, true)
    if (!plan) return
    if (!plan.hosts) { setRescanAllMsg(t('vulnAlerts.rescanAll.none')); return }
    if (!window.confirm(t('vulnAlerts.rescanAll.confirm', { count: plan.hosts, max: plan.max }))) return
    setRescanningAll(true)
    const out = await vulns.rescanAll(scope)
    setRescanningAll(false)
    // The progress bar below says how it goes; words only for what it cannot show
    if (out) {
      setRescanNonce((n) => n + 1)
      if (out.not_queued) setRescanAllMsg(t('vulnAlerts.rescanAll.leftOut', { count: out.not_queued }))
    }
  }
  const scopeKey = scope.join('|')
  useEffect(() => { onScopeChange?.(scope) }, [scopeKey]) // eslint-disable-line react-hooks/exhaustive-deps
  const everything = feed?.alerts ?? []
  // Alerts that touch nothing in scope stay out, unless someone asked for them by id
  const inScope = everything.filter((a) =>
    cvePick.length ? cvePick.includes(a.cve_id) : a.manual || hostsFor(a, scope).length > 0)
  // Three blocks: with affected assets, with assets still to verify, and with none
  // (added by hand, nothing exposed). Inside each, the most urgent first: new,
  // actively exploited, CVSS, then how many hosts it touches. Stable sort.
  const tier = (a: VulnAlert) => {
    const hs = hostsFor(a, scope)
    return hs.some((h) => h.status === 'affected') ? 0 : hs.length > 0 ? 1 : 2
  }
  const alerts = [...inScope].sort((a, b) =>
    tier(a) - tier(b)
    || Number(newIds?.has(b.cve_id) ?? false) - Number(newIds?.has(a.cve_id) ?? false)
    || Number(b.kev) - Number(a.kev)
    || (b.cvss ?? 0) - (a.cvss ?? 0)
    || hostsFor(b, scope).length - hostsFor(a, scope).length)
  const shown = showAll ? alerts : alerts.slice(0, COLLAPSED)
  const byCompany = canFilter && groupBy === 'company'
  const exposure = byCompany
    ? exposureByCompany(alerts.map((a) => ({ ...a, hosts: hostsFor(a, scope) })), assetCounts!)
    : []
  const exposedHosts = new Set(alerts.flatMap((a) => hostsFor(a, scope).map((h) => `${h.company}|${h.host}`))).size
  const filtering = (canFilter && companyPick.length > 0) || cvePick.length > 0

  const add = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!cve.trim() || adding) return
    setAdding(true)
    if (await vulns.add(cve.trim())) setCve('')
    setAdding(false)
  }

  return (
    <div className="card">
      <div className="flex flex-wrap items-center gap-3">
        <ShieldAlert className="w-4 h-4 text-red-600" />
        <div className="flex-1 min-w-[200px]">
          <h3 className="text-[15px] font-semibold tracking-tight text-dark-100">
            {t('vulnAlerts.title')} {alerts.length > 0 && <span className="text-dark-500">({alerts.length})</span>}
          </h3>
          <div className="text-xs text-dark-500">
            {feed?.queued
              ? t('vulnAlerts.queued')
              : feed?.running
              ? t('vulnAlerts.running')
              : feed?.last_run_at
                ? t('vulnAlerts.lastRun', { when: fmtShort(feed.last_run_at) })
                : t('vulnAlerts.never')}
          </div>
        </div>
        <button
          onClick={() => byCompany
            ? exportByCompany(t, exposure, `sauron-vuln-by-company-${today()}.csv`)
            : exportAlerts(t, alerts, scope, `sauron-vuln-alerts-${today()}.csv`)}
          disabled={alerts.length === 0}
          title={byCompany ? t('vulnAlerts.co.exportTitle') : t('vulnAlerts.exportAllTitle')}
          className="btn-secondary disabled:opacity-50"
        >
          <Download className="w-3.5 h-3.5" />
          {t('vulnAlerts.exportCsv')}
        </button>
        {!readOnly && (
          <>
            <form onSubmit={add} className="flex items-center gap-1.5">
              <input
                value={cve}
                onChange={(e) => setCve(e.target.value)}
                placeholder="CVE-2026-12345"
                aria-label={t('vulnAlerts.addLabel')}
                className="w-40 bg-white border border-dark-700 rounded-lg px-3 py-1.5 text-xs font-mono text-dark-100 focus:outline-none focus:border-cyber-500"
              />
              <button type="submit" disabled={!cve.trim() || adding} className="btn-secondary disabled:opacity-50">
                <Plus className="w-3.5 h-3.5" />
                {t('vulnAlerts.add')}
              </button>
            </form>
            <button onClick={rescanAll} disabled={rescanningAll || alerts.length === 0}
                    title={t('vulnAlerts.rescanAll.title')} className="btn-secondary disabled:opacity-50">
              <ScanSearch className={clsx('w-3.5 h-3.5', rescanningAll && 'animate-pulse')} />
              {t('vulnAlerts.rescanAll.button')}
            </button>
            <button onClick={vulns.refresh} disabled={feed?.running || feed?.queued} className="btn-secondary disabled:opacity-50">
              <RefreshCw className={clsx('w-3.5 h-3.5', (feed?.running || feed?.queued) && 'animate-spin')} />
              {t('vulnAlerts.refresh')}
            </button>
          </>
        )}
      </div>

      {rescanAllMsg && <p className="text-xs text-cyber-700 mt-2">{rescanAllMsg}</p>}
      <CveRescanProgress nonce={rescanNonce} onFinished={() => { void vulns.reload() }} />
      {everything.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 mt-3">
          {canFilter && (
            <MultiSelect
              label={t('vulnAlerts.co.filterCompanies')}
              allLabel={t('vulnAlerts.co.all')}
              options={companyNames.map((n) => ({ value: n, label: n }))}
              value={companyPick}
              onChange={setCompanyPick}
            />
          )}
          <MultiSelect
            label={t('vulnAlerts.co.filterVulns')}
            allLabel={t('vulnAlerts.co.all')}
            options={everything.map((a) => ({ value: a.cve_id, label: `${a.cve_id} — ${a.title}` }))}
            value={cvePick}
            onChange={setCvePick}
          />
          {canFilter && (
            <div className="flex items-center gap-1.5 text-xs text-dark-500">
              {t('vulnAlerts.co.groupBy')}
              <div className="flex rounded-lg border border-dark-700 overflow-hidden" role="tablist">
                {(['vuln', 'company'] as const).map((v) => (
                  <button key={v} role="tab" aria-selected={groupBy === v} onClick={() => setGroupBy(v)}
                          className={clsx('px-3 py-1.5', groupBy === v ? 'bg-dark-800 text-dark-100 font-semibold' : 'text-dark-400 hover:text-dark-200')}>
                    {t(v === 'vuln' ? 'vulnAlerts.co.byVuln' : 'vulnAlerts.co.byCompany')}
                  </button>
                ))}
              </div>
            </div>
          )}
          {filtering && (
            <>
              <span className="text-xs text-dark-500">
                {t('vulnAlerts.co.scope', { count: alerts.length, vulns: alerts.length, hosts: exposedHosts })}
              </span>
              <button onClick={() => { setCompanyPick(company ? [company] : []); setCvePick([]) }}
                      className="text-xs text-cyber-700 hover:underline">
                {t('vulnAlerts.co.clearAll')}
              </button>
            </>
          )}
        </div>
      )}

      {error && <p className="text-xs text-red-600 mt-2">{error}</p>}
      {!!feed?.errors.length && (
        <p className="text-xs text-amber-700 mt-2">{t('vulnAlerts.sourceErrors', { errors: feed.errors.join(' · ') })}</p>
      )}
      {feed && !feed.running && !feed.queued && feed.last_run_at && alerts.length === 0 && (
        <p className="text-sm text-dark-500 mt-3">{t('vulnAlerts.empty')}</p>
      )}

      {byCompany && (
        <VulnByCompany
          rows={exposure}
          companiesWithoutAlerts={Math.max(0, (companyPick.length || companyNames.length) - exposure.length)}
          selected={selected}
          onSelect={onSelect}
          onPickCompany={onPickCompany}
        />
      )}
      {!byCompany && shown.length > 0 && (
        <ul className="mt-3 divide-y divide-dark-800">
          {shown.map((a, idx) => {
            const hosts = hostsFor(a, scope)
            const affected = hosts.filter((h) => h.status === 'affected').length
            const tr = tier(a)
            const heading = idx === 0 || tier(shown[idx - 1]) !== tr
            return (
              <Fragment key={a.cve_id}>
              {heading && (
                <li className="pt-3 pb-1 text-[10px] font-semibold uppercase tracking-wider text-dark-500">
                  {t(`vulnAlerts.tier.${tr}`, { count: alerts.filter((x) => tier(x) === tr).length })}
                </li>
              )}
              <li className={clsx('py-2.5 flex flex-wrap items-start gap-3', selected === a.cve_id && 'bg-red-50/50', tr === 2 && 'opacity-70')}>
                <div className="flex-1 min-w-[260px]">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-dark-100">{a.title}</span>
                    {newIds?.has(a.cve_id) && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded-full font-semibold border bg-cyber-600 text-white border-cyber-600 whitespace-nowrap">
                        {t('vulnAlerts.new.badge')}
                      </span>
                    )}
                    <Badges alert={a} />
                    <CveLink id={a.cve_id} />
                    {a.published && <span className="text-xs text-dark-500">{a.published.slice(0, 10)}</span>}
                  </div>
                  <p className="text-xs text-dark-400 mt-0.5 line-clamp-2">{a.summary}</p>
                </div>
                <div className="text-xs text-right whitespace-nowrap">
                  <div className={affected ? 'text-red-700 font-semibold' : 'text-dark-500'}>
                    {t('vulnAlerts.affected', { count: affected })}
                  </div>
                  <div className="text-amber-700">{t('vulnAlerts.verify', { count: hosts.length - affected })}</div>
                  <ProgressChip alert={a} companies={scope} />
                </div>
                <button
                  onClick={() => onSelect(selected === a.cve_id ? null : a.cve_id)}
                  disabled={hosts.length === 0}
                  className="btn-secondary disabled:opacity-50"
                >
                  {t('vulnAlerts.view')}
                </button>
                {!readOnly && (
                  <button
                    onClick={() => { if (selected === a.cve_id) onSelect(null); vulns.dismiss(a.cve_id) }}
                    title={t('vulnAlerts.dismiss')}
                    className="p-1 text-dark-500 hover:text-dark-200 rounded"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </li>
              </Fragment>
            )
          })}
        </ul>
      )}
      {!byCompany && alerts.length > COLLAPSED && (
        <button onClick={() => setShowAll((v) => !v)} className="text-xs text-cyber-700 hover:underline mt-1">
          {showAll ? t('vulnAlerts.less') : t('vulnAlerts.more', { count: alerts.length })}
        </button>
      )}
    </div>
  )
}

/** Shown above the host list while it is filtered by one alert. */
function CheckBlock({ alert, vulns, readOnly }: {
  alert: VulnAlert
  vulns: ReturnType<typeof useVulnAlerts>
  readOnly: boolean
}) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const c = alert.check
  const step = async (name: 'prepare' | 'approve' | 'reject' | 'run', body?: object) => {
    setBusy(true)
    await vulns.check(alert.cve_id, name, body)
    setBusy(false)
  }
  const approveAndRun = async () => {
    setBusy(true)
    if (await vulns.check(alert.cve_id, 'approve', { hash: c.hash })) await vulns.check(alert.cve_id, 'run')
    setBusy(false)
  }
  return (
    <div className="mt-3 rounded-lg border border-dark-800 bg-white p-3">
      <div className="text-sm font-semibold text-dark-100">{t('vulnAlerts.check.title')}</div>
      {c.status !== 'manual' && (
        <p className="text-xs text-dark-500 mt-0.5">{t('vulnAlerts.check.intro')}</p>
      )}
      {c.running && <p className="text-xs text-amber-700 mt-2">{t(`vulnAlerts.check.${c.running}`)}</p>}
      {c.status === 'unavailable' && <p className="text-xs text-dark-300 mt-2">{t('vulnAlerts.check.unavailable')} {c.note}</p>}
      {c.status === 'rejected' && <p className="text-xs text-dark-500 mt-2">{t('vulnAlerts.check.rejected')}</p>}
      {c.status === 'manual' && (
        <div className="mt-2 space-y-2">
          <p className="text-xs rounded-md bg-red-50 border border-red-200 text-red-800 px-2.5 py-1.5">
            {t('vulnAlerts.check.manualWarning')}
          </p>
          {c.note && <p className="text-[11px] text-dark-400 break-words">{c.note}</p>}
          {c.template && (
            <div className="flex flex-wrap items-center gap-2">
              <button onClick={() => downloadTemplate(alert)} className="btn-secondary">
                <Download className="w-3.5 h-3.5" />
                {t('vulnAlerts.check.downloadManual')}
              </button>
              <span className="text-[11px] text-dark-500 font-mono">{t('vulnAlerts.check.manualHint')}</span>
            </div>
          )}
        </div>
      )}
      {(c.status === 'pending' || c.status === 'approved') && (
        <>
          <p className="text-xs text-dark-300 mt-2">
            {c.source === 'official' ? t('vulnAlerts.check.official') : t('vulnAlerts.check.ai')}
            {c.status === 'approved' && ` ${t('vulnAlerts.check.approvedBy', { who: c.approved_by })}`}
          </p>
          <pre className="mt-1 max-h-48 overflow-auto rounded bg-dark-900 p-2 text-[11px] leading-snug">{c.template}</pre>
        </>
      )}
      {c.status === 'approved' && c.template && (
        <div className="flex flex-wrap items-center gap-2 mt-2">
          <button onClick={() => downloadTemplate(alert)} className="btn-secondary">
            <Download className="w-3.5 h-3.5" />
            {t('vulnAlerts.check.download')}
          </button>
          <span className="text-[11px] text-dark-500 font-mono">{t('vulnAlerts.check.downloadHint')}</span>
        </div>
      )}
      {!readOnly && !c.running && (
        <div className="flex flex-wrap gap-2 mt-2">
          {['none', 'rejected', 'unavailable', 'manual'].includes(c.status) && (
            <button disabled={busy} onClick={() => step('prepare')} className="btn-secondary disabled:opacity-50">
              {t('vulnAlerts.check.prepare')}
            </button>
          )}
          {c.status === 'pending' && (
            <>
              <button disabled={busy} onClick={approveAndRun} className="btn-secondary disabled:opacity-50">
                {t('vulnAlerts.check.approveRun')}
              </button>
              <button disabled={busy} onClick={() => step('reject')} className="btn-secondary disabled:opacity-50">
                {t('vulnAlerts.check.reject')}
              </button>
            </>
          )}
          {c.status === 'manual' && (
            <button disabled={busy} onClick={() => step('reject')} className="btn-secondary disabled:opacity-50">
              {t('vulnAlerts.check.discard')}
            </button>
          )}
          {c.status === 'approved' && (
            <>
              <button disabled={busy} onClick={() => step('run')} className="btn-secondary disabled:opacity-50">
                {t('vulnAlerts.check.run')}
              </button>
              <button disabled={busy} onClick={() => step('reject')} className="btn-secondary disabled:opacity-50">
                {t('vulnAlerts.check.reject')}
              </button>
            </>
          )}
        </div>
      )}
    </div>
  )
}

export function VulnAlertFocus({ alert, companies, onClear, vulns, readOnly }: {
  alert: VulnAlert
  /** Only these companies' hosts (none = all of them) */
  companies: string[]
  onClear: () => void
  vulns: ReturnType<typeof useVulnAlerts>
  readOnly: boolean
}) {
  const { t } = useTranslation()
  const hosts = hostsFor(alert, companies)
  const closed = (alert.closed_hosts ?? []).filter((h) => !companies.length || companies.includes(h.company))
  // Companies whose hosts carry this CVE (with a finding to work on in Remediation)
  const remediationCompanies = [...new Map([...hosts, ...closed]
    .filter((h) => h.company_id != null && h.finding)
    .map((h) => [h.company_id as number, { id: h.company_id as number, name: h.company }])).values()]
  const verify = !!vulns.feed?.verify_enabled
  const [busy, setBusy] = useState<number | null>(null)
  const move = async (h: VulnHost, status: 'open' | 'accepted' | 'fixed' | 'false_positive') => {
    if (!h.finding) return
    const key = status === 'false_positive' ? 'confirmFalsePositive' : status === 'accepted' ? 'confirmAccept'
      : status === 'fixed' ? 'confirmFixed' : 'confirmReopen'
    if (!window.confirm(t(`remediation.${key}`, { text: `${alert.cve_id} — ${h.host}` }))) return
    setBusy(h.finding.id)
    await vulns.findingStatus(h.finding.id, status)
    setBusy(null)
  }
  const [rescanMsg, setRescanMsg] = useState('')
  const [rescanning, setRescanning] = useState(false)
  const [rescanNonce, setRescanNonce] = useState(0)
  const rescan = async () => {
    if (!window.confirm(t('vulnAlerts.rescan.confirm', { count: hosts.length }))) return
    setRescanning(true)
    setRescanMsg('')
    const out = await vulns.rescan(alert.cve_id, companies)
    setRescanning(false)
    // The progress bar says how it goes; words only for the hosts the limit left out
    if (out) {
      setRescanNonce((n) => n + 1)
      if (out.not_queued) setRescanMsg(t('vulnAlerts.rescanAll.leftOut', { count: out.not_queued }))
    }
  }
  // One host only: the same light scan, and the same progress bar shows its batch
  const [rescanHost, setRescanHost] = useState<string | null>(null)
  const rescanOne = async (host: string) => {
    if (!window.confirm(t('vulnAlerts.rescan.confirmOne', { host }))) return
    setRescanHost(host)
    setRescanMsg('')
    const out = await vulns.rescan(alert.cve_id, [], [host])
    setRescanHost(null)
    if (out) setRescanNonce((n) => n + 1)
  }
  // Affected / not affected / automatic, by hand; "not affected" is the false positive of the finding
  const setState = async (h: VulnHost, pick: string) => {
    if (!h.finding) return
    if (pick === 'not_affected') { await move(h, 'false_positive'); return }
    if (h.finding.status === 'false_positive') await vulns.findingStatus(h.finding.id, 'open')
    await vulns.hostState(h.finding.id, pick as 'affected' | 'auto')
  }
  const setWaf = async (h: VulnHost, pick: string) => {
    if (pick === 'auto') { await vulns.markWaf(h.host, null); return }
    const names = pick === 'yes'
      ? (window.prompt(t('vulnAlerts.waf.namesPrompt'), h.waf?.names.join(', ') ?? '') ?? '').split(',').map((n) => n.trim()).filter(Boolean)
      : []
    await vulns.markWaf(h.host, pick as 'yes' | 'no', names)
  }
  const btn = 'text-[11px] px-2 py-1 rounded-md border border-dark-700 text-dark-300 hover:bg-slate-100 transition-colors duration-150 disabled:opacity-40'
  return (
    <div className="mb-4 rounded-lg border border-red-200 bg-red-50/40 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-semibold text-dark-100 flex-1">
          {t('vulnAlerts.filtering', { cve: alert.cve_id })} — {alert.title}
        </span>
        <button
          onClick={() => exportAlerts(t, [alert], companies, `sauron-${alert.cve_id.toLowerCase()}-hosts-${today()}.csv`)}
          title={t('vulnAlerts.exportFocusTitle')}
          className="btn-secondary"
        >
          <Download className="w-3.5 h-3.5" />
          {t('vulnAlerts.exportCsv')}
        </button>
        {!readOnly && hosts.length > 0 && (
          <button onClick={rescan} disabled={rescanning} title={t('vulnAlerts.rescan.title')} className="btn-secondary">
            <RefreshCw className={clsx('w-3.5 h-3.5', rescanning && 'animate-spin')} />
            {t('vulnAlerts.rescan.button')}
          </button>
        )}
        <button onClick={onClear} className="btn-secondary">
          <X className="w-3.5 h-3.5" />
          {t('vulnAlerts.clear')}
        </button>
      </div>
      {rescanMsg && <p className="text-xs text-cyber-700 mt-1">{rescanMsg}</p>}
      <CveRescanProgress cve={alert.cve_id} nonce={rescanNonce} onFinished={() => { void vulns.reload() }} />
      <Metrics alert={alert} />
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 mt-2">
        <ProgressChip alert={alert} companies={companies} />
        <RemediationLinks alert={alert} companies={remediationCompanies} />
      </div>
      <p className="text-xs text-dark-300 mt-1">{alert.summary}</p>
      {alert.conditions && <p className="text-xs text-dark-300 mt-1"><b>{t('vulnAlerts.conditions')}:</b> {alert.conditions}</p>}
      {alert.mitigation && <p className="text-xs text-dark-300 mt-1"><b>{t('vulnAlerts.mitigation')}:</b> {alert.mitigation}</p>}
      {alert.ai && <p className="text-[11px] text-dark-500 mt-1">{t('vulnAlerts.aiNote')}</p>}
      {verify && <CheckBlock alert={alert} vulns={vulns} readOnly={readOnly} />}
      <div className="max-h-64 overflow-auto mt-2">
        <table className="w-full">
          <thead>
            <tr>
              <th className={th}>{t('assets.col.host')}</th>
              <th className={th}>{t('assets.col.company')}</th>
              <th className={th}>{t('assets.col.technology')}</th>
              <th className={th}>{t('assets.col.version')}</th>
              <th className={th}>{t('vulnAlerts.status')}</th>
              <th className={th}>{t('vulnAlerts.waf.column')}</th>
              <th className={th}>{t('vulnAlerts.csv.hostStatus')}</th>
              <th className={th} title={t('vulnAlerts.remediation.hint')}>{t('vulnAlerts.remediation.column')}</th>
              {verify && <th className={th}>{t('vulnAlerts.check.column')}</th>}
              {!readOnly && <th className={th} />}
            </tr>
          </thead>
          <tbody className="divide-y divide-dark-800">
            {[...hosts, ...closed].map((h) => (
              <tr key={`${h.company}:${h.host}`}
                  className={h.finding?.status === 'false_positive' || h.finding?.status === 'offline' ? 'opacity-60' : undefined}>
                <td className={td}>{h.host}</td>
                <td className={td}>{h.company || '—'}</td>
                <td className={td}>{h.tech}</td>
                <td className={td}>{h.version ?? '—'}</td>
                <td className={clsx(td, h.status === 'affected' ? 'text-red-700' : 'text-amber-700')}>
                  {h.finding?.status === 'false_positive' ? t('vulnAlerts.state.notAffected') : t(`vulnAlerts.statusLabel.${h.status}`)}
                  {h.state_manual && <span className="ml-1 text-[10px] uppercase tracking-wide text-violet-700">{t('vulnAlerts.waf.manual')}</span>}
                  {!readOnly && h.finding && (
                    <select
                      value={h.finding.status === 'false_positive' ? 'not_affected' : h.state_manual ? 'affected' : 'auto'}
                      onChange={(e) => setState(h, e.target.value)}
                      title={t('vulnAlerts.state.title')}
                      className="block mt-0.5 text-[11px] bg-white border border-dark-700 rounded px-1 py-0.5 text-dark-300"
                    >
                      <option value="auto">{t('vulnAlerts.state.auto')}</option>
                      <option value="affected">{t('vulnAlerts.state.affected')}</option>
                      <option value="not_affected">{t('vulnAlerts.state.notAffected')}</option>
                    </select>
                  )}
                </td>
                <td className={td}
                    title={[h.waf?.cdn?.length ? `CDN: ${h.waf.cdn.join(', ')}` : '', h.waf?.at ? h.waf.at.slice(0, 10) : '']
                      .filter(Boolean).join(' · ') || t('vulnAlerts.waf.hintUnchecked')}>
                  {h.waf?.status === 'yes' ? (
                    <span className="inline-flex items-center gap-1 text-emerald-700">
                      <Check className="w-3.5 h-3.5" /> {h.waf.names.join(', ') || t('vulnAlerts.waf.yes')}
                    </span>
                  ) : h.waf?.status === 'no' ? (
                    <span className="inline-flex items-center gap-1 text-red-700 font-medium">
                      <X className="w-3.5 h-3.5" /> {t('vulnAlerts.waf.no')}
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-dark-500">
                      <Minus className="w-3.5 h-3.5" /> {t('vulnAlerts.waf.unchecked')}
                    </span>
                  )}
                  {h.waf?.manual && (
                    <span className="ml-1 text-[10px] uppercase tracking-wide text-violet-700"
                          title={t('vulnAlerts.waf.measured', { value: h.waf.detected ? t(`vulnAlerts.waf.${h.waf.detected.status === 'yes' ? 'yes' : h.waf.detected.status === 'no' ? 'no' : 'unchecked'}`) : '' })}>
                      {t('vulnAlerts.waf.manual')}
                    </span>
                  )}
                  {!readOnly && (
                    <select
                      value={h.waf?.manual ? h.waf.status : 'auto'}
                      onChange={(e) => setWaf(h, e.target.value)}
                      title={t('vulnAlerts.waf.markTitle')}
                      className="ml-1 block mt-0.5 text-[11px] bg-white border border-dark-700 rounded px-1 py-0.5 text-dark-300"
                    >
                      <option value="auto">{t('vulnAlerts.waf.markAuto')}</option>
                      <option value="yes">{t('vulnAlerts.waf.markYes')}</option>
                      <option value="no">{t('vulnAlerts.waf.markNo')}</option>
                    </select>
                  )}
                </td>
                <td className={clsx(td, 'whitespace-nowrap')}
                    title={h.finding?.status === 'offline' ? t('remediation.offline.hint') : undefined}>
                  {h.finding?.status === 'offline' ? (
                    <span className="text-slate-500 font-semibold">
                      ⏸ {t('remediation.status.offline')}
                      {h.finding.offline_since && (
                        <span className="block font-normal text-[11px]">
                          {t('remediation.offline.since', { date: new Date(h.finding.offline_since).toLocaleDateString() })}
                        </span>
                      )}
                    </span>
                  ) : !h.host_status ? (
                    <span className="text-dark-500" title={t('remediation.alive.hintUnchecked')}>{t('remediation.alive.unchecked')}</span>
                  ) : h.host_status.status === 'up' ? (
                    <span className="text-emerald-700">{t('remediation.alive.up')}</span>
                  ) : (
                    <span className="text-slate-600 font-semibold">
                      {t('remediation.alive.down')}
                      <span className="block font-normal text-[11px]">{t(`remediation.alive.reason.${h.host_status.reason || 'no_response'}`)}</span>
                    </span>
                  )}
                </td>
                <td className={td}>
                  {h.finding && h.company_id != null ? (
                    <Link to={`/companies/${h.company_id}/remediations?finding=${h.finding.id}`}
                          className="text-cyber-700 hover:underline whitespace-nowrap">
                      {t('vulnAlerts.remediation.view')}
                      {h.finding.status !== 'open' && ` · ${t(`remediation.status.${h.finding.status}`)}`}
                    </Link>
                  ) : '—'}
                </td>
                {verify && (
                  <td className={clsx(td, h.check?.status === 'confirmed' ? 'text-red-700 font-semibold'
                    : h.check?.status === 'inconclusive' ? 'text-amber-700' : 'text-dark-400')}
                      title={h.check?.detail}>
                    {h.check ? t(`vulnAlerts.check.result.${h.check.status}`) + (h.check.stale ? ' *' : '') : '—'}
                  </td>
                )}
                {!readOnly && (
                  <td className={td}>
                    <div className="flex items-center gap-1">
                      <button className={btn} disabled={rescanning || rescanHost !== null} onClick={() => rescanOne(h.host)}
                              title={t('vulnAlerts.rescan.oneTitle')}>
                        {rescanHost === h.host ? '…' : t('vulnAlerts.rescan.one')}
                      </button>
                    {h.finding && (
                      <div className="flex items-center gap-1">
                        {h.finding.status === 'open' ? (
                          <>
                            <button className={btn} disabled={busy === h.finding.id} onClick={() => move(h, 'accepted')}>
                              {t('remediation.accept')}
                            </button>
                            <button className={btn} disabled={busy === h.finding.id} onClick={() => move(h, 'false_positive')}>
                              {t('remediation.falsePositive')}
                            </button>
                            <button className={btn} disabled={busy === h.finding.id} onClick={() => move(h, 'fixed')}>
                              {t('remediation.markFixed')}
                            </button>
                          </>
                        ) : h.finding.status === 'offline' ? (
                          // On hold while the host is down: it comes back on its own, it can only be ruled out
                          <button className={btn} disabled={busy === h.finding.id} onClick={() => move(h, 'false_positive')}
                                  title={t('remediation.offline.hint')}>
                            {t('remediation.falsePositive')}
                          </button>
                        ) : (
                          <button className={btn} disabled={busy === h.finding.id} onClick={() => move(h, 'open')}>
                            {t('remediation.reopen')}
                          </button>
                        )}
                      </div>
                    )}
                    </div>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
