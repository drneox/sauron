import { useCallback, useEffect, useRef, useState } from 'react'
import axios from 'axios'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, Check, Download, Minus, Plus, RefreshCw, ShieldAlert, X } from 'lucide-react'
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
    refresh: () => act(() => axios.post('/api/vuln-alerts/refresh')),
    add: (cve_id: string) => act(() => axios.post('/api/vuln-alerts', { cve_id })),
    dismiss: (cveId: string) => act(() => axios.post(`/api/vuln-alerts/${cveId}/dismiss`)),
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
  ]
  const rows: (string | number | null | undefined)[][] = []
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
      rows.push([...base, '', '', '', '', '', '', a.not_affected, ...tail()].map(safeCell))
    }
    for (const h of hosts) {
      rows.push([
        ...base, h.host, h.company, h.tech, h.version ?? '', t(`vulnAlerts.statusLabel.${h.status}`),
        wafText(t, h), a.not_affected, ...tail(h),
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

function CveLink({ id }: { id: string }) {
  return (
    <a href={`https://nvd.nist.gov/vuln/detail/${id}`} target="_blank" rel="noopener noreferrer"
       className="font-mono text-xs text-cyber-700 hover:underline">
      {id}
    </a>
  )
}

export function VulnAlertPanel({ vulns, company, selected, onSelect, readOnly, assetCounts, onPickCompany, newIds }: {
  vulns: ReturnType<typeof useVulnAlerts>
  company: string | null
  selected: string | null
  onSelect: (cveId: string | null) => void
  readOnly: boolean
  /** Hosts per company name; with it the panel can filter and group by company */
  assetCounts?: Record<string, number>
  onPickCompany?: (companyId: number) => void
  /** Alerts not seen on the previous visit: marked and listed first */
  newIds?: Set<string>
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
  const everything = feed?.alerts ?? []
  // Alerts that touch nothing in scope stay out, unless someone asked for them by id
  const inScope = everything.filter((a) =>
    cvePick.length ? cvePick.includes(a.cve_id) : a.manual || hostsFor(a, scope).length > 0)
  // Most urgent first: new, then actively exploited, then by CVSS. The sort is
  // stable, so ties keep the feed's order
  const alerts = [...inScope].sort((a, b) =>
    Number(newIds?.has(b.cve_id) ?? false) - Number(newIds?.has(a.cve_id) ?? false)
    || Number(b.kev) - Number(a.kev)
    || (b.cvss ?? 0) - (a.cvss ?? 0))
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
            <button onClick={vulns.refresh} disabled={feed?.running || feed?.queued} className="btn-secondary disabled:opacity-50">
              <RefreshCw className={clsx('w-3.5 h-3.5', (feed?.running || feed?.queued) && 'animate-spin')} />
              {t('vulnAlerts.refresh')}
            </button>
          </>
        )}
      </div>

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
          {shown.map((a) => {
            const hosts = hostsFor(a, scope)
            const affected = hosts.filter((h) => h.status === 'affected').length
            return (
              <li key={a.cve_id} className={clsx('py-2.5 flex flex-wrap items-start gap-3', selected === a.cve_id && 'bg-red-50/50')}>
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

export function VulnAlertFocus({ alert, company, onClear, vulns, readOnly }: {
  alert: VulnAlert
  company: string | null
  onClear: () => void
  vulns: ReturnType<typeof useVulnAlerts>
  readOnly: boolean
}) {
  const { t } = useTranslation()
  const hosts = hostsOf(alert, company)
  const verify = !!vulns.feed?.verify_enabled
  return (
    <div className="mb-4 rounded-lg border border-red-200 bg-red-50/40 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-semibold text-dark-100 flex-1">
          {t('vulnAlerts.filtering', { cve: alert.cve_id })} — {alert.title}
        </span>
        <button
          onClick={() => exportAlerts(t, [alert], company ? [company] : [], `sauron-${alert.cve_id.toLowerCase()}-hosts-${today()}.csv`)}
          title={t('vulnAlerts.exportFocusTitle')}
          className="btn-secondary"
        >
          <Download className="w-3.5 h-3.5" />
          {t('vulnAlerts.exportCsv')}
        </button>
        <button onClick={onClear} className="btn-secondary">
          <X className="w-3.5 h-3.5" />
          {t('vulnAlerts.clear')}
        </button>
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
              {verify && <th className={th}>{t('vulnAlerts.check.column')}</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-dark-800">
            {hosts.map((h) => (
              <tr key={`${h.company}:${h.host}`}>
                <td className={td}>{h.host}</td>
                <td className={td}>{h.company || '—'}</td>
                <td className={td}>{h.tech}</td>
                <td className={td}>{h.version ?? '—'}</td>
                <td className={clsx(td, h.status === 'affected' ? 'text-red-700' : 'text-amber-700')}>
                  {t(`vulnAlerts.statusLabel.${h.status}`)}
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
                </td>
                {verify && (
                  <td className={clsx(td, h.check?.status === 'confirmed' ? 'text-red-700 font-semibold'
                    : h.check?.status === 'inconclusive' ? 'text-amber-700' : 'text-dark-400')}
                      title={h.check?.detail}>
                    {h.check ? t(`vulnAlerts.check.result.${h.check.status}`) + (h.check.stale ? ' *' : '') : '—'}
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
