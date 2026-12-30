import { Fragment, useEffect, useMemo, useState } from 'react'
import axios from 'axios'
import { Link, useNavigate } from 'react-router-dom'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import { GoneHost, HostAsset, HostKind, WithCompany } from '../types/report'
import { PAGE_SIZE, Pager, RiskBadge, pathUrl } from './ui'
import { hostSearch } from './hostSearch'
import { gradeChipColor } from './assetTable'
import { SourceChip } from './assetTable'
import { aliveText, type AliveInfo } from './RemediationView'
import { fmtShort, td, th } from './assetTable'
import { ChevronDown, Radar } from 'lucide-react'

// Host row merged across companies (global dashboard) — carries its origin
// company name (display) and id (link to the host detail route).
export type TaggedHost = WithCompany<HostAsset> & { companyId?: number }

// Card categories that act as filters over the host table ('hosts' = no filter)
export type HostFilter =
  | 'hosts'
  | 'subdomains'
  | 'ips'
  | 'endpoints'
  | 'technologies'
  | 'admin_panels'
  | 'exposed_files'
  | 'ports'

// Scan-state filter of the host list: every host, never scanned, not scanned for STALE_DAYS,
// or confirmed down. "never" and "stale" leave out the hosts that are down: they cannot be
// scanned until they answer, and the coverage bars count them apart (the grey part).
export type ScanFilter = 'all' | 'never' | 'stale' | 'offline' | 'gone'
export const STALE_DAYS = 30

export const isOffline = (host: HostAsset): boolean => !!host.alive?.offline

export function hostMatchesScan(host: HostAsset, filter: ScanFilter, staleDays = STALE_DAYS): boolean {
  if (filter === 'all') return true
  if (filter === 'offline') return isOffline(host)
  if (filter === 'gone') return false   // they are not in this list: see GoneHostTable
  if (isOffline(host)) return false
  if (filter === 'never') return !host.scanned_at
  if (!host.scanned_at) return true
  return Date.now() - new Date(host.scanned_at).getTime() > staleDays * 86_400_000
}

export function hostMatchesFilter(host: HostAsset, filter: HostFilter): boolean {
  switch (filter) {
    case 'subdomains': return host.kind === 'subdomain'
    case 'ips': return host.kind === 'ip'
    case 'endpoints': return (host.endpoints ?? []).length > 0
    case 'technologies': return (host.technologies ?? []).length > 0
    case 'admin_panels': return (host.admin_panels ?? []).length > 0
    case 'exposed_files': return (host.exposed_files ?? []).length > 0
    case 'ports': return (host.open_ports ?? []).length > 0
    default: return true
  }
}

const KIND_CHIP: Record<HostKind, string> = {
  domain: 'bg-cyber-50 text-cyber-700 border-cyber-200',
  subdomain: 'bg-purple-50 text-purple-700 border-purple-200',
  ip: 'bg-dark-900 text-dark-300 border-dark-800',
}

export function KindChip({ kind }: { kind: HostKind }) {
  const { t } = useTranslation()
  return (
    <span className={clsx('text-[10px] px-1.5 py-0.5 rounded-full font-semibold border whitespace-nowrap', KIND_CHIP[kind])}>
      {t(`hosts.kind.${kind}`)}
    </span>
  )
}

const httpStatusColor = (status: number | null) => {
  if (status == null) return 'text-dark-500'
  if (status < 300) return 'text-emerald-600'
  if (status < 400) return 'text-cyan-700'
  if (status < 500) return 'text-amber-600'
  return 'text-red-600'
}

function CountBadge({ n, warn = false }: { n: number; warn?: boolean }) {
  if (!n) return <span className="text-dark-600">—</span>
  return (
    <span className={clsx(
      'text-[10px] px-1.5 py-0.5 rounded-full font-semibold border whitespace-nowrap font-mono',
      warn ? 'bg-amber-50 text-amber-700 border-amber-200' : 'bg-dark-900 text-dark-300 border-dark-800',
    )}>
      {n}
    </span>
  )
}

function TechChips({ host, limit }: { host: HostAsset; limit?: number }) {
  const techs = host.technologies ?? []
  const shown = limit ? techs.slice(0, limit) : techs
  return (
    <div className="flex flex-wrap gap-1">
      {shown.map((tech) => (
        <span
          key={tech.name}
          title={tech.category}
          className="text-[10px] px-1.5 py-0.5 rounded-full font-medium border bg-cyan-50 text-cyan-700 border-cyan-200 whitespace-nowrap"
        >
          {tech.name}{tech.version ? ` ${tech.version}` : ''}
        </span>
      ))}
      {limit != null && techs.length > limit && (
        <span className="text-[10px] px-1.5 py-0.5 rounded-full border bg-dark-900 text-dark-400 border-dark-800">
          +{techs.length - limit}
        </span>
      )}
      {techs.length === 0 && <span className="text-dark-600 text-xs">—</span>}
    </div>
  )
}

const WEB_PORTS = new Set([80, 443])

function PortChips({ host, limit }: { host: HostAsset; limit?: number }) {
  const { t } = useTranslation()
  const ports = host.open_ports ?? []
  const shown = limit ? ports.slice(0, limit) : ports
  return (
    <div className="flex flex-wrap gap-1">
      {shown.map((p) => (
        <span
          key={p.port}
          title={`${p.service ? `${p.service} — ` : ''}${p.severity ? `${p.severity.toUpperCase()}: ` : ''}${t(p.risky ? 'hosts.port.risky' : WEB_PORTS.has(p.port) ? 'hosts.port.web' : 'hosts.port.other')}`}
          className={clsx(
            'text-[10px] px-1.5 py-0.5 rounded-full font-semibold border whitespace-nowrap font-mono',
            // Open is not "good": color says what kind of service it is, not that it is open
            // Same scale as the risk badges: red critical, orange high, amber medium
            p.severity === 'critical' && 'bg-red-50 text-red-700 border-red-200',
            p.risky && (p.severity === 'high' || !p.severity) && 'bg-orange-50 text-orange-700 border-orange-200',
            p.severity === 'medium' && 'bg-amber-50 text-amber-700 border-amber-200',
            !p.risky && WEB_PORTS.has(p.port) && 'bg-dark-900 text-dark-300 border-dark-700',
            !p.risky && !WEB_PORTS.has(p.port) && 'bg-sky-50 text-sky-700 border-sky-200',
          )}
        >
          {p.port}{p.service ? `/${p.service}` : ''}
        </span>
      ))}
      {limit != null && ports.length > limit && (
        <span className="text-[10px] px-1.5 py-0.5 rounded-full border bg-dark-900 text-dark-400 border-dark-800">
          +{ports.length - limit}
        </span>
      )}
      {ports.length === 0 && <span className="text-dark-600 text-xs">—</span>}
    </div>
  )
}

/** Up / down of one host. Given by the page that already has it, or asked for when the row opens. */
function HostAlive({ companyId, host, known }: { companyId?: number; host: string; known?: AliveInfo | null }) {
  const { t } = useTranslation()
  const [alive, setAlive] = useState<AliveInfo | null>(known ?? null)
  useEffect(() => {
    if (known || companyId == null) return
    let live = true
    axios.get<AliveInfo>(`/api/companies/${companyId}/hosts/${encodeURIComponent(host)}/alive`)
      .then(({ data }) => { if (live) setAlive(data) })
      .catch(() => { /* the row simply has no status line */ })
    return () => { live = false }
  }, [companyId, host, known])
  if (!alive) return <span className="text-dark-600">…</span>
  const text = aliveText(alive, t)
  return (
    <span className={clsx(
      'text-xs font-semibold',
      alive.status === 'up' ? 'text-emerald-700' : alive.status === 'down' ? 'text-slate-600' : 'text-dark-500 font-normal',
    )}>
      {text}
      {alive.at && alive.status !== 'unchecked' && (
        <span className="ml-2 font-normal text-dark-500">{t('remediation.alive.checkedAt')} {alive.at.slice(0, 10)}</span>
      )}
    </span>
  )
}

export function ExpandedHost({ host, companyId, alive }: { host: HostAsset; companyId?: number; alive?: AliveInfo | null }) {
  const { t } = useTranslation()
  const sections: { label: string; content: React.ReactNode }[] = []

  if (host.kind !== 'ip') {
    sections.push({
      label: t('hosts.detail.hostStatus'),
      content: <HostAlive companyId={companyId} host={host.value} known={alive} />,
    })
  }

  if ((host.ips ?? []).length > 0 && host.kind !== 'ip') {
    sections.push({
      label: t('hosts.detail.ips'),
      content: <span className="font-mono text-xs text-dark-200 break-all">{host.ips.join(', ')}</span>,
    })
  }
  if ((host.technologies ?? []).length > 0) {
    sections.push({ label: t('hosts.detail.technologies'), content: <TechChips host={host} /> })
  }
  if ((host.open_ports ?? []).length > 0) {
    sections.push({ label: t('hosts.detail.openPorts'), content: <PortChips host={host} /> })
  }
  if ((host.endpoints ?? []).length > 0) {
    sections.push({
      label: t('hosts.detail.endpoints'),
      content: (
        <ul className="space-y-1">
          {host.endpoints.map((e) => (
            <li key={e.path} className="flex items-center gap-2 text-xs font-mono text-dark-200 break-all">
              <a href={pathUrl(host.value, e.path)} target="_blank" rel="noopener noreferrer" className="text-cyber-700 hover:underline">{e.path}</a>
              <SourceChip source={e.source} className="text-[10px] px-1.5 py-0.5 rounded-full border bg-purple-50 text-purple-700 border-purple-200 font-sans whitespace-nowrap" />
            </li>
          ))}
        </ul>
      ),
    })
  }
  if ((host.admin_panels ?? []).length > 0) {
    sections.push({
      label: t('hosts.detail.adminPanels'),
      content: (
        <ul className="space-y-1">
          {host.admin_panels.map((p) => (
            <li key={p.url} className="flex flex-wrap items-center gap-2 text-xs">
              <a href={p.url} target="_blank" rel="noopener noreferrer" className="font-mono text-cyber-700 hover:underline break-all">{p.url}</a>
              {p.http_status != null && <span className={clsx('font-mono', httpStatusColor(p.http_status))}>{p.http_status}</span>}
              {p.severity && <RiskBadge risk={(p.severity === 'info' ? 'low' : p.severity) as HostAsset['risk']} />}
            </li>
          ))}
        </ul>
      ),
    })
  }
  if ((host.exposed_files ?? []).length > 0) {
    sections.push({
      label: t('hosts.detail.exposedFiles'),
      content: (
        <ul className="space-y-1">
          {host.exposed_files.map((f) => (
            <li key={f.path} className="flex flex-wrap items-center gap-2 text-xs">
              <a href={f.url ?? pathUrl(host.value, f.path)} target="_blank" rel="noopener noreferrer" className="font-mono text-cyber-700 hover:underline break-all">{f.path}</a>
              <RiskBadge risk={f.risk} />
              {f.description && <span className="text-dark-500">{f.description}</span>}
            </li>
          ))}
        </ul>
      ),
    })
  }
  if ((host.neighbors ?? []).length > 0) {
    sections.push({
      label: t('hosts.detail.neighbors'),
      content: (
        <ul className="space-y-1">
          {host.neighbors.map((n) => (
            <li key={n.domain} className="text-xs font-mono text-dark-200 break-all">{n.domain}</li>
          ))}
        </ul>
      ),
    })
  }

  if (sections.length === 0) {
    return <p className="text-xs text-dark-500 italic">{t('hosts.detail.none')}</p>
  }
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-3 py-1">
      {sections.map((s) => (
        <div key={s.label}>
          <div className="text-[10px] font-semibold text-dark-500 uppercase tracking-wider mb-1">{s.label}</div>
          {s.content}
        </div>
      ))}
    </div>
  )
}

/** Scan button of one row: queues a host scan and follows it. */
function ScanButton({ host, companyId }: { host: string; companyId?: number }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const launch = async (e: React.MouseEvent) => {
    e.stopPropagation()
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      const { data } = await axios.post('/api/host-scan', { host, ...(companyId != null ? { company_id: companyId } : {}) })
      navigate(`/scanning/${data.scan_id}`)
    } catch (err: unknown) {
      setError(axios.isAxiosError(err)
        ? (err.response?.data as { detail?: string } | undefined)?.detail || err.message
        : 'Unknown error')
      setBusy(false)
    }
  }
  return (
    <button
      onClick={launch}
      disabled={busy}
      title={error ?? t('hosts.scan.title')}
      className={clsx(
        'inline-flex items-center gap-1 text-[11px] font-semibold px-2 py-1 rounded-md border whitespace-nowrap disabled:opacity-50',
        error ? 'border-red-300 text-red-700 bg-red-50' : 'border-dark-700 text-cyber-700 hover:bg-cyber-50',
      )}
    >
      <Radar className={clsx('w-3 h-3', busy && 'animate-pulse')} />
      {t('hosts.scan.button')}
    </button>
  )
}

export function HostTable({ hosts, filter, search, showCompany = false, scanFilter = 'all', canScan = false }: {
  hosts: TaggedHost[]
  filter: HostFilter
  search: string
  showCompany?: boolean
  scanFilter?: ScanFilter
  canScan?: boolean
}) {
  const { t } = useTranslation()
  const [expanded, setExpanded] = useState<string | null>(null)
  const [page, setPage] = useState(1)
  const q = search.trim().toLowerCase()
  const matches = useMemo(() => hostSearch(search, hosts.map((h) => h.value)), [search, hosts])
  const rows = hosts
    .filter((h) => hostMatchesFilter(h, filter))
    // The "hosts" list under a scan filter is the coverage figure's population: names, not IPs (those have their own filter)
    .filter((h) => hostMatchesScan(h, scanFilter) && !(scanFilter !== 'all' && filter === 'hosts' && h.kind === 'ip'))
    .filter((h) => matches(h.value, [...(h.ips ?? []), ...(h.technologies ?? []).map((tech) => tech.name)]))
  // A new filter or search starts again from the first page
  useEffect(() => { setPage(1) }, [search, filter, scanFilter, hosts.length])
  const pageRows = rows.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE)
  const cols = (showCompany ? 11 : 10) + (canScan ? 1 : 0)

  return (
    <>
    <table className="w-full">
      <thead>
        <tr>
          <th className={th}>{t('hosts.col.host')}</th>
          {showCompany && <th className={th}>{t('assets.col.company')}</th>}
          <th className={th}>{t('hosts.col.ips')}</th>
          <th className={th}>{t('hosts.col.http')}</th>
          <th className={th}>{t('hosts.col.technologies')}</th>
          <th className={th}>{t('hosts.col.ports')}</th>
          <th className={th} title={t('hosts.col.endpoints')}>{t('hosts.col.endpointsShort')}</th>
          <th className={th} title={t('hosts.col.panelsFiles')}>{t('hosts.col.panelsFilesShort')}</th>
          <th className={th}>{t('hosts.col.risk')}</th>
          <th className={th} title={t('hosts.col.gradeTitle')}>{t('hosts.col.grade')}</th>
          <th className={th} title={t('hosts.col.scannedTitle')}>{t('hosts.col.scanned')}</th>
          {canScan && <th className={th} />}
        </tr>
      </thead>
      <tbody className="divide-y divide-dark-800">
        {rows.length === 0 ? (
          <tr>
            <td colSpan={cols} className="px-3 py-8 text-center text-dark-500 text-sm">
              {q ? t('hosts.emptyFiltered') : t('hosts.empty')}
            </td>
          </tr>
        ) : pageRows.map((h) => {
          const key = `${h.company ?? ''}:${h.value}`
          const open = expanded === key
          const detailTo = h.companyId != null
            ? `/companies/${h.companyId}/assets/${encodeURIComponent(h.value)}`
            : null
          return (
            <Fragment key={key}>
              <tr
                onClick={() => setExpanded(open ? null : key)}
                className="hover:bg-dark-800/40 cursor-pointer"
                title={t(open ? 'dashboard.collapse' : 'dashboard.expand')}
              >
                <td className="px-3 py-2 min-w-[18rem]">
                  <div className="flex items-center gap-2">
                    <ChevronDown className={clsx('w-3.5 h-3.5 text-dark-500 shrink-0 transition-transform duration-150', !open && '-rotate-90')} />
                    {detailTo ? (
                      <Link
                        to={detailTo}
                        onClick={(e) => e.stopPropagation()}
                        className="text-cyber-700 hover:text-cyber-800 font-medium font-mono text-xs hover:underline underline-offset-2 [overflow-wrap:anywhere]"
                      >
                        {h.value}
                      </Link>
                    ) : (
                      <span className="text-dark-100 font-medium font-mono text-xs break-all">{h.value}</span>
                    )}
                    <KindChip kind={h.kind} />
                    {h.is_new && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded-full font-semibold border bg-mint-300/20 text-emerald-700 border-mint-400/40">
                        NEW
                      </span>
                    )}
                  </div>
                </td>
                {showCompany && <td className={clsx(td, 'whitespace-nowrap')}>{h.company ?? '—'}</td>}
                <td className={td}>
                  {h.kind === 'ip' ? <span className="text-dark-600">—</span> : <CountBadge n={(h.ips ?? []).length} />}
                </td>
                <td className={clsx(td, httpStatusColor(h.http_status))}>
                  {h.http_status ?? (h.alive?.status === 'down'
                    ? <span className="text-slate-600 text-xs" title={aliveText(h.alive, t)}>{t('remediation.alive.down')}</span>
                    : '—')}
                </td>
                <td className={td}><TechChips host={h} limit={3} /></td>
                <td className={td}><PortChips host={h} limit={4} /></td>
                <td className={td}><CountBadge n={(h.endpoints ?? []).length} /></td>
                <td className={td}>
                  <div className="flex items-center gap-1">
                    <CountBadge n={(h.admin_panels ?? []).length} warn />
                    <span className="text-dark-600">/</span>
                    <CountBadge n={(h.exposed_files ?? []).length} warn />
                  </div>
                </td>
                <td className={td}><RiskBadge risk={h.risk} /></td>
                <td className={td}>
                  {h.grade && h.alive?.offline ? (
                    // Down: its last grade, greyed, for reference; it counts nowhere until the host is back
                    <span
                      className="inline-flex items-center justify-center w-6 h-6 rounded-full border border-dashed border-slate-300 bg-slate-50 text-slate-400 text-xs font-bold"
                      title={`${t('remediation.status.offline')} · ${t('hosts.col.lastGrade')}${h.graded_at ? ` ${new Date(h.graded_at).toLocaleDateString()}` : ''}`}
                    >
                      {h.grade}
                    </span>
                  ) : h.grade ? (
                    <span
                      className={clsx('inline-flex items-center justify-center w-6 h-6 rounded-full border text-xs font-bold', gradeChipColor(h.grade))}
                      title={h.graded_at ? new Date(h.graded_at).toLocaleDateString() : undefined}
                    >
                      {h.grade}
                    </span>
                  ) : (
                    <span className="text-dark-600" title={t('hosts.col.notGraded')}>—</span>
                  )}
                </td>
                <td className={clsx(td, 'whitespace-nowrap')}>
                  {h.scanned_at ? (
                    <span
                      className={hostMatchesScan(h, 'stale') ? 'text-amber-700' : 'text-dark-300'}
                      title={new Date(h.scanned_at).toLocaleString()}
                    >
                      {fmtShort(h.scanned_at)}
                    </span>
                  ) : (
                    <span className="text-red-700 font-semibold text-xs">{t('hosts.col.never')}</span>
                  )}
                </td>
                {canScan && (
                  <td className={td}>{h.companyId != null && <ScanButton host={h.value} companyId={h.companyId} />}</td>
                )}
              </tr>
              {open && (
                <tr key={`${key}:detail`} className="bg-dark-900/40">
                  <td colSpan={cols} className="px-8 py-3">
                    <ExpandedHost host={h} companyId={h.companyId} alive={h.alive && h.alive.status !== 'unchecked' ? h.alive : undefined} />
                  </td>
                </tr>
              )}
            </Fragment>
          )
        })}
      </tbody>
    </table>
    {rows.length > PAGE_SIZE && (
      <div className="flex items-center justify-between gap-3 px-3 py-2 border-t border-dark-800 text-[11px] text-dark-500">
        <span>{t('hosts.pageCount', { from: (page - 1) * PAGE_SIZE + 1, to: Math.min(page * PAGE_SIZE, rows.length), total: rows.length })}</span>
        <Pager page={page} total={rows.length} onPage={setPage} />
      </div>
    )}
    </>
  )
}


/** Subdomains no longer detected (the last scans of their domain did not see them again). Not
 *  deleted and not offline: kept apart so they neither count nor read as "to scan", and their
 *  findings stay reachable in remediation, to close or retire. */
export function GoneHostTable({ hosts, search, showCompany = false }: {
  hosts: (GoneHost & { company?: string; companyId?: number })[]
  search: string
  showCompany?: boolean
}) {
  const { t } = useTranslation()
  const [page, setPage] = useState(1)
  const match = useMemo(() => hostSearch(search, hosts.map((h) => h.value)), [search, hosts])
  const rows = hosts.filter((h) => match(h.value, [h.domain, ...h.ips]))
  useEffect(() => { setPage(1) }, [search, hosts.length])
  const shown = rows.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE)
  return (
    <div className="space-y-2">
      <p className="text-[11px] text-dark-500">{t('hosts.gone.hint')}</p>
      {rows.length === 0 ? (
        <p className="text-sm text-dark-500 py-6 text-center">{t('hosts.gone.empty')}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="border-b border-dark-800">
                {showCompany && <th className={th}>{t('assets.col.company')}</th>}
                <th className={th}>{t('assets.col.host')}</th>
                <th className={th}>{t('hosts.gone.domain')}</th>
                <th className={th}>{t('hosts.gone.lastSeen')}</th>
                <th className={th}>{t('hosts.gone.openFindings')}</th>
                <th className={th} />
              </tr>
            </thead>
            <tbody>
              {shown.map((h) => (
                <tr key={`${h.companyId ?? ''}:${h.value}`} className="border-b border-dark-800/60">
                  {showCompany && <td className={clsx(td, 'whitespace-nowrap')}>{h.company ?? '—'}</td>}
                  <td className={clsx(td, 'font-mono text-dark-300')}>
                    {h.value}
                    <span className="ml-2 text-[10px] px-1.5 py-0.5 rounded-full border bg-dark-900 text-dark-500 border-dark-700 font-sans">
                      {t('hosts.gone.badge')}
                    </span>
                  </td>
                  <td className={clsx(td, 'font-mono text-xs text-dark-500')}>{h.domain || '—'}</td>
                  <td className={clsx(td, 'text-xs text-dark-500 whitespace-nowrap')}>{h.last_seen ? fmtShort(h.last_seen) : '—'}</td>
                  <td className={clsx(td, 'text-xs', h.open_findings > 0 ? 'text-orange-700 font-semibold' : 'text-dark-500')}>{h.open_findings}</td>
                  <td className={clsx(td, 'text-right')}>
                    {h.companyId != null && (
                      <Link to={`/companies/${h.companyId}/remediations?host=${encodeURIComponent(h.value)}`}
                            className="text-xs text-cyber-700 hover:underline whitespace-nowrap">
                        {t('hosts.gone.openRemediation')}
                      </Link>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Pager page={page} total={rows.length} onPage={setPage} />
    </div>
  )
}
