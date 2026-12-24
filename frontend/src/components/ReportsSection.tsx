import { useEffect, useState } from 'react'
import axios from 'axios'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import {
  AppWindow, Cpu, Download, FileText, FileWarning, Globe, Lock, Network, Radio, Route, ShieldAlert, Table2,
  type LucideIcon,
} from 'lucide-react'
import { downloadFromApi } from './ui'

type Kind = 'hosts' | 'ips' | 'technologies' | 'ports' | 'endpoints' | 'admin_panels' | 'exposed_files' | 'apps' | 'cves'

interface Catalog { counts: Record<Kind, number>; order: Kind[] }
interface Dataset { columns: string[]; total: number; rows: Record<string, unknown>[] }

const ICONS: Record<Kind, LucideIcon> = {
  hosts: Globe, ips: Network, technologies: Cpu, ports: Radio, endpoints: Route,
  admin_panels: Lock, exposed_files: FileWarning, apps: AppWindow, cves: ShieldAlert,
}

// What each preview table shows (the CSV always has every column)
const PREVIEW: Partial<Record<Kind, string[]>> = {
  hosts: ['company_name', 'host', 'alive', 'waf', 'technologies', 'open_ports', 'risk', 'grade', 'cves', 'last_scan'],
  ips: ['company_name', 'host', 'open_ports', 'risky_ports', 'hosts_on_ip', 'risk', 'last_scan'],
  cves: ['company_name', 'cve', 'cvss', 'kev', 'host', 'technology', 'version', 'state', 'status'],
}

const cell = (v: unknown) => (v == null || v === '' ? '—' : typeof v === 'boolean' ? String(v) : String(v))

/** One card per asset type: its row count, a quick look at the rows, and the CSV. Scope = the
 *  company picked on the dashboard (all of them when none). */
export default function ReportsSection({ companyId, companyName }: { companyId: number | null; companyName: string | null }) {
  const { t } = useTranslation()
  const [catalog, setCatalog] = useState<Catalog | null>(null)
  const [open, setOpen] = useState<Kind | null>(null)
  const [data, setData] = useState<Dataset | null>(null)
  const [loading, setLoading] = useState(false)
  const [filter, setFilter] = useState('')
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState('')
  const params = companyId ? { company_id: companyId } : {}

  useEffect(() => {
    setCatalog(null); setOpen(null); setData(null); setError('')
    axios.get<Catalog>('/api/reports/catalog', { params })
      .then(({ data }) => setCatalog(data))
      .catch(() => setError(t('reports.loadError')))
  }, [companyId]) // eslint-disable-line react-hooks/exhaustive-deps

  const look = async (kind: Kind) => {
    if (open === kind) { setOpen(null); return }
    setOpen(kind); setData(null); setFilter(''); setLoading(true)
    try {
      const { data } = await axios.get<Dataset>(`/api/reports/${kind}`, { params: { ...params, limit: 200 } })
      setData(data)
    } catch { setError(t('reports.loadError')) }
    setLoading(false)
  }

  const scope = (companyName ?? 'all').replace(/[^\w.-]+/g, '_')
  const download = async (key: string, url: string, filename: string) => {
    setBusy(key); setError('')
    try { await downloadFromApi(url, filename) } catch { setError(t('reports.downloadError')) }
    setBusy(null)
  }
  const csv = (kind: Kind) => download(`csv:${kind}`, `/api/reports/${kind}?format=csv${companyId ? `&company_id=${companyId}` : ''}`,
    `${scope}_${kind}.csv`)

  const columns = data ? (PREVIEW[open as Kind] ?? data.columns.filter((c) => !['company_id'].includes(c)).slice(0, 8)) : []
  const needle = filter.trim().toLowerCase()
  const rows = (data?.rows ?? []).filter((r) => !needle || Object.values(r).some((v) => String(v ?? '').toLowerCase().includes(needle)))

  return (
    <div className="card space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <FileText className="w-4 h-4 text-cyber-600" />
        <p className="text-xs text-dark-500 flex-1 min-w-[240px]">
          {companyName ? t('reports.scopeOne', { name: companyName }) : t('reports.scopeAll')}
        </p>
        {companyId != null && (
          <button
            onClick={() => download('pdf', `/api/companies/${companyId}/report.pdf`, `sauron_${scope}.pdf`)}
            disabled={busy === 'pdf'}
            className="btn-secondary disabled:opacity-50"
            title={t('reports.pdfTitle')}
          >
            <Download className="w-3.5 h-3.5" />
            {t('reports.pdf')}
          </button>
        )}
      </div>
      {error && <p className="text-xs text-red-600">{error}</p>}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-3">
        {(catalog?.order ?? (Object.keys(ICONS) as Kind[])).map((kind) => {
          const Icon = ICONS[kind]
          const count = catalog?.counts[kind]
          return (
            <div key={kind} className={clsx('rounded-lg border px-3 py-2.5 space-y-2', open === kind ? 'border-cyber-400 bg-cyber-50/40' : 'border-dark-800 bg-dark-900/40')}>
              <div className="flex items-center gap-1.5 text-dark-500 text-[11px]">
                <Icon className="w-3.5 h-3.5" />
                {t(`reports.kind.${kind}`)}
              </div>
              <div className="text-lg font-bold font-mono text-dark-100">{count ?? '…'}</div>
              <div className="flex gap-1.5">
                <button onClick={() => look(kind)} disabled={!count} className="btn-secondary !px-2 !py-1 text-[11px] disabled:opacity-40">
                  <Table2 className="w-3 h-3" />
                  {open === kind ? t('reports.hide') : t('reports.view')}
                </button>
                <button onClick={() => csv(kind)} disabled={!count || busy === `csv:${kind}`} className="btn-secondary !px-2 !py-1 text-[11px] disabled:opacity-40">
                  <Download className="w-3 h-3" />
                  CSV
                </button>
              </div>
            </div>
          )
        })}
      </div>
      {open && (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-3">
            <h4 className="text-sm font-semibold text-dark-100 flex-1">{t(`reports.kind.${open}`)}</h4>
            <input
              type="search" value={filter} onChange={(e) => setFilter(e.target.value)} spellCheck={false}
              placeholder={t('reports.filter')}
              className="text-xs px-3 py-1.5 w-56 border rounded-lg bg-white border-dark-700 text-dark-200 placeholder:text-dark-500"
            />
          </div>
          {loading && <p className="text-xs text-dark-500">{t('common.loading', { defaultValue: '…' })}</p>}
          {data && (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr>{columns.map((c) => (
                      <th key={c} className="text-left text-[10px] font-semibold text-dark-500 uppercase tracking-wider px-2 py-1.5 whitespace-nowrap">{c.replace(/_/g, ' ')}</th>
                    ))}</tr>
                  </thead>
                  <tbody className="divide-y divide-dark-800">
                    {rows.map((r, i) => (
                      <tr key={i}>{columns.map((c) => (
                        <td key={c} className="px-2 py-1.5 text-dark-200 max-w-[260px] truncate" title={cell(r[c])}>{cell(r[c])}</td>
                      ))}</tr>
                    ))}
                    {rows.length === 0 && (
                      <tr><td colSpan={columns.length} className="px-2 py-4 text-center text-dark-500">{t('reports.empty')}</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
              <p className="text-[11px] text-dark-500">
                {t('reports.showing', { shown: rows.length, loaded: data.rows.length, total: data.total })}
                {data.total > data.rows.length && <> · {t('reports.moreInCsv')}</>}
              </p>
            </>
          )}
        </div>
      )}
    </div>
  )
}
