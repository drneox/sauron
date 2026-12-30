import { useEffect, useRef, useState } from 'react'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import { ChevronDown, Download, FileText } from 'lucide-react'
import { downloadFromApi } from './ui'

export type ReportKind = 'hosts' | 'ips' | 'technologies' | 'ports' | 'endpoints' | 'admin_panels' | 'exposed_files' | 'apps' | 'cves' | 'findings'
const KINDS: ReportKind[] = ['hosts', 'ips', 'technologies', 'ports', 'endpoints', 'admin_panels', 'exposed_files', 'apps', 'cves', 'findings']

/** The report of what the list below shows (null when that category has none) */
export const reportOfCategory = (category: string): ReportKind | null => ({
  hosts: 'hosts', subdomains: 'hosts', ips: 'ips', technologies: 'technologies', ports: 'ports',
  endpoints: 'endpoints', admin_panels: 'admin_panels', exposed_files: 'exposed_files', apps: 'apps',
} as Record<string, ReportKind>)[category] ?? null

/** "Report" button of the asset list header: CSV of the list being shown, of any other asset type,
 *  and the company PDF when one company is picked. Scope = the company picked on the dashboard. */
export default function ReportMenu({ category, companyId, companyName }: {
  category: string
  companyId: number | null
  companyName: string | null
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState('')
  const box = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    if (!open) return
    const close = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false) }
    document.addEventListener('mousedown', close)
    return () => document.removeEventListener('mousedown', close)
  }, [open])

  const scope = (companyName ?? 'all').replace(/[^\w.-]+/g, '_')
  const run = async (key: string, url: string, filename: string) => {
    setBusy(key); setError('')
    try { await downloadFromApi(url, filename); setOpen(false) } catch { setError(t('reports.downloadError')) }
    setBusy(null)
  }
  const csv = (kind: ReportKind) => run(`csv:${kind}`, `/api/reports/${kind}?format=csv${companyId ? `&company_id=${companyId}` : ''}`, `${scope}_${kind}.csv`)
  const current = reportOfCategory(category)

  const item = 'w-full flex items-center gap-2 px-3 py-1.5 text-left text-xs text-dark-200 hover:bg-cyber-50 rounded-md disabled:opacity-50'
  return (
    <div className="relative" ref={box}>
      <button onClick={() => setOpen((v) => !v)} className="btn-secondary" title={t('reports.menuTitle')}>
        <FileText className="w-3.5 h-3.5" />
        {t('reports.menu')}
        <ChevronDown className={clsx('w-3 h-3 transition-transform duration-150', open && 'rotate-180')} />
      </button>
      {open && (
        <div className="absolute right-0 top-full mt-1.5 z-50 card p-1.5 min-w-[240px] shadow-lg">
          <p className="px-3 py-1 text-[10px] text-dark-500">
            {companyName ? t('reports.scopeShortOne', { name: companyName }) : t('reports.scopeShortAll')}
          </p>
          {current && (
            <button className={clsx(item, 'font-semibold')} disabled={busy === `csv:${current}`} onClick={() => csv(current)}>
              <Download className="w-3.5 h-3.5" />
              {t('reports.thisList', { kind: t(`reports.kind.${current}`) })}
            </button>
          )}
          <div className="my-1 border-t border-dark-800" />
          {KINDS.filter((k) => k !== current).map((k) => (
            <button key={k} className={item} disabled={busy === `csv:${k}`} onClick={() => csv(k)}>
              <Download className="w-3.5 h-3.5 text-dark-500" />
              {t(`reports.kind.${k}`)} · CSV
            </button>
          ))}
          {companyId != null && (
            <>
              <div className="my-1 border-t border-dark-800" />
              <button className={item} disabled={busy === 'pdf'} onClick={() => run('pdf', `/api/companies/${companyId}/report.pdf`, `sauron_${scope}.pdf`)}
                      title={t('reports.pdfTitle')}>
                <FileText className="w-3.5 h-3.5 text-dark-500" />
                {t('reports.pdf')}
              </button>
            </>
          )}
          {error && <p className="px-3 py-1 text-[11px] text-red-600">{error}</p>}
        </div>
      )}
    </div>
  )
}
