import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronDown, Download } from 'lucide-react'
import { downloadFromApi } from './ui'

interface Item {
  label: string
  title?: string
  url: string
  file: string
}

/** One export control with its files as sub-options. With a company in
 *  context the menu offers that company's files only (the page is scoped to
 *  it); without one it offers the portfolio-wide files. */
export default function ExportMenu({ company }: { company?: { id: number; name: string } | null }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false) }
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDown)
      document.removeEventListener('keydown', onKey)
    }
  }, [open])

  const all: Item[] = [
    { label: t('dashboard.exportAssetsItem'), title: t('dashboard.exportAllCsv'), url: '/api/companies/assets/export/all?format=csv', file: 'all_assets.csv' },
    { label: t('dashboard.exportHostsCsv'), title: t('dashboard.exportHostsTitle'), url: '/api/companies/host-inventory/export?format=csv', file: 'all_hosts.csv' },
    { label: t('dashboard.exportPathsCsv'), title: t('dashboard.exportPathsTitle'), url: '/api/companies/host-paths/export?format=csv', file: 'all_host_paths.csv' },
  ]
  const mine: Item[] = company ? [
    { label: t('dashboard.exportAssetsCsv'), url: `/api/companies/${company.id}/assets/export?format=csv`, file: `${company.name}_assets.csv` },
    { label: t('dashboard.exportAssetsJson'), url: `/api/companies/${company.id}/assets/export?format=json`, file: `${company.name}_assets.json` },
    { label: t('dashboard.exportCompanyHostsCsv'), title: t('dashboard.exportHostsTitle'), url: `/api/companies/${company.id}/host-inventory/export?format=csv`, file: `${company.name}_hosts.csv` },
    { label: t('dashboard.exportCompanyPathsCsv'), title: t('dashboard.exportPathsTitle'), url: `/api/companies/${company.id}/host-paths/export?format=csv`, file: `${company.name}_paths.csv` },
  ] : []

  const row = (item: Item) => (
    <button
      key={item.file}
      title={item.title}
      onClick={() => { setOpen(false); downloadFromApi(item.url, item.file) }}
      className="w-full text-left px-2.5 py-2 rounded-lg text-sm text-dark-100 hover:bg-dark-900 transition-colors duration-150"
    >
      {item.label}
    </button>
  )

  return (
    <div ref={ref} className="relative">
      <button onClick={() => setOpen((o) => !o)} className="btn-secondary" aria-haspopup="menu" aria-expanded={open}>
        <Download className="w-3.5 h-3.5" />
        {company ? t('dashboard.exportCompanyMenu') : t('dashboard.exportMenu')}
        <ChevronDown className="w-3.5 h-3.5" />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 z-[45] mt-1.5 min-w-[17rem] card p-1.5 shadow-lg">
          {(company ? mine : all).map(row)}
        </div>
      )}
    </div>
  )
}
