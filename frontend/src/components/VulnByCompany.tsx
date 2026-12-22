import { Fragment, useState } from 'react'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import { ChevronDown, ChevronRight } from 'lucide-react'
import { VulnAlert } from '../types/report'
import { td, th } from './assetTable'

export interface CompanyExposure {
  name: string
  id: number | null
  assets: number
  exposedHosts: number
  affectedHosts: number
  kev: number
  maxCvss: number | null
  cves: { alert: VulnAlert; affected: number; verify: number }[]
}

/** The alerts regrouped by company: how many hosts each one has and which of the
 *  tracked vulnerabilities its hosts could be exposed to. Only hosts the feed
 *  already matched are counted, so nothing here is a new claim. */
export function exposureByCompany(alerts: VulnAlert[], assetCounts: Record<string, number>): CompanyExposure[] {
  const map = new Map<string, CompanyExposure & { hosts: Set<string>; affected: Set<string> }>()
  for (const alert of alerts) {
    const mine = new Map<string, { affected: number; verify: number }>()
    for (const h of alert.hosts) {
      if (!h.company) continue
      let c = map.get(h.company)
      if (!c) {
        c = { name: h.company, id: h.company_id, assets: assetCounts[h.company] ?? 0, exposedHosts: 0,
              affectedHosts: 0, kev: 0, maxCvss: null, cves: [], hosts: new Set(), affected: new Set() }
        map.set(h.company, c)
      }
      c.hosts.add(h.host)
      if (h.status === 'affected') c.affected.add(h.host)
      const m = mine.get(h.company) ?? { affected: 0, verify: 0 }
      m[h.status === 'affected' ? 'affected' : 'verify'] += 1
      mine.set(h.company, m)
    }
    for (const [company, counts] of mine) {
      const c = map.get(company)!
      c.cves.push({ alert, ...counts })
      if (alert.kev) c.kev += 1
      if (alert.cvss != null) c.maxCvss = Math.max(c.maxCvss ?? 0, alert.cvss)
    }
  }
  const rows = [...map.values()].map(({ hosts, affected, ...c }) => ({
    ...c, exposedHosts: hosts.size, affectedHosts: affected.size,
    cves: c.cves.sort((a, b) => Number(b.alert.kev) - Number(a.alert.kev) || (b.alert.cvss ?? 0) - (a.alert.cvss ?? 0)),
  }))
  return rows.sort((a, b) => b.kev - a.kev || b.affectedHosts - a.affectedHosts
    || b.exposedHosts - a.exposedHosts || a.name.localeCompare(b.name))
}

const PREVIEW = 4

export default function VulnByCompany({ rows, companiesWithoutAlerts, selected, onSelect, onPickCompany }: {
  rows: CompanyExposure[]
  companiesWithoutAlerts: number
  selected: string | null
  /** `company`: the company row it was opened from, so only its hosts show */
  onSelect: (cveId: string | null, company?: string) => void
  onPickCompany?: (companyId: number) => void
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState<string | null>(null)

  if (rows.length === 0) return <p className="text-sm text-dark-500 mt-3">{t('vulnAlerts.empty')}</p>

  return (
    <div className="mt-3 overflow-x-auto">
      <table className="w-full text-left">
        <thead>
          <tr>
            <th className={th} />
            <th className={th}>{t('vulnAlerts.co.company')}</th>
            <th className={clsx(th, 'text-right')}>{t('vulnAlerts.co.assets')}</th>
            <th className={clsx(th, 'text-right')}>{t('vulnAlerts.co.exposed')}</th>
            <th className={clsx(th, 'text-right')}>{t('vulnAlerts.co.vulns')}</th>
            <th className={clsx(th, 'text-right')}>{t('vulnAlerts.co.kev')}</th>
            <th className={clsx(th, 'text-right')}>{t('vulnAlerts.co.cvss')}</th>
            <th className={th}>{t('vulnAlerts.co.cves')}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const isOpen = open === r.name
            return (
              <Fragment key={r.name}>
                <tr className="border-t border-dark-800 hover:bg-dark-900/40 cursor-pointer"
                    onClick={() => setOpen(isOpen ? null : r.name)}>
                  <td className={clsx(td, 'w-6')}>
                    {isOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                  </td>
                  <td className={clsx(td, 'font-semibold text-dark-100 whitespace-nowrap')}>{r.name}</td>
                  <td className={clsx(td, 'text-right tabular-nums')}>{r.assets || '—'}</td>
                  <td className={clsx(td, 'text-right tabular-nums')}>
                    <span className={r.affectedHosts ? 'text-red-700 font-semibold' : ''}>{r.exposedHosts}</span>
                    {r.affectedHosts > 0 && <span className="text-dark-500 text-xs"> ({r.affectedHosts})</span>}
                  </td>
                  <td className={clsx(td, 'text-right tabular-nums')}>{r.cves.length}</td>
                  <td className={clsx(td, 'text-right tabular-nums', r.kev ? 'text-red-700 font-semibold' : 'text-dark-500')}>{r.kev}</td>
                  <td className={clsx(td, 'text-right tabular-nums')}>{r.maxCvss?.toFixed(1) ?? '—'}</td>
                  <td className={td}>
                    <div className="flex flex-wrap gap-1">
                      {r.cves.slice(0, PREVIEW).map(({ alert }) => (
                        <span key={alert.cve_id}
                              className={clsx('font-mono text-[10px] px-1.5 py-0.5 rounded border',
                                alert.kev ? 'bg-red-50 border-red-200 text-red-700' : 'bg-dark-800 border-dark-700 text-dark-300')}>
                          {alert.cve_id}
                        </span>
                      ))}
                      {r.cves.length > PREVIEW && (
                        <span className="text-[10px] text-dark-500 self-center">{t('vulnAlerts.co.more', { count: r.cves.length - PREVIEW })}</span>
                      )}
                    </div>
                  </td>
                </tr>
                {isOpen && (
                  <tr className="bg-dark-900/30">
                    <td />
                    <td colSpan={7} className="px-3 py-3">
                      <p className="text-sm text-dark-200">
                        {t('vulnAlerts.co.summary', { company: r.name, assets: r.assets, exposed: r.exposedHosts, count: r.cves.length })}
                      </p>
                      <ul className="mt-2 divide-y divide-dark-800">
                        {r.cves.map(({ alert, affected, verify }) => (
                          <li key={alert.cve_id} className={clsx('py-1.5 flex flex-wrap items-center gap-3', selected === alert.cve_id && 'bg-red-50/50')}>
                            <span className="font-mono text-xs text-dark-300 w-32">{alert.cve_id}</span>
                            <span className="flex-1 min-w-[220px] text-xs text-dark-200">{alert.title}</span>
                            {alert.kev && <span className="text-[10px] font-semibold text-red-700">KEV</span>}
                            <span className="text-xs tabular-nums text-dark-400 w-12">{alert.cvss?.toFixed(1) ?? '—'}</span>
                            <span className="text-xs whitespace-nowrap">
                              <span className={affected ? 'text-red-700 font-semibold' : 'text-dark-500'}>{t('vulnAlerts.affected', { count: affected })}</span>
                              {' · '}
                              <span className="text-amber-700">{t('vulnAlerts.verify', { count: verify })}</span>
                            </span>
                            <button onClick={() => onSelect(selected === alert.cve_id ? null : alert.cve_id, r.name)} className="btn-secondary">
                              {t('vulnAlerts.view')}
                            </button>
                          </li>
                        ))}
                      </ul>
                      {onPickCompany && r.id != null && (
                        <button onClick={() => onPickCompany(r.id!)} className="text-xs text-cyber-700 hover:underline mt-2">
                          {t('vulnAlerts.co.open', { company: r.name })}
                        </button>
                      )}
                    </td>
                  </tr>
                )}
              </Fragment>
            )
          })}
        </tbody>
      </table>
      {companiesWithoutAlerts > 0 && (
        <p className="text-xs text-dark-500 mt-2">{t('vulnAlerts.co.none', { count: companiesWithoutAlerts })}</p>
      )}
    </div>
  )
}
