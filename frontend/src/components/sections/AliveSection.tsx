import { Activity } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { AliveResult } from '../../types/report'
import { KeyValue, SectionCard } from '../ui'
import ModuleErrorNote, { isModuleError } from './ModuleErrorNote'
import clsx from 'clsx'

/** Is the host up. It is a status, not a risk: a host that is down is only marked as such. */
export default function AliveSection({ data }: { data: AliveResult }) {
  const { t } = useTranslation()
  if (!data) return null
  if (isModuleError(data)) {
    return (
      <SectionCard title={t('report.alive.title')} icon={<Activity />}>
        <ModuleErrorNote error={data.error} />
      </SectionCard>
    )
  }
  return (
    <SectionCard title={t('report.alive.title')} icon={<Activity />}>
      <div className="mb-3">
        <span className={clsx(
          'text-[11px] font-semibold px-2 py-1 rounded border',
          data.alive ? 'text-emerald-600 bg-emerald-50 border-emerald-200' : 'text-slate-600 bg-slate-100 border-slate-300',
        )}>
          {data.alive ? t('remediation.alive.up') : t('remediation.alive.down')}
        </span>
      </div>
      {!data.alive && (
        <KeyValue label={t('report.alive.reason')} value={t(`remediation.alive.reason.${data.reason || 'no_response'}`)} />
      )}
      <KeyValue label="HTTP" value={data.http_status != null ? `${data.http_status} (${data.scheme})` : null} />
      <KeyValue label="DNS" value={data.dns ? (data.ips ?? []).join(', ') || t('report.alive.resolves') : t('report.alive.noDns')} />
      <KeyValue label={t('report.alive.checkedAt')} value={data.checked_at ? new Date(data.checked_at).toLocaleString() : null} />
    </SectionCard>
  )
}
