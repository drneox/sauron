import { useTranslation } from 'react-i18next'

/** What a finding carries while its host is down (on hold) or once the host was retired */
export interface OfflineMark {
  since?: string | null
  status?: string | null
  status_before?: string | null
}

/** The outage of a host as the API reports it once it is confirmed */
export interface Outage {
  since: string | null
  reason: string | null
  checked_at?: string | null
  retire_suggested?: boolean
}

const day = (iso?: string | null) => (iso ? new Date(iso).toLocaleDateString() : '')

// "⏸ Offline since <date>": the finding is on hold, out of every count, until the host answers
export default function OfflineTag({ mark }: { mark: OfflineMark }) {
  const { t } = useTranslation()
  const retired = mark.status === 'retired'
  return (
    <span
      title={t('remediation.offline.hint')}
      className="inline-flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded-full border border-dashed border-slate-300 bg-slate-50 text-slate-500 font-semibold whitespace-nowrap"
    >
      {retired ? t('remediation.status.retired') : `⏸ ${t('remediation.status.offline')}`}
      {mark.since && <span className="font-normal">{t('remediation.offline.since', { date: day(mark.since) })}</span>}
    </span>
  )
}
