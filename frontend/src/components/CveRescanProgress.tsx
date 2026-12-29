import { useEffect, useState } from 'react'
import axios from 'axios'
import { useTranslation } from 'react-i18next'

export interface RescanBatch {
  total: number
  queued: number
  running: number
  completed: number
  failed: number
  done: number
  finished: boolean
  companies: string[]
  started_at: string | null
}

const POLL_MS = 4000
// The finished batch a person closed, remembered per browser so it does not come back on reload
const CLOSED_KEY = 'sauron.cveRescan.closed'
const closedBatch = () => { try { return localStorage.getItem(CLOSED_KEY) } catch { return null } }

/** Live progress of the last "re-scan all CVEs": asks the backend every few seconds until it ends.
 *  `nonce` changes when a new batch is launched, so the bar picks it up right away. */
export default function CveRescanProgress({ nonce = 0, onFinished }: { nonce?: number; onFinished?: () => void }) {
  const { t } = useTranslation()
  const [batch, setBatch] = useState<RescanBatch | null>(null)
  const [closed, setClosed] = useState<string | null>(closedBatch)

  useEffect(() => {
    let stop = false
    let timer: number | undefined
    let wasRunning = false
    const tick = async () => {
      try {
        const { data } = await axios.get<{ batch: RescanBatch | null }>('/api/vuln-alerts/rescan-all/status')
        if (stop) return
        setBatch(data.batch)
        if (data.batch && !data.batch.finished) {
          wasRunning = true
          timer = window.setTimeout(tick, POLL_MS)
        } else if (wasRunning) {
          onFinished?.()     // the crosses changed: let the page reload what it shows
        }
      } catch {
        if (!stop) timer = window.setTimeout(tick, POLL_MS * 3)
      }
    }
    tick()
    return () => { stop = true; window.clearTimeout(timer) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nonce])

  if (!batch) return null
  if (batch.finished && closed && closed === batch.started_at) return null
  const close = () => {
    try { localStorage.setItem(CLOSED_KEY, batch.started_at ?? '') } catch { /* storage unavailable */ }
    setClosed(batch.started_at ?? '')
  }
  // A batch that ended long ago says nothing: show it only while it runs, or for a while after
  const startedAgo = batch.started_at ? Date.now() - new Date(batch.started_at).getTime() : Infinity
  if (batch.finished && startedAgo > 6 * 3600 * 1000) return null
  const pct = batch.total ? Math.round((batch.done / batch.total) * 100) : 100
  return (
    <div className="mt-2 rounded-lg border border-dark-800 bg-dark-900/40 px-3 py-2" role="status">
      <div className="flex items-baseline justify-between gap-2 text-xs">
        <span className="text-dark-300 font-medium">
          {batch.finished ? t('vulnAlerts.rescanAll.finished') : t('vulnAlerts.rescanAll.progress')}
        </span>
        <span className="flex items-center gap-2">
          <span className="text-dark-500 tabular-nums">
            <span className="font-semibold text-dark-200">{batch.done}</span> / {batch.total} · {pct}%
          </span>
          {batch.finished && (
            <button type="button" onClick={close} aria-label={t('vulnAlerts.rescanAll.close')} title={t('vulnAlerts.rescanAll.close')}
                    className="text-dark-500 hover:text-dark-200 leading-none px-1">✕</button>
          )}
        </span>
      </div>
      <div className="h-2 rounded-full bg-dark-900 overflow-hidden mt-1 flex">
        <div className="h-full bg-emerald-500 transition-all duration-500" style={{ width: `${pct}%` }} />
        {!batch.finished && batch.running > 0 && (
          <div className="h-full bg-emerald-200 animate-pulse" style={{ width: `${Math.round((batch.running / batch.total) * 100)}%` }} />
        )}
      </div>
      <div className="mt-1 text-[11px] text-dark-500">
        {t('vulnAlerts.rescanAll.detail', { running: batch.running, queued: batch.queued, completed: batch.completed })}
        {batch.failed > 0 && <span className="text-amber-700"> · {t('vulnAlerts.rescanAll.failed', { count: batch.failed })}</span>}
      </div>
    </div>
  )
}
