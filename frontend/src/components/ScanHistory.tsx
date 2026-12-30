import { useState, useEffect, useCallback } from 'react'
import axios from 'axios'
import { useTranslation } from 'react-i18next'
import { ScanReport, ScanKind } from '../types/report'
import { Radar, Play, Square, RotateCcw } from 'lucide-react'
import { Pager } from './ui'

interface ScanSummary {
  scan_id: string
  domain: string
  target?: string
  status: string
  progress: number
  started_at: string
  completed_at: string | null
  grade: string | null
  kind?: ScanKind
  note?: string | null
  requeued_as?: string | null
  stopping?: boolean
}

interface Props {
  onViewReport: (report: ScanReport) => void
  onScanStarted?: (scanId: string) => void
  readOnly?: boolean
}

const PAGE_SIZE = 25

const STATUS_KEYS = ['completed', 'running', 'queued', 'interrupted', 'failed'] as const

export default function ScanHistory({ onViewReport, onScanStarted, readOnly = false }: Props) {
  const { t } = useTranslation()
  const [scans, setScans] = useState<ScanSummary[]>([])
  const [page, setPage] = useState(1)
  const [total, setTotal] = useState(0)
  // null until the first answer, so a slow or failed load is not shown as "no scans"
  const [loaded, setLoaded] = useState(false)
  const [loadError, setLoadError] = useState('')
  const [busyId, setBusyId] = useState<string | null>(null)
  // Stop requested from here: the server keeps the scan "running" until its current modules end
  const [stopRequested, setStopRequested] = useState<Set<string>>(new Set())

  const load = useCallback(async () => {
    try {
      // One page at a time (newest first, in-flight scans on top); the total comes in a header
      const res = await axios.get('/api/scans', {
        params: { limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE },
      })
      const count = Number(res.headers['x-total-count'])
      const last = Math.max(1, Math.ceil((Number.isFinite(count) ? count : res.data.length) / PAGE_SIZE))
      if (page > last) { setPage(last); return }  // the list shrank under the current page
      setScans(res.data)
      setTotal(Number.isFinite(count) ? count : res.data.length)
      setLoadError('')
      setLoaded(true)
    } catch (err) {
      setLoadError(axios.isAxiosError(err)
        ? (err.response ? `${err.response.status} ${err.response.statusText}`.trim() : err.message)
        : String(err))
    }
  }, [page])

  useEffect(() => {
    load()
    const timer = setInterval(load, 5000)  // refresh while scans may be running
    return () => clearInterval(timer)
  }, [load])

  const loadReport = async (scanId: string) => {
    const { data } = await axios.get(`/api/scan/${scanId}`)
    onViewReport(data)
  }

  const stopScan = async (scanId: string) => {
    setBusyId(scanId)
    try {
      await axios.post(`/api/scan/${scanId}/stop`)
      setStopRequested((prev) => new Set(prev).add(scanId))
      await load()
    } catch { /* ignore */ } finally {
      setBusyId(null)
    }
  }

  const restartScan = async (scanId: string) => {
    setBusyId(scanId)
    try {
      const { data } = await axios.post(`/api/scan/${scanId}/restart`)
      if (onScanStarted) {
        onScanStarted(data.scan_id)
      } else {
        await load()
      }
    } catch { /* ignore */ } finally {
      setBusyId(null)
    }
  }

  const gradeColor = (g: string | null) => {
    if (g === 'A') return 'text-emerald-600'
    if (g === 'B') return 'text-cyan-700'
    if (g === 'C') return 'text-amber-600'
    if (g === 'D') return 'text-orange-600'
    if (g === 'F') return 'text-red-600'
    return 'text-dark-500'
  }

  return (
    <div className="max-w-4xl mx-auto space-y-4">
      <div className="flex items-center gap-3">
        <h2 className="text-xl font-semibold tracking-tight text-dark-100 flex-1">
          {t('history.title')}
          {total > 0 && <span className="text-dark-500 text-sm font-normal"> ({total})</span>}
        </h2>
        <Pager page={page} total={total} onPage={setPage} pageSize={PAGE_SIZE} />
      </div>
      {loadError && (
        <div className="card border-red-200 bg-red-50 text-red-700 text-sm flex items-center gap-3">
          <span className="flex-1">{t('history.loadError', { error: loadError })}</span>
          <button onClick={load} className="btn-secondary">{t('history.retry')}</button>
        </div>
      )}
      {!loaded && !loadError ? (
        <div className="card text-center text-dark-500 py-12">{t('history.loading')}</div>
      ) : scans.length === 0 ? (
        !loadError && <div className="card text-center text-dark-500 py-12">{t('history.empty')}</div>
      ) : (
        <div className="space-y-2">
          {scans.map((s) => {
            const inFlight = s.status === 'running' || s.status === 'queued'
            return (
              <div key={s.scan_id} className="card card-hover flex items-center gap-4">
                <div className={`text-2xl font-bold w-10 text-center font-mono ${gradeColor(s.grade)}`}>
                  {s.grade ?? '—'}
                </div>
                <div className="flex-1">
                  <div className="font-medium text-dark-100 text-sm font-mono flex items-center gap-2">
                    {(s.kind === 'host' || s.kind === 'module') && s.target ? s.target : s.domain}
                    {s.kind === 'discover' && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded-full font-semibold border bg-cyan-50 text-cyan-700 border-cyan-200 inline-flex items-center gap-1 font-sans">
                        <Radar className="w-3 h-3" /> {t('history.discoveryBadge')}
                      </span>
                    )}
                    {(s.kind === 'full' || !s.kind) && (
                      <span title={t('history.fullBadgeHint')} className="text-[10px] px-1.5 py-0.5 rounded-full font-semibold border bg-sky-50 text-sky-700 border-sky-200 inline-flex items-center gap-1 font-sans">
                        {t('history.fullBadge')}
                      </span>
                    )}
                    {s.kind === 'host' && (
                      <span title={t('history.hostBadgeHint')} className="text-[10px] px-1.5 py-0.5 rounded-full font-semibold border bg-violet-50 text-violet-700 border-violet-200 inline-flex items-center gap-1 font-sans">
                        {t('history.hostBadge')}
                      </span>
                    )}
                    {s.kind === 'module' && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded-full font-semibold border bg-amber-50 text-amber-700 border-amber-200 inline-flex items-center gap-1 font-sans">
                        {t('history.moduleBadge')}
                      </span>
                    )}
                    {s.kind === 'agent' && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded-full font-semibold border bg-purple-50 text-purple-700 border-purple-200 inline-flex items-center gap-1 font-sans">
                        {t('history.agentBadge')}
                      </span>
                    )}
                  </div>
                  <div className="text-dark-500 text-xs">
                    {new Date(s.started_at).toLocaleString()} · {(STATUS_KEYS as readonly string[]).includes(s.status) ? t(`history.status.${s.status}`) : s.status}
                  </div>
                  {s.status === 'interrupted' && (
                    <div className="text-[11px] text-amber-700 mt-0.5" title={s.note ?? undefined}>
                      {s.note ? t('history.interruptedWhy', { reason: s.note }) : t('history.interruptedUnknown')}
                      {s.requeued_as && <span className="text-emerald-700"> · {t('history.requeued')}</span>}
                    </div>
                  )}
                </div>
                {inFlight && (
                  <div className="text-xs text-cyber-700 animate-pulse font-mono">{s.progress}%</div>
                )}
                {!readOnly && inFlight && (
                  <button
                    onClick={() => stopScan(s.scan_id)}
                    disabled={busyId === s.scan_id || s.stopping || stopRequested.has(s.scan_id)}
                    className="btn-secondary inline-flex items-center gap-1.5 text-red-600 hover:bg-red-50 hover:border-red-300 disabled:opacity-50"
                    title={s.stopping || stopRequested.has(s.scan_id) ? t('history.stoppingTitle') : t('history.stopTitle')}
                  >
                    <Square className={`w-3.5 h-3.5 ${s.stopping || stopRequested.has(s.scan_id) ? 'animate-pulse' : ''}`} />
                    {s.stopping || stopRequested.has(s.scan_id) ? t('history.stopping') : t('history.stop')}
                  </button>
                )}
                {inFlight && onScanStarted && (
                  <button onClick={() => onScanStarted(s.scan_id)} className="btn-secondary inline-flex items-center gap-1.5">
                    <Play className="w-3.5 h-3.5" /> {t('history.watch')}
                  </button>
                )}
                {!readOnly && !inFlight && (
                  <button
                    onClick={() => restartScan(s.scan_id)}
                    disabled={busyId === s.scan_id}
                    className="btn-secondary inline-flex items-center gap-1.5 disabled:opacity-50"
                    title={t('history.rescanTitle')}
                  >
                    <RotateCcw className="w-3.5 h-3.5" /> {t('history.rescan')}
                  </button>
                )}
                {s.status === 'completed' && (
                  <button onClick={() => loadReport(s.scan_id)} className="btn-secondary">
                    {t('history.viewReport')}
                  </button>
                )}
              </div>
            )
          })}
        </div>
      )}
      {scans.length > 0 && (
        <div className="flex justify-end">
          <Pager page={page} total={total} onPage={setPage} pageSize={PAGE_SIZE} />
        </div>
      )}
    </div>
  )
}
