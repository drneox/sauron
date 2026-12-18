import { useState } from 'react'
import axios from 'axios'
import { useTranslation } from 'react-i18next'
import { Eye, EyeOff } from 'lucide-react'

interface Line { line: string; host?: string | null; secret: string | null }
interface Rec { source: string | null; name: string; date: string | null; lines: Line[] }
interface Result {
  status: 'ok' | 'not_configured' | 'error'
  found?: number
  records?: Rec[]
  inventory?: { host: string; kind: 'subdomain' | 'external' }[]
  error?: string
}

/** One leaked email: the credentials stay hidden until someone asks. The lookup
 *  runs against IntelX on demand and the answer lives only in this component. */
export default function IntelxReveal({ email }: { email: string }) {
  const { t } = useTranslation()
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState<Result | null>(null)

  const reveal = async () => {
    setLoading(true)
    try {
      const { data } = await axios.get<Result>('/api/intelx/query', { params: { term: email } })
      setResult(data)
    } catch (err) {
      setResult({ status: 'error', error: axios.isAxiosError(err) ? err.response?.data?.detail || err.message : String(err) })
    }
    setLoading(false)
  }

  const records = result?.records ?? []
  const anyLine = records.some((r) => r.lines.length > 0)

  return (
    <div className="min-w-0" onClick={(e) => e.stopPropagation()}>
      <div className="flex items-center gap-2">
        {result ? (
          <button onClick={() => setResult(null)} className="btn-secondary !py-0.5 !px-2 !text-[10px]">
            <EyeOff className="w-3 h-3" /> {t('report.breach.intelxHide')}
          </button>
        ) : (
          <button onClick={reveal} disabled={loading} className="btn-secondary !py-0.5 !px-2 !text-[10px] disabled:opacity-50 disabled:cursor-wait">
            <Eye className="w-3 h-3" /> {loading ? t('common.loading') : t('report.breach.intelxView')}
          </button>
        )}
      </div>
      {result?.status === 'not_configured' && (
        <p className="text-[11px] text-amber-600 mt-1">{t('report.breach.intelxNotConfigured')}</p>
      )}
      {result?.status === 'error' && (
        <p className="text-[11px] text-red-600 mt-1">{t('report.breach.intelxLookupError', { msg: result.error })}</p>
      )}
      {result?.status === 'ok' && (
        <div className="mt-1.5 space-y-1.5">
          {records.length === 0 && <p className="text-[11px] text-emerald-600">{t('report.breach.intelxNoRecords')}</p>}
          {records.length > 0 && !anyLine && <p className="text-[11px] text-amber-600">{t('report.breach.intelxNoContent')}</p>}
          {records.map((r, i) => (
            <div key={i} className="border border-dark-800 rounded px-2 py-1.5 bg-white/70">
              <div className="flex flex-wrap items-center gap-2 text-[10px] text-dark-500">
                {r.source && <span className="font-mono bg-dark-800 border border-dark-700 text-dark-400 px-1.5 py-0.5 rounded">{r.source}</span>}
                {r.date && <span>{r.date}</span>}
                <span className="font-mono truncate">{r.name}</span>
              </div>
              {r.lines.map((l, j) => (
                <div key={j} className="font-mono text-[11px] break-all mt-0.5">
                  {l.secret != null ? (
                    <>{l.host && <><span className="text-dark-400">{l.host}</span><span className="text-dark-500"> </span></>}
                      <span className="text-dark-300">{email}</span>
                      <span className="text-dark-500">:</span>
                      <span className="text-red-700 font-semibold">{l.secret}</span></>
                  ) : (
                    <span className="text-dark-300">{l.line}</span>
                  )}
                </div>
              ))}
            </div>
          ))}
          {(result.inventory?.length ?? 0) > 0 && (
            <p className="text-[11px] text-amber-700">
              {t('report.breach.intelxInventory', { hosts: result.inventory!.map((h) => h.host).join(', ') })}
            </p>
          )}
          <p className="text-[10px] text-dark-600">{t('report.breach.intelxDisclaimer')}</p>
        </div>
      )}
    </div>
  )
}
