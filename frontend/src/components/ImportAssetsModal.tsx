import { useRef, useState } from 'react'
import axios from 'axios'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import { Download, FileUp, X } from 'lucide-react'

interface ImportRow { line: number; kind: 'domain' | 'subdomain' | 'ip' | 'path' | null; value: string; status: 'new' | 'exists' | 'error'; error: string | null }
interface ImportResult {
  applied: boolean
  rows: ImportRow[]
  summary: { new: number; exists: number; error: number; domains: number; subdomains: number; ips: number; paths: number }
}

interface Props {
  companyId: number
  companyName: string
  onClose: () => void
  onImported: (added: number) => void
}

const TEMPLATE = 'tipo,valor\ndominio,ejemplo.com\nsubdominio,app.ejemplo.com\nip,93.184.216.34\nruta,app.ejemplo.com/admin\n'

/** The server's error text, whether `detail` is a string or a validation list. */
export const detailText = (err: unknown, fallback: string): string => {
  if (!axios.isAxiosError(err)) return fallback
  const d = err.response?.data?.detail
  if (typeof d === 'string') return d
  if (Array.isArray(d)) return d.map((x) => x?.msg ?? '').filter(Boolean).join('; ') || fallback
  return err.message || fallback
}

export default function ImportAssetsModal({ companyId, companyName, onClose, onImported }: Props) {
  const { t } = useTranslation()
  const fileRef = useRef<HTMLInputElement>(null)
  const [csv, setCsv] = useState('')
  const [fileName, setFileName] = useState('')
  const [result, setResult] = useState<ImportResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const call = async (text: string, apply: boolean) => {
    setBusy(true)
    setError('')
    try {
      const { data } = await axios.post<ImportResult>(`/api/companies/${companyId}/assets/import`, { csv: text, apply })
      setResult(data)
      if (apply) onImported(data.summary.new)
    } catch (err) {
      setResult(null)
      setError(detailText(err, t('companies.importAssets.failed')))
    } finally {
      setBusy(false)
    }
  }

  const onFile = async (file: File | undefined) => {
    if (!file) return
    setFileName(file.name)
    const text = await file.text()
    setCsv(text)
    await call(text, false)
  }

  const downloadTemplate = () => {
    const url = URL.createObjectURL(new Blob([TEMPLATE], { type: 'text/csv' }))
    const a = document.createElement('a')
    a.href = url
    a.download = 'sauron-assets-template.csv'
    a.click()
    URL.revokeObjectURL(url)
  }

  const s = result?.summary
  const statusLabel = (r: ImportRow) =>
    r.status === 'new' ? t('companies.importAssets.statusNew')
      : r.status === 'exists' ? t('companies.importAssets.statusExists')
        : t(`companies.importAssets.error.${r.error ?? 'failed'}`)

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-dark-50/40 backdrop-blur-sm p-4">
      <div className="card w-full max-w-2xl shadow-lg space-y-4 max-h-[90vh] flex flex-col">
        <div className="flex items-center gap-2">
          <FileUp className="w-4 h-4 text-cyber-600" />
          <h3 className="text-base font-semibold tracking-tight text-dark-100 flex-1">
            {t('companies.importAssets.title', { name: companyName })}
          </h3>
          <button type="button" onClick={onClose} className="p-1.5 text-dark-500 hover:text-dark-200 hover:bg-dark-900 rounded-lg" title={t('common.close')}>
            <X className="w-4 h-4" />
          </button>
        </div>

        <p className="text-xs text-dark-500">{t('companies.importAssets.hint')}</p>

        <div className="flex flex-wrap items-center gap-2">
          <input ref={fileRef} type="file" accept=".csv,.txt,text/csv,text/plain" className="hidden"
                 onChange={(e) => { void onFile(e.target.files?.[0]); e.target.value = '' }} />
          <button type="button" className="btn-secondary" disabled={busy || result?.applied} onClick={() => fileRef.current?.click()}>
            <FileUp className="w-3.5 h-3.5" />
            {fileName || t('companies.importAssets.choose')}
          </button>
          <button type="button" className="btn-secondary" onClick={downloadTemplate}>
            <Download className="w-3.5 h-3.5" />
            {t('companies.importAssets.template')}
          </button>
          <span className="text-[11px] text-dark-500">{t('companies.importAssets.noScan')}</span>
        </div>

        {error && <p className="text-red-600 text-xs bg-red-50 border border-red-200 rounded-lg px-3 py-2">{error}</p>}

        {result && s && (
          <>
            <div className="flex flex-wrap gap-2 text-xs">
              <span className="chip bg-emerald-50 text-emerald-700 border-emerald-200">
                {result.applied
                  ? t('companies.importAssets.added', { count: s.new })
                  : t('companies.importAssets.toAdd', { count: s.new })}
                {s.new > 0 && ` (${(['domains', 'subdomains', 'ips', 'paths'] as const)
                  .filter((k) => s[k] > 0)
                  .map((k) => `${s[k]} ${t(`companies.importAssets.kinds.${k === 'domains' ? 'domain' : k === 'subdomains' ? 'subdomain' : k === 'ips' ? 'ip' : 'path'}`).toLowerCase()}`)
                  .join(', ')})`}
              </span>
              {s.exists > 0 && <span className="chip bg-dark-900 text-dark-300 border-dark-700">{t('companies.importAssets.existing', { count: s.exists })}</span>}
              {s.error > 0 && <span className="chip bg-red-50 text-red-700 border-red-200">{t('companies.importAssets.errors', { count: s.error })}</span>}
            </div>
            <div className="overflow-auto border border-dark-800 rounded-lg min-h-0">
              <table className="w-full text-xs">
                <thead className="sticky top-0 bg-dark-950 text-dark-500 text-left">
                  <tr>
                    <th className="px-3 py-1.5 font-medium w-14">{t('companies.importAssets.line')}</th>
                    <th className="px-3 py-1.5 font-medium w-20">{t('companies.importAssets.kind')}</th>
                    <th className="px-3 py-1.5 font-medium">{t('companies.importAssets.value')}</th>
                    <th className="px-3 py-1.5 font-medium">{t('companies.importAssets.status')}</th>
                  </tr>
                </thead>
                <tbody>
                  {result.rows.map((r) => (
                    <tr key={r.line} className="border-t border-dark-800">
                      <td className="px-3 py-1 text-dark-500">{r.line}</td>
                      <td className="px-3 py-1 text-dark-400">{r.kind ? t(`companies.importAssets.kinds.${r.kind}`) : '—'}</td>
                      <td className="px-3 py-1 font-mono text-dark-200 break-all">{r.value || '—'}</td>
                      <td className={clsx('px-3 py-1', r.status === 'new' && 'text-emerald-700', r.status === 'error' && 'text-red-600', r.status === 'exists' && 'text-dark-500')}>
                        {statusLabel(r)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} disabled={busy} className="btn-secondary">
            {result?.applied ? t('common.close') : t('common.cancel')}
          </button>
          {!result?.applied && (
            <button
              type="button"
              onClick={() => void call(csv, true)}
              disabled={busy || !s || s.new === 0}
              className="text-xs px-4 py-1.5 bg-cyber-600 hover:bg-cyber-700 disabled:opacity-50 text-white font-semibold rounded-lg transition-colors duration-150"
            >
              {busy ? t('companies.adding') : t('companies.importAssets.confirm', { count: s?.new ?? 0 })}
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
