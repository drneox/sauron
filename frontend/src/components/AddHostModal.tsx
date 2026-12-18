import { useState } from 'react'
import axios from 'axios'
import { useTranslation } from 'react-i18next'
import { FileUp, Plus, X } from 'lucide-react'
import ImportAssetsModal from './ImportAssetsModal'

interface Props {
  companyId: number
  companyName: string
  onClose: () => void
  onAdded: () => void
}

const input = 'w-full bg-white border border-dark-700 rounded-lg px-3 py-2 text-sm font-mono text-dark-100 placeholder:text-dark-600 focus:outline-none focus:border-cyber-500 focus:ring-2 focus:ring-cyber-500/20 transition-colors duration-150'

/** Adds one asset to a company by hand: an IP, a domain, a subdomain or a path.
 *  The server works out which it is; nothing is scanned. */
export default function AddHostModal({ companyId, companyName, onClose, onAdded }: Props) {
  const { t } = useTranslation()
  const [value, setValue] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [done, setDone] = useState('')
  const [csvOpen, setCsvOpen] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!value.trim()) return
    setSaving(true)
    setError('')
    setDone('')
    try {
      const { data } = await axios.post(`/api/companies/${companyId}/hosts`, { value: value.trim() })
      setDone(t('companies.addHost.added', { kind: t(`companies.importAssets.kinds.${data.kind}`), value: data.value }))
      setValue('')
      onAdded()
    } catch (err) {
      const detail = axios.isAxiosError(err) ? err.response?.data?.detail : undefined
      const code = detail && typeof detail === 'object' && !Array.isArray(detail) ? detail.code : undefined
      setError(code ? t(`companies.importAssets.error.${code}`, { defaultValue: t('companies.addHost.failed') })
        : typeof detail === 'string' ? detail : t('companies.addHost.failed'))
    } finally {
      setSaving(false)
    }
  }

  if (csvOpen) {
    return (
      <ImportAssetsModal
        companyId={companyId}
        companyName={companyName}
        onClose={() => setCsvOpen(false)}
        onImported={() => onAdded()}
      />
    )
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-dark-50/40 backdrop-blur-sm p-4">
      <form onSubmit={submit} className="card w-full max-w-md shadow-lg space-y-4">
        <div className="flex items-center gap-2">
          <Plus className="w-4 h-4 text-cyber-600" />
          <h3 className="text-base font-semibold tracking-tight text-dark-100 flex-1">
            {t('companies.addHost.title', { name: companyName })}
          </h3>
          <button type="button" onClick={onClose} className="p-1.5 text-dark-500 hover:text-dark-200 hover:bg-dark-900 rounded-lg" title={t('common.close')}>
            <X className="w-4 h-4" />
          </button>
        </div>

        <p className="text-xs text-dark-500">{t('companies.addHost.hint')}</p>
        <ul className="text-[11px] text-dark-500 space-y-0.5 font-mono">
          <li>{t('companies.importAssets.kinds.ip')}: 93.184.216.34</li>
          <li>{t('companies.importAssets.kinds.domain')}: ejemplo.com</li>
          <li>{t('companies.importAssets.kinds.subdomain')}: app.ejemplo.com</li>
          <li>{t('companies.importAssets.kinds.path')}: app.ejemplo.com/admin</li>
        </ul>

        <input
          value={value}
          onChange={(e) => setValue(e.target.value)}
          autoFocus
          spellCheck={false}
          className={input}
          placeholder={t('companies.addHost.placeholder')}
        />

        {error && <p className="text-red-600 text-xs bg-red-50 border border-red-200 rounded-lg px-3 py-2">{error}</p>}
        {done && <p className="text-emerald-700 text-xs bg-emerald-50 border border-emerald-200 rounded-lg px-3 py-2">{done}</p>}
        <p className="text-[11px] text-dark-500">{t('companies.importAssets.noScan')}</p>

        <div className="flex items-center justify-between gap-2">
          <button type="button" onClick={() => setCsvOpen(true)} className="btn-secondary">
            <FileUp className="w-3.5 h-3.5" />
            {t('companies.addHost.csv')}
          </button>
          <div className="flex gap-2">
            <button type="button" onClick={onClose} disabled={saving} className="btn-secondary">{t('common.close')}</button>
            <button
              type="submit"
              disabled={saving || !value.trim()}
              className="text-xs px-4 py-1.5 bg-cyber-600 hover:bg-cyber-700 disabled:opacity-50 text-white font-semibold rounded-lg transition-colors duration-150"
            >
              {saving ? t('companies.adding') : t('companies.addHost.submit')}
            </button>
          </div>
        </div>
      </form>
    </div>
  )
}
