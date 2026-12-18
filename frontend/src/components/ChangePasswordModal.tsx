import { useState } from 'react'
import axios from 'axios'
import { useTranslation } from 'react-i18next'
import { KeyRound, X } from 'lucide-react'
import { LoginResponse } from '../auth'

interface Props {
  onClose: () => void
  /** The server revokes every session on a change and returns a fresh one for this tab. */
  onChanged: (session: LoginResponse) => void
}

const MIN_LENGTH = 8
const input = 'w-full bg-white border border-dark-700 rounded-lg px-3 py-2 text-sm text-dark-100 placeholder:text-dark-600 focus:outline-none focus:border-cyber-500 focus:ring-2 focus:ring-cyber-500/20 transition-colors duration-150'
const label = 'block text-[10px] font-semibold text-dark-500 uppercase tracking-wider mb-1'

export default function ChangePasswordModal({ onClose, onChanged }: Props) {
  const { t } = useTranslation()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (next.length < MIN_LENGTH) return setError(t('account.password.tooShort', { min: MIN_LENGTH }))
    if (next !== confirm) return setError(t('account.password.mismatch'))
    if (next === current) return setError(t('account.password.same'))
    setBusy(true)
    setError('')
    try {
      const { data } = await axios.post<LoginResponse>('/api/auth/change-password', {
        current_password: current,
        new_password: next,
      })
      onChanged(data)
    } catch (err) {
      const status = axios.isAxiosError(err) ? err.response?.status : undefined
      setError(status === 429
        ? t('account.password.tooMany')
        : status === 400 && axios.isAxiosError(err) && err.response?.data?.detail === 'Current password is incorrect'
          ? t('account.password.wrongCurrent')
          : (axios.isAxiosError(err) && err.response?.data?.detail) || t('account.password.failed'))
      setBusy(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-dark-50/40 backdrop-blur-sm p-4" onMouseDown={onClose}>
      <form
        onSubmit={submit}
        onMouseDown={(e) => e.stopPropagation()}
        className="card w-full max-w-sm space-y-4"
      >
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-cyber-600" />
          <h3 className="flex-1 text-[15px] font-semibold tracking-tight text-dark-100">{t('account.password.title')}</h3>
          <button type="button" onClick={onClose} className="text-dark-500 hover:text-dark-200" title={t('common.close', { defaultValue: 'Close' })}>
            <X className="w-4 h-4" />
          </button>
        </div>

        <label className="block">
          <span className={label}>{t('account.password.current')}</span>
          <input type="password" autoComplete="current-password" autoFocus value={current}
            onChange={(e) => setCurrent(e.target.value)} className={input} />
        </label>
        <label className="block">
          <span className={label}>{t('account.password.new')}</span>
          <input type="password" autoComplete="new-password" value={next}
            onChange={(e) => setNext(e.target.value)} className={input} />
          <span className="block mt-1 text-[11px] text-dark-500">{t('account.password.hint', { min: MIN_LENGTH })}</span>
        </label>
        <label className="block">
          <span className={label}>{t('account.password.confirm')}</span>
          <input type="password" autoComplete="new-password" value={confirm}
            onChange={(e) => setConfirm(e.target.value)} className={input} />
        </label>

        {error && <div className="px-3 py-2 rounded-lg border border-red-200 bg-red-50 text-red-700 text-sm">{error}</div>}

        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} className="btn-secondary">{t('account.password.cancel')}</button>
          <button
            type="submit"
            disabled={busy || !current || !next || !confirm}
            className="text-xs px-4 py-1.5 bg-cyber-600 hover:bg-cyber-700 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold rounded-lg transition-colors duration-150"
          >
            {busy ? t('account.password.saving') : t('account.password.save')}
          </button>
        </div>
      </form>
    </div>
  )
}
