import { useEffect, useRef, useState } from 'react'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import { Check, ChevronDown } from 'lucide-react'

export interface Option { value: string; label: string }

/** A dropdown of checkboxes with a search box. An empty selection means "all". */
export default function MultiSelect({ label, allLabel, options, value, onChange, searchable = true }: {
  label: string
  allLabel: string
  options: Option[]
  value: string[]
  onChange: (next: string[]) => void
  searchable?: boolean
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const box = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const close = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false) }
    document.addEventListener('mousedown', close)
    return () => document.removeEventListener('mousedown', close)
  }, [open])

  const q = query.trim().toLowerCase()
  const shown = q ? options.filter((o) => o.label.toLowerCase().includes(q)) : options
  const toggle = (v: string) => onChange(value.includes(v) ? value.filter((x) => x !== v) : [...value, v])
  const summary = value.length === 0
    ? allLabel
    : value.length === 1
      ? options.find((o) => o.value === value[0])?.label ?? value[0]
      : t('vulnAlerts.co.selected', { count: value.length })

  return (
    <div className="relative" ref={box}>
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open}
              className="flex items-center gap-2 border border-dark-700 rounded-lg bg-white px-3 py-1.5 text-xs hover:border-dark-500">
        <span className="text-dark-500">{label}:</span>
        <span className={clsx('max-w-[160px] truncate', value.length ? 'text-dark-100 font-semibold' : 'text-dark-300')}>{summary}</span>
        <ChevronDown className="w-3 h-3 text-dark-500" />
      </button>
      {open && (
        <div className="absolute z-20 mt-1 w-72 rounded-lg border border-dark-700 bg-white shadow-lg p-2">
          {searchable && (
            <input autoFocus value={query} onChange={(e) => setQuery(e.target.value)}
                   placeholder={t('vulnAlerts.co.search')} aria-label={t('vulnAlerts.co.search')}
                   className="w-full mb-1.5 border border-dark-700 rounded px-2 py-1 text-xs focus:outline-none focus:border-cyber-500" />
          )}
          <ul className="max-h-60 overflow-auto">
            {shown.map((o) => {
              const on = value.includes(o.value)
              return (
                <li key={o.value}>
                  <button type="button" onClick={() => toggle(o.value)}
                          className="w-full flex items-start gap-2 px-1.5 py-1 text-left text-xs rounded hover:bg-dark-900/60">
                    <span className={clsx('mt-0.5 w-3.5 h-3.5 shrink-0 rounded border flex items-center justify-center',
                      on ? 'bg-cyber-600 border-cyber-600 text-white' : 'border-dark-600')}>
                      {on && <Check className="w-2.5 h-2.5" />}
                    </span>
                    <span className="break-words">{o.label}</span>
                  </button>
                </li>
              )
            })}
            {shown.length === 0 && <li className="px-1.5 py-1 text-xs text-dark-500">—</li>}
          </ul>
          {value.length > 0 && (
            <button type="button" onClick={() => onChange([])} className="mt-1.5 text-xs text-cyber-700 hover:underline">
              {t('vulnAlerts.co.clear')}
            </button>
          )}
        </div>
      )}
    </div>
  )
}
