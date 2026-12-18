import { ReactNode, useState } from 'react'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import { ChevronRight } from 'lucide-react'

export interface SectionBadge { text: string; tone?: 'red' | 'neutral' }

const KEY = 'sauron.dashboard.sections'

function readOpen(id: string, fallback: boolean): boolean {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) || '{}')
    return typeof saved[id] === 'boolean' ? saved[id] : fallback
  } catch { return fallback }
}

function saveOpen(id: string, open: boolean) {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) || '{}')
    localStorage.setItem(KEY, JSON.stringify({ ...saved, [id]: open }))
  } catch { /* storage unavailable: the section just forgets its state */ }
}

/** A dashboard section the user can fold away. Its state is remembered per browser,
 *  and the id doubles as the anchor target of the section bar (`dash-<id>`). */
export default function DashSection({ id, title, badges = [], defaultOpen = true, children }: {
  id: string
  title: string
  badges?: SectionBadge[]
  defaultOpen?: boolean
  children: ReactNode
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(() => readOpen(id, defaultOpen))
  const toggle = () => { setOpen((o) => { saveOpen(id, !o); return !o }) }

  return (
    <section id={`dash-${id}`} className="scroll-mt-32 space-y-4">
      <button
        type="button"
        onClick={toggle}
        aria-expanded={open}
        title={open ? t('dashboard.section.collapse') : t('dashboard.section.expand')}
        className="flex items-center gap-2 w-full text-left py-1 text-dark-100 hover:text-cyber-700 transition-colors"
      >
        <ChevronRight className={clsx('w-4 h-4 transition-transform duration-150', open && 'rotate-90')} />
        <span className="text-[15px] font-semibold tracking-tight">{title}</span>
        {badges.map((b) => (
          <span
            key={b.text}
            className={clsx(
              'text-[10px] px-1.5 py-0.5 rounded-full font-semibold border',
              b.tone === 'red' ? 'bg-red-50 text-red-700 border-red-200' : 'bg-dark-900 text-dark-400 border-dark-700',
            )}
          >
            {b.text}
          </span>
        ))}
      </button>
      {open && <div className="space-y-4">{children}</div>}
    </section>
  )
}
