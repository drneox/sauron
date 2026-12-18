import clsx from 'clsx'
import { useTranslation } from 'react-i18next'

export type NavTone = 'neutral' | 'red' | 'amber' | 'blue' | 'green' | 'cyber'
export interface NavItem { id: string; label: string; badge?: string; tone?: NavTone }

// Full class names, so Tailwind can see them
const TONES: Record<NavTone, string> = {
  neutral: 'bg-white text-dark-300 border-dark-700 hover:border-cyber-400 hover:text-cyber-700',
  cyber: 'bg-cyber-50 text-cyber-700 border-cyber-200 hover:border-cyber-400',
  red: 'bg-red-50 text-red-700 border-red-200 hover:border-red-400',
  amber: 'bg-amber-50 text-amber-700 border-amber-200 hover:border-amber-400',
  blue: 'bg-blue-50 text-blue-700 border-blue-200 hover:border-blue-400',
  green: 'bg-emerald-50 text-emerald-700 border-emerald-200 hover:border-emerald-400',
}

/** Pills that jump to a dashboard section (`dash-<id>`). The sections fold, so a
 *  click on a folded one lands on its header, which opens with one more click. */
export default function DashNav({ items }: { items: NavItem[] }) {
  const { t } = useTranslation()
  const go = (id: string) =>
    document.getElementById(`dash-${id}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' })

  return (
    <nav aria-label={t('dashboard.nav.label')} className="flex flex-wrap items-center gap-1.5 ml-auto">
      {items.map((item) => (
        <button
          key={item.id}
          type="button"
          onClick={() => go(item.id)}
          className={clsx(
            'text-xs px-3 py-1 rounded-full border transition-colors duration-150 inline-flex items-center gap-1.5',
            TONES[item.tone ?? 'neutral'],
          )}
        >
          {item.label}
          {item.badge && (
            <span className="text-[10px] px-1.5 rounded-full font-semibold bg-red-600 text-white">
              {item.badge}
            </span>
          )}
        </button>
      ))}
    </nav>
  )
}
