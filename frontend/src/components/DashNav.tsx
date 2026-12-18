import clsx from 'clsx'
import { useTranslation } from 'react-i18next'

export interface NavItem { id: string; label: string; badge?: string }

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
            'text-xs px-3 py-1 rounded-full border border-dark-700 bg-white text-dark-300',
            'hover:border-cyber-400 hover:text-cyber-700 transition-colors duration-150 inline-flex items-center gap-1.5',
          )}
        >
          {item.label}
          {item.badge && (
            <span className="text-[10px] px-1.5 rounded-full font-semibold bg-red-50 text-red-700 border border-red-200">
              {item.badge}
            </span>
          )}
        </button>
      ))}
    </nav>
  )
}
