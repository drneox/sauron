import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import axios from 'axios'
import clsx from 'clsx'
import { useTranslation } from 'react-i18next'
import { ArrowRight, ChevronDown, ChevronRight, Crosshair, Download, ExternalLink, Sparkles } from 'lucide-react'
import { downloadFromApi, RiskBadge } from './ui'

type Risk = 'critical' | 'high' | 'medium' | 'low' | 'info'

interface Technique {
  id: string
  name: string
  primary: string
  tactics: string[]
  url: string
  count: number
  hosts: number
  max_risk: Risk
  samples: { host: string; risk: Risk; text: string; finding_id: number | null }[]
}

interface Evidence { signal_id: string; finding_id?: number | null; host: string; risk: Risk; module: string; text: string; cve?: string; detail?: string[] }

interface Step {
  tactic: string
  techniques: string[]
  required: boolean
  derived: boolean
  evidence: Evidence[]
  evidence_total: number
}

interface Chain {
  id: string
  kind: string
  host: string
  hosts: string[]
  score: number
  level: 'critical' | 'high' | 'medium' | 'low'
  factors: string[]
  steps: Step[]
  break_at: { step: number; tactic: string; techniques: string[]; findings: number } | null
  review?: Review
}

type Verdict = 'plausible' | 'weak' | 'unlikely'

/** AI suggestion about a chain's viability. Never changes the score. */
interface Review {
  verdict: Verdict
  reason: string
  missing: string[]
  next_step: string
  model?: string
  at?: string
  stale: boolean
}

interface AttackResponse {
  company_name: string
  host: string | null
  attack_version: string
  findings: number
  mapped: number
  unmapped: number
  matrix: Technique[]
  chains: Chain[]
  chains_total: number
  ai_review?: boolean
  levels: Record<string, number>
  kinds: Record<string, number>
  catalog: {
    version: string
    checked: string
    tactics: { id: string; shortname: string }[]
    techniques: { id: string; name: string }[]
  }
}

const CELL_STYLE: Record<Risk, string> = {
  critical: 'bg-red-50 border-red-300 text-red-800',
  high: 'bg-orange-50 border-orange-300 text-orange-800',
  medium: 'bg-amber-50 border-amber-300 text-amber-800',
  low: 'bg-emerald-50 border-emerald-300 text-emerald-800',
  info: 'bg-sky-50 border-sky-200 text-sky-800',
}

const INITIAL_CHAINS = 8

const VERDICT_STYLE: Record<Verdict, string> = {
  plausible: 'bg-rose-50 text-rose-700 border-rose-200',
  weak: 'bg-amber-50 text-amber-700 border-amber-200',
  unlikely: 'bg-dark-900/60 text-dark-400 border-dark-700',
}

function useAttack(companyId: number, host?: string) {
  const [data, setData] = useState<AttackResponse | null>(null)
  const [error, setError] = useState(false)
  const [version, setVersion] = useState(0)
  useEffect(() => { setData(null) }, [companyId, host])     // another scope: start clean
  useEffect(() => {
    let cancelled = false
    setError(false)
    axios.get<AttackResponse>(`/api/companies/${companyId}/attack`, { params: host ? { host } : undefined })
      .then(({ data }) => { if (!cancelled) setData(data) })
      .catch(() => { if (!cancelled) setError(true) })
    return () => { cancelled = true }
  }, [companyId, host, version])      // a version bump reloads in place: open cards stay open
  const reload = () => setVersion((v) => v + 1)
  return { data, error, reload }
}

function TechniqueChip({ id, names }: { id: string; names: Map<string, string> }) {
  return (
    <a
      href={`https://attack.mitre.org/techniques/${id.replace('.', '/')}/`}
      target="_blank"
      rel="noreferrer"
      title={names.get(id) ?? id}
      className="font-mono text-[10px] px-1.5 py-0.5 rounded border border-dark-700 bg-white text-dark-200 hover:border-cyber-500"
    >
      {id}
    </a>
  )
}

const EVIDENCE_PREVIEW = 6    // findings shown per step before "show more"
const SAMPLES_PREVIEW = 5     // findings shown per technique before "show more"

/** Opens the finding behind a technique or a chain step in Remediation, already expanded. */
function FindingLink({ companyId, id }: { companyId: number; id?: number | null }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  if (!id) return null
  return (
    <button
      type="button"
      onClick={(e) => { e.stopPropagation(); navigate(`/companies/${companyId}/remediations?finding=${id}`) }}
      className="shrink-0 text-[11px] text-cyber-700 hover:underline whitespace-nowrap"
      title={t('attack.viewDetailTitle')}
    >
      {t('attack.viewDetail')} →
    </button>
  )
}

function ShowMore({ hidden, expanded, onToggle }: { hidden: number; expanded: boolean; onToggle: () => void }) {
  const { t } = useTranslation()
  return (
    <button type="button" onClick={onToggle} className="text-[11px] text-cyber-700 hover:underline">
      {expanded ? t('attack.showLess') : t('attack.showMore', { count: hidden })}
    </button>
  )
}

/** Findings the server did not send (more than its cap): send the user to Remediation. */
function BeyondCap({ count, companyId, host }: { count: number; companyId: number; host?: string }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  if (count <= 0) return null
  return (
    <li className="text-[11px] text-dark-500">
      {t('attack.moreEvidence', { count })}{' '}
      <button
        type="button"
        onClick={() => navigate(`/companies/${companyId}/remediations${host ? `?host=${encodeURIComponent(host)}` : ''}`)}
        className="text-cyber-700 hover:underline"
      >
        {t('attack.openRemediation')}
      </button>
    </li>
  )
}

function ReviewPanel({ review }: { review: Review }) {
  const { t } = useTranslation()
  return (
    <div className={clsx('rounded-md border px-2.5 py-2 space-y-1.5 text-xs', VERDICT_STYLE[review.verdict])}>
      <div className="flex flex-wrap items-center gap-1.5 font-semibold">
        <Sparkles className="w-3.5 h-3.5" />
        {t('attack.review.panelTitle')}: {t(`attack.review.verdict.${review.verdict}`)}
        {review.stale && <span className="font-normal opacity-80">· {t('attack.review.staleHint')}</span>}
      </div>
      {review.reason && <p className="text-dark-200">{review.reason}</p>}
      {review.missing.length > 0 && (
        <div className="text-dark-300">
          <span className="font-semibold">{t('attack.review.missing')}</span>
          <ul className="list-disc ml-5">{review.missing.map((m, i) => <li key={i}>{m}</li>)}</ul>
        </div>
      )}
      {review.next_step && (
        <p className="text-dark-300"><span className="font-semibold">{t('attack.review.nextStep')}:</span> {review.next_step}</p>
      )}
      <p className="text-[10px] text-dark-500">{t('attack.review.disclaimer')}</p>
    </div>
  )
}

function ChainCard({ chain, names, companyId }: { chain: Chain; names: Map<string, string>; companyId: number }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [expandedSteps, setExpandedSteps] = useState<Set<number>>(new Set())
  const toggleStep = (i: number) => setExpandedSteps((prev) => {
    const next = new Set(prev)
    if (next.has(i)) next.delete(i); else next.add(i)
    return next
  })
  const stepLabel = (i: number) => t(`attack.tactic.${chain.steps[i].tactic}`)
  return (
    <div className="rounded-lg border border-dark-800 bg-dark-900/40">
      <button onClick={() => setOpen((o) => !o)} className="w-full flex items-start gap-2 px-3 py-2.5 text-left">
        {open ? <ChevronDown className="w-4 h-4 mt-0.5 text-dark-500 shrink-0" /> : <ChevronRight className="w-4 h-4 mt-0.5 text-dark-500 shrink-0" />}
        <div className="flex-1 min-w-0 space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <RiskBadge risk={chain.level} />
            <span className="text-sm font-semibold text-dark-100">{t(`attack.chain.${chain.kind}.title`)}</span>
            <span className="text-xs font-mono text-dark-400 break-all">{chain.host}</span>
            {chain.review && (
              <span className={clsx(
                'inline-flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded-full border',
                VERDICT_STYLE[chain.review.verdict],
                chain.review.stale && 'border-dashed opacity-70',
              )} title={t('attack.review.chipHint')}>
                <Sparkles className="w-3 h-3" />
                {t(`attack.review.verdict.${chain.review.verdict}`)}
                {chain.review.stale && <span>· {t('attack.review.stale')}</span>}
              </span>
            )}
            <span className="text-[10px] text-dark-500 ml-auto">{t('attack.score', { score: chain.score })}</span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {chain.steps.map((s, i) => (
              <span key={i} className="inline-flex items-center gap-1.5">
                {i > 0 && <ArrowRight className="w-3 h-3 text-dark-500" />}
                <span className={clsx(
                  'inline-flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded border',
                  s.derived ? 'border-dashed border-dark-700 text-dark-500' : 'border-dark-700 bg-white text-dark-200',
                  !s.required && !s.derived && 'opacity-70',
                )}>
                  {stepLabel(i)}
                  <span className="font-mono">{s.techniques.join(' · ')}</span>
                </span>
              </span>
            ))}
          </div>
          {chain.factors.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {chain.factors.map((f) => (
                <span key={f} className={clsx(
                  'text-[10px] px-1.5 py-0.5 rounded-full border',
                  f.startsWith('unverified_') ? 'bg-amber-50 text-amber-700 border-amber-200' : 'bg-red-50 text-red-700 border-red-200',
                )}>
                  {t(`attack.factor.${f}`)}
                </span>
              ))}
            </div>
          )}
        </div>
      </button>

      {open && (
        <div className="px-3 pb-3 pt-1 space-y-3 border-t border-dark-800">
          <p className="text-xs text-dark-300">
            {t(chain.factors.some((f) => f.startsWith('unverified_')) ? `attack.chain.${chain.kind}.descUnverified` : `attack.chain.${chain.kind}.desc`)}
          </p>
          {chain.review && <ReviewPanel review={chain.review} />}
          <ol className="space-y-2.5">
            {chain.steps.map((s, i) => (
              <li key={i} className="text-xs">
                <div className="flex flex-wrap items-center gap-1.5 mb-1">
                  <span className="font-semibold text-dark-100">{i + 1}. {stepLabel(i)}</span>
                  {s.techniques.map((id) => (
                    <span key={id} className="inline-flex items-center gap-1">
                      <TechniqueChip id={id} names={names} />
                      <span className="text-dark-400">{names.get(id)}</span>
                    </span>
                  ))}
                  {!s.required && !s.derived && <span className="text-[10px] text-dark-500">{t('attack.optional')}</span>}
                </div>
                {s.derived ? (
                  <p className="text-dark-500 italic">{t('attack.derived')}</p>
                ) : (
                  <ul className="space-y-1 ml-4">
                    {(expandedSteps.has(i) ? s.evidence : s.evidence.slice(0, EVIDENCE_PREVIEW)).map((e) => (
                      <li key={e.signal_id} className="flex items-start gap-2">
                        <RiskBadge risk={e.risk} />
                        <span className="flex-1 break-all text-dark-200">
                          {e.host !== chain.host && <span className="font-mono text-dark-500">{e.host} · </span>}
                          {e.text}
                          {e.detail && e.detail.length > 0 && (
                            <span className="mt-0.5 block space-y-0.5 rounded bg-dark-900/60 border border-dark-800 px-2 py-1 font-mono text-[11px] text-dark-300">
                              {e.detail.map((line, n) => <span key={n} className="block">{line}</span>)}
                            </span>
                          )}
                        </span>
                        <FindingLink companyId={companyId} id={e.finding_id} />
                      </li>
                    ))}
                    {s.evidence.length > EVIDENCE_PREVIEW && (
                      <li>
                        <ShowMore hidden={s.evidence.length - EVIDENCE_PREVIEW} expanded={expandedSteps.has(i)} onToggle={() => toggleStep(i)} />
                      </li>
                    )}
                    {(expandedSteps.has(i) || s.evidence.length <= EVIDENCE_PREVIEW) && (
                      <BeyondCap count={s.evidence_total - s.evidence.length} companyId={companyId} host={chain.host} />
                    )}
                  </ul>
                )}
              </li>
            ))}
          </ol>
          {chain.break_at && (
            <p className="text-xs rounded-md bg-emerald-50 border border-emerald-200 text-emerald-800 px-2.5 py-1.5">
              {t('attack.breakAt', {
                count: chain.break_at.findings,
                step: t(`attack.tactic.${chain.break_at.tactic}`),
                techniques: chain.break_at.techniques.join(', '),
              })}
            </p>
          )}
        </div>
      )}
    </div>
  )
}

function Matrix({ data, techniques, companyId, host }: { data: AttackResponse; techniques: Map<string, Technique>; companyId: number; host?: string }) {
  const { t } = useTranslation()
  const [selected, setSelected] = useState<string | null>(null)
  const [samplesExpanded, setSamplesExpanded] = useState(false)
  useEffect(() => { setSamplesExpanded(false) }, [selected])
  const columns = data.catalog.tactics
    .map((tc) => ({ ...tc, items: data.matrix.filter((m) => m.primary === tc.shortname) }))
    .filter((c) => c.items.length > 0)
  const current = selected ? techniques.get(selected) : null

  if (columns.length === 0) {
    return <p className="text-xs text-dark-500 italic">{t('attack.noTechniques')}</p>
  }
  return (
    <div className="space-y-3">
      <div className="overflow-x-auto">
        <div className="grid gap-2 min-w-max" style={{ gridTemplateColumns: `repeat(${columns.length}, minmax(168px, 1fr))` }}>
          {columns.map((col) => (
            <div key={col.id} className="space-y-1.5">
              <div className="rounded-md bg-dark-900/60 border border-dark-800 px-2 py-1.5">
                <div className="text-[11px] font-semibold text-dark-100">{t(`attack.tactic.${col.shortname}`)}</div>
                <div className="text-[9px] font-mono text-dark-500">{col.id}</div>
              </div>
              {col.items.map((tech) => (
                <button
                  key={tech.id}
                  onClick={() => setSelected(selected === tech.id ? null : tech.id)}
                  className={clsx(
                    'w-full text-left rounded-md border px-2 py-1.5 transition-shadow',
                    CELL_STYLE[tech.max_risk],
                    selected === tech.id && 'ring-2 ring-cyber-500',
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[10px] font-semibold">{tech.id}</span>
                    <span className="text-[10px] font-mono font-semibold">{tech.count}</span>
                  </div>
                  <div className="text-[10px] leading-tight mt-0.5">{tech.name.split(': ').pop()}</div>
                </button>
              ))}
            </div>
          ))}
        </div>
      </div>

      {current && (
        <div className="rounded-lg border border-dark-800 bg-dark-900/40 px-3 py-2.5 space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs font-semibold text-dark-100">{current.id}</span>
            <span className="text-xs text-dark-200">{current.name}</span>
            <span className="text-[10px] text-dark-500">{t('attack.techniqueStats', { count: current.count, hosts: current.hosts })}</span>
            <a href={current.url} target="_blank" rel="noreferrer"
               className="ml-auto inline-flex items-center gap-1 text-[11px] text-cyber-600 hover:underline">
              MITRE <ExternalLink className="w-3 h-3" />
            </a>
          </div>
          <ul className="space-y-1">
            {(samplesExpanded ? current.samples : current.samples.slice(0, SAMPLES_PREVIEW)).map((s, i) => (
              <li key={i} className="flex items-start gap-2 text-xs">
                <RiskBadge risk={s.risk} />
                <span className="flex-1 break-all text-dark-200">
                  <span className="font-mono text-dark-500">{s.host} · </span>{s.text}
                </span>
                <FindingLink companyId={companyId} id={s.finding_id} />
              </li>
            ))}
            {current.samples.length > SAMPLES_PREVIEW && (
              <li>
                <ShowMore hidden={current.samples.length - SAMPLES_PREVIEW} expanded={samplesExpanded} onToggle={() => setSamplesExpanded((v) => !v)} />
              </li>
            )}
            {(samplesExpanded || current.samples.length <= SAMPLES_PREVIEW) && (
              <BeyondCap count={current.count - current.samples.length} companyId={companyId} host={host} />
            )}
          </ul>
        </div>
      )}
    </div>
  )
}

export function AttackBody({ companyId, host, canReview = false }: { companyId: number; host?: string; canReview?: boolean }) {
  const { t } = useTranslation()
  const { data, error, reload } = useAttack(companyId, host)
  const [showAll, setShowAll] = useState(false)
  const [reviewing, setReviewing] = useState(false)
  const [reviewMsg, setReviewMsg] = useState<string | null>(null)

  const runReview = async () => {
    setReviewing(true)
    setReviewMsg(null)
    try {
      const { data: out } = await axios.post<{ requested: number; reviewed: number; remaining: number }>(
        `/api/companies/${companyId}/attack/review`, null, { params: host ? { host } : undefined })
      setReviewMsg(out.requested === 0
        ? t('attack.review.upToDate')
        : out.reviewed === 0
          ? t('attack.review.failed')
          : t('attack.review.done', { count: out.reviewed, remaining: out.remaining }))
      reload()
    } catch (e) {
      setReviewMsg(axios.isAxiosError(e) && e.response?.status === 409 ? t('attack.review.noKey') : t('attack.review.failed'))
    } finally {
      setReviewing(false)
    }
  }
  const techniques = useMemo(() => new Map((data?.matrix ?? []).map((m) => [m.id, m])), [data])
  const names = useMemo(
    () => new Map((data?.catalog.techniques ?? []).map((m) => [m.id, m.name.split(': ').pop() ?? m.name])),
    [data],
  )

  if (error) return <p className="text-sm text-red-600">{t('attack.loadError')}</p>
  if (!data) return <p className="text-sm text-dark-500 animate-pulse">{t('common.loading')}</p>

  const shown = showAll ? data.chains : data.chains.slice(0, INITIAL_CHAINS)
  const navigatorUrl = `/api/companies/${companyId}/attack/navigator${host ? `?host=${encodeURIComponent(host)}` : ''}`

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <p className="text-xs text-dark-400 flex-1 min-w-[240px]">
          {t('attack.coverage', { mapped: data.mapped, total: data.findings, version: data.catalog.version })}
        </p>
        {data.matrix.length > 0 && (
          <button
            onClick={() => downloadFromApi(navigatorUrl, `sauron_attack_${(host ?? data.company_name).replace(/[^A-Za-z0-9._-]+/g, '_')}.json`)}
            className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border border-dark-700 bg-white text-dark-200 hover:border-cyber-500"
            title={t('attack.navigatorHint')}
          >
            <Download className="w-3.5 h-3.5" />
            {t('attack.navigator')}
          </button>
        )}
      </div>

      <p className="text-[11px] text-dark-500 rounded-md bg-amber-50/60 border border-amber-200 px-2.5 py-1.5">
        {t('attack.disclaimer')}
      </p>

      <section className="space-y-2">
        <h4 className="text-xs font-semibold uppercase tracking-wide text-dark-400">{t('attack.matrixTitle')}</h4>
        <Matrix data={data} techniques={techniques} companyId={companyId} host={host} />
        <p className="text-[10px] text-dark-500">{t('attack.outsideInNote')}</p>
      </section>

      <section className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <h4 className="text-xs font-semibold uppercase tracking-wide text-dark-400">
            {t('attack.chainsTitle', { count: data.chains_total })}
          </h4>
          {(['critical', 'high', 'medium', 'low'] as const).map((lv) => (
            (data.levels[lv] ?? 0) > 0 && (
              <span key={lv} className="inline-flex items-center gap-1 text-[10px]">
                <RiskBadge risk={lv} />
                <span className="font-mono font-semibold text-dark-200">{data.levels[lv]}</span>
              </span>
            )
          ))}
          {canReview && data.ai_review && data.chains.length > 0 && (
            <button
              onClick={runReview}
              disabled={reviewing}
              title={t('attack.review.buttonHint')}
              className="ml-auto inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border border-dark-700 bg-white text-dark-200 hover:border-cyber-500 disabled:opacity-60"
            >
              <Sparkles className={clsx('w-3.5 h-3.5', reviewing && 'animate-pulse')} />
              {reviewing ? t('attack.review.running') : t('attack.review.button')}
            </button>
          )}
        </div>
        {reviewMsg && <p className="text-[11px] text-dark-400">{reviewMsg}</p>}
        {data.chains.length === 0 ? (
          <p className="text-xs text-dark-500 italic">{t('attack.noChains')}</p>
        ) : (
          <div className="space-y-2">
            {shown.map((c) => <ChainCard key={c.id} chain={c} names={names} companyId={companyId} />)}
            {data.chains.length > INITIAL_CHAINS && (
              <button onClick={() => setShowAll((s) => !s)} className="text-xs text-cyber-600 hover:underline">
                {showAll ? t('attack.showLess') : t('attack.showAll', { count: data.chains.length })}
              </button>
            )}
            {data.chains_total > data.chains.length && (
              <p className="text-[11px] text-dark-500">{t('attack.truncated', { shown: data.chains.length, total: data.chains_total })}</p>
            )}
          </div>
        )}
      </section>
    </div>
  )
}

// Collapsible section for the company dashboard (same shape as Compliance).
export default function AttackSection({ companyId, canReview = false }: { companyId: number; canReview?: boolean }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  return (
    <div className="card space-y-3">
      <button onClick={() => setOpen((o) => !o)} className="w-full flex items-center gap-2 text-left">
        {open ? <ChevronDown className="w-4 h-4 text-dark-500" /> : <ChevronRight className="w-4 h-4 text-dark-500" />}
        <Crosshair className="w-4 h-4 text-cyber-600" />
        <h3 className="text-[15px] font-semibold tracking-tight text-dark-100 flex-1">{t('attack.title')}</h3>
        <span className="text-[10px] text-dark-500">ATT&amp;CK</span>
      </button>
      {open && <AttackBody companyId={companyId} canReview={canReview} />}
    </div>
  )
}
