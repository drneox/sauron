import { useState } from 'react'
import { Link } from 'react-router-dom'
import axios from 'axios'
import { useTranslation } from 'react-i18next'
import { ScanReport } from '../types/report'
import { getToken } from '../auth'
import { RiskBadge } from './ui'
import { ClipboardCheck, Download, Plus, RotateCcw } from 'lucide-react'
import ScoreCard from './sections/ScoreCard'
import FindingsPanel from './sections/FindingsPanel'
import ScanSections from './ScanSections'
import ChangesSection from './sections/ChangesSection'
import AiSummarySection from './sections/AiSummarySection'

interface Props {
  report: ScanReport
  onNewScan: () => void
  /** Viewers cannot start scans */
  readOnly?: boolean
  /** Called with the id of the scan the "Rescan" button queued */
  onRescanStarted?: (scanId: string) => void
}

export default function ReportView({ report, onNewScan, readOnly = false, onRescanStarted }: Props) {
  const { t } = useTranslation()
  const [rescanning, setRescanning] = useState(false)
  // The same scan again: same domain or host and, for a module scan, the same modules
  const rescan = async () => {
    if (!window.confirm(t('report.rescanConfirm', { target: report.domain, kind: t(`report.rescanKind.${report.kind ?? 'full'}`, { defaultValue: '' }) }))) return
    setRescanning(true)
    try {
      const { data } = await axios.post<{ scan_id: string }>(`/api/scan/${report.scan_id}/restart`)
      onRescanStarted?.(data.scan_id)
    } catch (err) {
      alert(axios.isAxiosError(err) ? err.response?.data?.detail || err.message : t('report.rescanError'))
    } finally {
      setRescanning(false)
    }
  }
  const d = new Date(report.scanned_at)
  const dateStr = d.toLocaleString()
  const [downloading, setDownloading] = useState(false)
  const modules = report.modules ?? ({} as ScanReport['modules'])
  const findings = report.findings ?? []
  const scorecard = report.scorecard

  const handleDownloadPdf = async () => {
    setDownloading(true)
    try {
      const res = await fetch(`/api/scan/${report.scan_id}/report.pdf`, {
        headers: { Authorization: `Bearer ${getToken() ?? ''}` },
      })
      if (!res.ok) {
        let detail = `HTTP ${res.status}`
        try { const j = await res.json(); detail = j.detail || detail } catch {}
        throw new Error(detail)
      }
      const blob = await res.blob()
      const url  = URL.createObjectURL(blob)
      const a    = document.createElement('a')
      a.href     = url
      a.download = `sauron_${report.domain}.pdf`
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      console.error('PDF download failed:', e)
      alert(t('report.pdfError', { msg: e instanceof Error ? e.message : String(e) }))
    } finally {
      setDownloading(false)
    }
  }

  return (
    <div className="space-y-6">
      {/* Report Header */}
      <div className="card flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-3 mb-1">
            <h1 className="text-xl font-bold tracking-tight text-dark-100 font-mono">{report.domain}</h1>
            {scorecard?.overall_risk && <RiskBadge risk={scorecard.overall_risk} />}
          </div>
          <p className="text-dark-500 text-xs">
            {t('report.scannedOn', { date: dateStr, count: findings.length })}
          </p>
          {(report.dismissed_findings ?? 0) > 0 && (
            <p className="text-xs text-dark-500 mt-0.5">
              {t('report.dismissedHidden', { count: report.dismissed_findings })}
            </p>
          )}
        </div>
        <div className="flex gap-2">
          {report.company_id != null && (
            <Link
              to={`/companies/${report.company_id}/remediations${report.kind === 'host' ? `?host=${encodeURIComponent(report.domain)}` : ''}`}
              className="btn-secondary"
              title={t('report.openRemediationTitle')}
            >
              <ClipboardCheck className="w-3.5 h-3.5" />
              {t('dashboard.remediation')}
            </Link>
          )}
          {!readOnly && (
            <button
              onClick={rescan}
              disabled={rescanning}
              title={t('history.rescanTitle')}
              className="btn-secondary inline-flex items-center gap-1.5 disabled:opacity-50"
            >
              <RotateCcw className={`w-3.5 h-3.5 ${rescanning ? 'animate-spin' : ''}`} />
              {t('history.rescan')}
            </button>
          )}
          <button
            onClick={onNewScan}
            className="btn-secondary"
          >
            <Plus className="w-3.5 h-3.5" />
            {t('report.newScan')}
          </button>
          <button
            onClick={handleDownloadPdf}
            disabled={downloading}
            className="px-4 py-1.5 bg-cyber-600 hover:bg-cyber-700 disabled:opacity-50 disabled:cursor-wait rounded-lg text-xs text-white font-semibold transition-colors duration-150 flex items-center gap-1.5"
          >
            {downloading ? (
              <>
                <svg className="animate-spin w-3 h-3" viewBox="0 0 24 24" fill="none">
                  <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"/>
                  <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z"/>
                </svg>
                {t('report.generating')}
              </>
            ) : (
              <>
                <Download className="w-3.5 h-3.5" />
                {t('report.exportPdf')}
              </>
            )}
          </button>
        </div>
      </div>

      {/* Score + Findings */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <ScoreCard scorecard={scorecard} modules={modules} />
        <div className="lg:col-span-2">
          <FindingsPanel findings={findings} baseUrl={`https://${report.domain}`} />
        </div>
      </div>

      {/* Changes vs previous scan */}
      {report.changes && <ChangesSection changes={report.changes} />}

      {/* AI Summary */}
      {report.ai_summary && <AiSummarySection summary={report.ai_summary} />}

      <ScanSections modules={modules} />
    </div>
  )
}
