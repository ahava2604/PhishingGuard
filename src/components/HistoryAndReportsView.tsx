import React, { useMemo, useState } from 'react';
import {
  ArrowUpDown,
  CheckCircle2,
  Download,
  FileText,
  History,
  Search,
  Trash2,
} from 'lucide-react';
import { generateForensicPdfReport } from '../lib/pdfGenerator.ts';
import type {
  FinalVerdict,
  InvestigationRecord,
  InvestigationSummary,
} from '../types/phishguard.ts';
import { CategorySlideBar } from './CategorySlideBar.tsx';

interface HistoryViewProps {
  history: InvestigationSummary[];
  activeId: string | null;
  scoreRangeFilter?: { min: number; max: number; label: string } | null;
  onClearScoreRangeFilter?: () => void;
  onSelectInvestigation: (id: string) => void;
  onDeleteInvestigation: (id: string) => void;
}

export const InvestigationHistoryView: React.FC<HistoryViewProps> = ({
  history,
  activeId,
  scoreRangeFilter,
  onClearScoreRangeFilter,
  onSelectInvestigation,
  onDeleteInvestigation,
}) => {
  const [search, setSearch] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | FinalVerdict>('ALL');
  const [historyCategory, setHistoryCategory] = useState<
    'all' | 'high_risk' | 'moderate' | 'low_risk' | 'approved'
  >('all');
  const [sortBy, setSortBy] = useState<'date' | 'score'>('date');
  const [sortAsc, setSortAsc] = useState(false);

  const categoryCounts = useMemo(
    () => ({
      all: history.length,
      high_risk: history.filter((h) => h.riskScore >= 60).length,
      moderate: history.filter((h) => h.riskScore >= 30 && h.riskScore < 60).length,
      low_risk: history.filter((h) => h.riskScore < 30).length,
      approved: history.filter((h) => h.reportStatus === 'Approved').length,
    }),
    [history]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return history
      .filter((item) => {
        if (historyCategory === 'high_risk' && item.riskScore < 60) return false;
        if (historyCategory === 'moderate' && (item.riskScore < 30 || item.riskScore >= 60)) return false;
        if (historyCategory === 'low_risk' && item.riskScore >= 30) return false;
        if (historyCategory === 'approved' && item.reportStatus !== 'Approved') return false;
        if (verdictFilter !== 'ALL' && item.verdict !== verdictFilter) return false;
        if (
          scoreRangeFilter &&
          (item.riskScore < scoreRangeFilter.min || item.riskScore > scoreRangeFilter.max)
        ) {
          return false;
        }
        if (q) {
          return (
            item.submittedUrl.toLowerCase().includes(q) ||
            item.analyzedDomain.toLowerCase().includes(q) ||
            item.id.toLowerCase().includes(q)
          );
        }
        return true;
      })
      .sort((a, b) => {
        const cmp =
          sortBy === 'score'
            ? a.riskScore - b.riskScore
            : new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
        return sortAsc ? cmp : -cmp;
      });
  }, [history, historyCategory, search, verdictFilter, scoreRangeFilter, sortBy, sortAsc]);

  const toggleSort = (col: 'date' | 'score') => {
    if (sortBy === col) setSortAsc((v) => !v);
    else {
      setSortBy(col);
      setSortAsc(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
            Investigation History
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">
            Persisted forensic scans, risk scores, provider counts, and report approval status.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          {scoreRangeFilter && onClearScoreRangeFilter && (
            <button
              type="button"
              onClick={onClearScoreRangeFilter}
              className="px-3 py-1.5 text-xs font-medium rounded-lg border border-sky-500/40 bg-sky-50/70 dark:bg-sky-950/40 text-sky-700 dark:text-sky-300 hover:bg-sky-100 dark:hover:bg-sky-950/70 whitespace-nowrap"
            >
              Filter: {scoreRangeFilter.label} ×
            </button>
          )}
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search URL, domain or ID..."
              className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            />
          </div>
          <select
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value as 'ALL' | FinalVerdict)}
            aria-label="Filter by verdict"
            className="px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
          >
            <option value="ALL">All Verdicts</option>
            <option value="CONFIRMED PHISHING MATCH">Confirmed Phishing</option>
            <option value="KNOWN MALWARE URL">Known Malware</option>
            <option value="HIGH-RISK / STRONGLY SUSPICIOUS">High-Risk</option>
            <option value="SUSPICIOUS">Suspicious</option>
            <option value="LOW OBSERVED RISK">Low Observed Risk</option>
            <option value="INCONCLUSIVE">Inconclusive</option>
          </select>
        </div>
      </div>

      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Case categories:
        </p>
        <CategorySlideBar
          layoutGroupId="history-category-bar"
          ariaLabel="Investigation history categories"
          value={historyCategory}
          onChange={setHistoryCategory}
          options={[
            { id: 'all', label: 'All Cases', count: categoryCounts.all },
            { id: 'high_risk', label: 'High & Critical (≥60)', count: categoryCounts.high_risk },
            { id: 'moderate', label: 'Moderate (30–59)', count: categoryCounts.moderate },
            { id: 'low_risk', label: 'Low Risk (<30)', count: categoryCounts.low_risk },
            { id: 'approved', label: 'Approved Reports', count: categoryCounts.approved },
          ]}
        />
      </div>

      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl overflow-hidden">
        {filtered.length === 0 ? (
          <div className="p-10 text-center">
            <History className="w-9 h-9 mx-auto text-slate-400 mb-2" />
            <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
              No matching investigations found
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Submit a URL in the URL Scanner to populate persistent investigation history.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="py-3 px-4 font-medium">ID & Timestamp</th>
                  <th className="py-3 px-4 font-medium">Target URL / Domain</th>
                  <th className="py-3 px-4 font-medium">
                    <button
                      type="button"
                      onClick={() => toggleSort('score')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100"
                    >
                      <span>Score</span>
                      <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-3 px-4 font-medium">Verdict</th>
                  <th className="py-3 px-4 font-medium">TI Sources</th>
                  <th className="py-3 px-4 font-medium">Report</th>
                  <th className="py-3 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filtered.map((item) => (
                  <tr
                    key={item.id}
                    className={`hover:bg-slate-50 dark:hover:bg-slate-800/40 ${
                      activeId === item.id ? 'bg-sky-50/50 dark:bg-sky-950/20' : ''
                    }`}
                  >
                    <td className="py-3 px-4 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onSelectInvestigation(item.id)}
                        className="font-mono font-semibold text-sky-600 dark:text-sky-400 hover:underline block"
                      >
                        {item.id}
                      </button>
                      <span className="font-mono tabular-nums text-[11px] text-slate-400">
                        {new Date(item.createdAt).toLocaleString()}
                      </span>
                    </td>
                    <td className="py-3 px-4 max-w-xs">
                      <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {item.analyzedDomain}
                      </p>
                      <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        {item.submittedUrl}
                      </p>
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                      {item.riskScore}/100
                    </td>
                    <td className="py-3 px-4 font-medium text-slate-800 dark:text-slate-200 whitespace-nowrap">
                      {item.verdict}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {item.providersQueried} queried · {item.providersMatched} hit
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {item.reportStatus}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onSelectInvestigation(item.id)}
                          className="px-2.5 py-1 rounded-md border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          Open
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteInvestigation(item.id)}
                          aria-label={`Delete investigation ${item.id}`}
                          className="p-1.5 rounded-md text-slate-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

interface ReportCentreViewProps {
  activeInvestigation: InvestigationRecord | null;
  savingReport: boolean;
  defaultApproverName?: string;
  onUpdateReport: (payload: {
    investigatorRemarks: string;
    approve: boolean;
    approvedBy: string;
  }) => void;
  onNotifyExport: (message: string) => void;
}

export const ReportCentreView: React.FC<ReportCentreViewProps> = ({
  activeInvestigation,
  savingReport,
  defaultApproverName,
  onUpdateReport,
  onNotifyExport,
}) => {
  const fallbackApprover = defaultApproverName || 'Lead DFIR Investigator';
  const [remarks, setRemarks] = useState(
    activeInvestigation?.report.investigatorRemarks ?? ''
  );
  const [approverName, setApproverName] = useState(
    activeInvestigation?.report.approvedBy ?? fallbackApprover
  );
  const [reportCategory, setReportCategory] = useState<'all' | 'signoff' | 'preview'>('all');

  React.useEffect(() => {
    setRemarks(activeInvestigation?.report.investigatorRemarks ?? '');
    setApproverName(activeInvestigation?.report.approvedBy ?? fallbackApprover);
  }, [activeInvestigation?.id, activeInvestigation?.report.approvedBy, activeInvestigation?.report.investigatorRemarks, fallbackApprover]);

  if (!activeInvestigation) {
    return (
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-10 text-center">
        <FileText className="w-10 h-10 mx-auto text-slate-400 mb-3" />
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
          Forensic Report Centre
        </h2>
        <p className="text-sm text-slate-600 dark:text-slate-400 max-w-lg mx-auto mt-1">
          Select or run an investigation first to review findings, record investigator remarks, approve the assessment, and export a formatted multi-page PDF report.
        </p>
      </div>
    );
  }

  const isApproved = activeInvestigation.report.status === 'Approved';

  const handleSave = (approveFlag: boolean) => {
    onUpdateReport({
      investigatorRemarks: remarks,
      approve: approveFlag,
      approvedBy: approverName.trim() || 'Lead Investigator',
    });
  };

  const handleDownloadPdf = () => {
    const updatedForExport: InvestigationRecord = {
      ...activeInvestigation,
      report: {
        ...activeInvestigation.report,
        investigatorRemarks: remarks,
      },
    };
    generateForensicPdfReport(updatedForExport);
    onNotifyExport(`Exported PhishGuard-Report-${activeInvestigation.id}.pdf`);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
            Advanced Forensic Report Centre
          </h2>
          <p className="text-xs font-mono text-slate-500 dark:text-slate-400 mt-0.5">
            {activeInvestigation.report.id} · Investigation {activeInvestigation.id} · Status:{' '}
            {activeInvestigation.report.status}
          </p>
        </div>
        <button
          type="button"
          onClick={handleDownloadPdf}
          disabled={!isApproved}
          title={isApproved ? 'Download approved PDF report' : 'Approve report below before downloading'}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
        >
          <Download className="w-3.5 h-3.5" />
          <span>{isApproved ? 'Download Forensic PDF' : 'Approve Report to Download'}</span>
        </button>
      </div>

      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Report Centre sections:
        </p>
        <CategorySlideBar
          layoutGroupId="report-category-bar"
          ariaLabel="Report centre categories"
          value={reportCategory}
          onChange={setReportCategory}
          options={[
            { id: 'all', label: 'Split View' },
            { id: 'signoff', label: 'Review & Sign-Off' },
            { id: 'preview', label: 'PDF Dossier Preview' },
          ]}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Review & Approval Controls */}
        {(reportCategory === 'all' || reportCategory === 'signoff') && (
        <div
          className={`${
            reportCategory === 'all' ? 'lg:col-span-5' : 'lg:col-span-12'
          } border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 space-y-4`}
        >
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Review & Sign-Off Workflow
          </h3>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Investigator Remarks
            </label>
            <textarea
              rows={5}
              value={remarks}
              onChange={(e) => setRemarks(e.target.value)}
              placeholder="Document manual verification steps, email header observations, containment actions, or escalation notes..."
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Reviewing / Approving Analyst
            </label>
            <input
              type="text"
              value={approverName}
              onChange={(e) => setApproverName(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2.5 pt-2">
            <button
              type="button"
              onClick={() => handleSave(false)}
              disabled={savingReport}
              className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Save Draft Remarks
            </button>
            <button
              type="button"
              onClick={() => handleSave(true)}
              disabled={savingReport}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 text-white hover:bg-emerald-700"
            >
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>{isApproved ? 'Re-Confirm Approval' : 'Approve Report for Export'}</span>
            </button>
          </div>
          {isApproved && activeInvestigation.report.approvedAt && (
            <p className="text-xs text-emerald-600 dark:text-emerald-400">
              Approved by {activeInvestigation.report.approvedBy} on{' '}
              {new Date(activeInvestigation.report.approvedAt).toLocaleString()}
            </p>
          )}
        </div>
        )}

        {/* Live Report Structure Preview */}
        {(reportCategory === 'all' || reportCategory === 'preview') && (
        <div
          className={`${
            reportCategory === 'all' ? 'lg:col-span-7' : 'lg:col-span-12'
          } border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-6 space-y-5 text-xs`}
        >
          <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
            <p className="font-semibold text-sky-600 dark:text-sky-400">
              PDF REPORT STRUCTURE PREVIEW
            </p>
            <h3 className="text-lg font-bold text-slate-900 dark:text-slate-50 mt-1">
              PhishGuard AI 2.0 Forensic Investigation Dossier
            </h3>
            <p className="font-mono text-slate-500 dark:text-slate-400 mt-1 break-all">
              {activeInvestigation.submittedUrl}
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="space-y-1">
              <p className="font-semibold text-slate-800 dark:text-slate-200">
                Cover & Executive Verdict
              </p>
              <p className="text-slate-600 dark:text-slate-400">
                Verdict: {activeInvestigation.finalAssessment.verdict}
              </p>
              <p className="text-slate-600 dark:text-slate-400 font-mono tabular-nums">
                Score: {activeInvestigation.riskAssessment.score}/100 · Confidence:{' '}
                {activeInvestigation.riskAssessment.confidence}
              </p>
            </div>
            <div className="space-y-1">
              <p className="font-semibold text-slate-800 dark:text-slate-200">
                Included PDF Sections
              </p>
              <p className="text-slate-600 dark:text-slate-400">
                Cover Page · URL/DNS/RDAP/TLS Table · TI Results · Vector Layer Chart ·{' '}
                {activeInvestigation.indicators.length} Indicators ·{' '}
                {activeInvestigation.hypotheses.length} Hypotheses · Limitations & Sign-Off
              </p>
            </div>
          </div>

          <div className="border-t border-slate-200 dark:border-slate-800 pt-4">
            <p className="font-semibold text-slate-800 dark:text-slate-200 mb-1.5">
              Conclusion Summary Included in PDF
            </p>
            <p className="text-slate-600 dark:text-slate-400 whitespace-pre-wrap leading-relaxed">
              {activeInvestigation.finalAssessment.conclusionNarrative}
            </p>
          </div>
        </div>
        )}
      </div>
    </div>
  );
};
