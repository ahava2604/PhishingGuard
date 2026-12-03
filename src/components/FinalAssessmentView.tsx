import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileText,
  Scale,
  ShieldAlert,
} from 'lucide-react';
import type { FinalVerdict, InvestigationRecord } from '../types/phishguard.ts';
import { CategorySlideBar } from './CategorySlideBar.tsx';

interface FinalAssessmentViewProps {
  activeInvestigation: InvestigationRecord | null;
  onNavigateToReport: () => void;
}

function verdictBannerStyle(verdict: FinalVerdict): {
  container: string;
  text: string;
  Icon: React.FC<{ className?: string }>;
} {
  switch (verdict) {
    case 'CONFIRMED PHISHING MATCH':
    case 'KNOWN MALWARE URL':
    case 'HIGH-RISK / STRONGLY SUSPICIOUS':
      return {
        container: 'border-red-300 dark:border-red-900/70 bg-red-50/80 dark:bg-red-950/30',
        text: 'text-red-800 dark:text-red-300',
        Icon: ShieldAlert,
      };
    case 'SUSPICIOUS':
      return {
        container: 'border-amber-300 dark:border-amber-900/70 bg-amber-50/80 dark:bg-amber-950/30',
        text: 'text-amber-800 dark:text-amber-300',
        Icon: AlertTriangle,
      };
    case 'LOW OBSERVED RISK':
      return {
        container: 'border-emerald-300 dark:border-emerald-900/70 bg-emerald-50/80 dark:bg-emerald-950/30',
        text: 'text-emerald-800 dark:text-emerald-300',
        Icon: CheckCircle2,
      };
    default:
      return {
        container: 'border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800/40',
        text: 'text-slate-800 dark:text-slate-200',
        Icon: Scale,
      };
  }
}

export const FinalAssessmentView: React.FC<FinalAssessmentViewProps> = ({
  activeInvestigation,
  onNavigateToReport,
}) => {
  const [sectionCategory, setSectionCategory] = useState<
    'all' | 'verdict' | 'evidence' | 'guidance'
  >('all');

  if (!activeInvestigation) {
    return (
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-10 text-center">
        <Scale className="w-10 h-10 mx-auto text-slate-400 mb-3" />
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
          Final Security Assessment
        </h2>
        <p className="text-sm text-slate-600 dark:text-slate-400 max-w-lg mx-auto mt-1">
          Select or run an investigation to view the formal 15-point forensic verdict, supporting vs. contradictory indicators, and conclusion narrative.
        </p>
      </div>
    );
  }

  const fa = activeInvestigation.finalAssessment;
  const ra = activeInvestigation.riskAssessment;
  const style = verdictBannerStyle(fa.verdict);
  const VerdictIcon = style.Icon;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
            Final Security Assessment & Forensic Conclusion
          </h2>
          <p className="text-xs font-mono text-slate-500 dark:text-slate-400 mt-0.5">
            {fa.investigationId} · Completed {new Date(fa.completedAt).toLocaleString()}
          </p>
        </div>
        <button
          type="button"
          onClick={onNavigateToReport}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 transition-colors whitespace-nowrap shrink-0"
        >
          <FileText className="w-3.5 h-3.5" />
          <span>Review & Export PDF Report</span>
        </button>
      </div>

      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Assessment section filter:
        </p>
        <CategorySlideBar
          layoutGroupId="assessment-category-bar"
          ariaLabel="Final assessment categories"
          value={sectionCategory}
          onChange={setSectionCategory}
          options={[
            { id: 'all', label: 'Full Assessment' },
            { id: 'verdict', label: 'Verdict & Narrative' },
            {
              id: 'evidence',
              label: 'Supporting vs Contradictory',
              count: ra.supportingEvidence.length + ra.contradictoryEvidence.length,
            },
            { id: 'guidance', label: 'Next Steps & Limitations' },
          ]}
        />
      </div>

      {/* Verdict Banner */}
      {(sectionCategory === 'all' || sectionCategory === 'verdict') && (
      <div className={`border rounded-xl p-6 ${style.container}`}>
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="flex items-start gap-3.5">
            <VerdictIcon className={`w-7 h-7 mt-0.5 shrink-0 ${style.text}`} />
            <div>
              <p className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Final Verdict
              </p>
              <h3 className={`text-2xl font-bold mt-0.5 ${style.text}`}>{fa.verdict}</h3>
              <p className="text-xs font-mono text-slate-700 dark:text-slate-300 mt-1 break-all">
                Target: {fa.submittedUrl} · Domain: {fa.analyzedDomain}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-6 shrink-0 border-t lg:border-t-0 lg:border-l border-slate-300/60 dark:border-slate-700/60 pt-3 lg:pt-0 lg:pl-6">
            <div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">Risk Score</p>
              <p className="text-xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-50">
                {fa.riskScore}/100
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">Classification</p>
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-50 mt-1">
                {fa.riskClassification}
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">Confidence</p>
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-50 mt-1">
                {fa.confidence}
              </p>
            </div>
          </div>
        </div>
      </div>
      )}

      {/* Executive Conclusion Narrative */}
      {(sectionCategory === 'all' || sectionCategory === 'verdict') && (
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-6">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50 mb-3">
          15. Generated Forensic Conclusion
        </h3>
        <div className="text-sm text-slate-700 dark:text-slate-300 whitespace-pre-wrap leading-relaxed">
          {fa.conclusionNarrative}
        </div>
      </div>
      )}

      {/* Supporting vs Contradictory + TI Summary */}
      {(sectionCategory === 'all' || sectionCategory === 'evidence') && (
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Supporting Indicators ({ra.supportingEvidence.length})
          </h3>
          {ra.supportingEvidence.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              No positive risk indicators observed.
            </p>
          ) : (
            <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {ra.supportingEvidence.map((ind) => (
                <li key={ind.id} className="py-2.5 flex items-start justify-between gap-3">
                  <div>
                    <span className="font-mono font-semibold text-slate-700 dark:text-slate-200">
                      [{ind.id}]
                    </span>{' '}
                    <span className="font-medium text-slate-900 dark:text-slate-100">
                      {ind.title}
                    </span>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">{ind.source}</p>
                  </div>
                  <span className="font-mono tabular-nums font-semibold text-red-600 dark:text-red-400 shrink-0">
                    +{ind.weightApplied}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Contradictory / Benign Signals ({ra.contradictoryEvidence.length})
          </h3>
          {ra.contradictoryEvidence.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              No contradictory or benign mitigation signals recorded.
            </p>
          ) : (
            <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {ra.contradictoryEvidence.map((ind) => (
                <li key={ind.id} className="py-2.5 flex items-start justify-between gap-3">
                  <div>
                    <span className="font-mono font-semibold text-slate-700 dark:text-slate-200">
                      [{ind.id}]
                    </span>{' '}
                    <span className="font-medium text-slate-900 dark:text-slate-100">
                      {ind.title}
                    </span>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">{ind.source}</p>
                  </div>
                  <span className="font-mono tabular-nums font-semibold text-emerald-600 dark:text-emerald-400 shrink-0">
                    {ind.weightApplied}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
      )}

      {/* Next Steps, Hypothesis Summary & Limitations */}
      {(sectionCategory === 'all' || sectionCategory === 'guidance') && (
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Recommended Next Steps
          </h3>
          <ol className="list-decimal list-inside space-y-1.5 text-xs text-slate-700 dark:text-slate-300">
            {fa.recommendedNextSteps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            Analytical Limitations & Coverage Gaps
          </h3>
          <ul className="list-disc list-inside space-y-1.5 text-xs text-slate-600 dark:text-slate-400">
            {fa.limitations.map((lim, i) => (
              <li key={i}>{lim}</li>
            ))}
          </ul>
        </div>
      </div>
      )}
    </div>
  );
};
