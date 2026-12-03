import React, { useState } from 'react';
import {
  Activity,
  ArrowUpRight,
  Compass,
  FileText,
  Globe,
  Scale,
  X,
} from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import type { NavTab } from '../config/portals.ts';
import type { InvestigationRecord } from '../types/phishguard.ts';

interface ActiveCaseSlideDrawerProps {
  open: boolean;
  investigation: InvestigationRecord | null;
  onClose: () => void;
  onNavigate: (tab: NavTab) => void;
}

type DrawerCategory = 'overview' | 'feeds' | 'evidence' | 'actions';

export const ActiveCaseSlideDrawer: React.FC<ActiveCaseSlideDrawerProps> = ({
  open,
  investigation,
  onClose,
  onNavigate,
}) => {
  const [category, setCategory] = useState<DrawerCategory>('overview');

  const navigateAndClose = (tab: NavTab) => {
    onNavigate(tab);
    onClose();
  };

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex justify-end"
          role="dialog"
          aria-modal="true"
          aria-label="Active Case Slide Inspector"
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.16 }}
            onClick={onClose}
            className="fixed inset-0 bg-slate-950/50 backdrop-blur-[1px]"
          />

          <motion.aside
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ duration: 0.22, ease: [0.16, 1, 0.3, 1] }}
            className="relative w-full max-w-md bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col h-full z-10"
          >
            {/* Drawer Header */}
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <p className="text-[11px] font-mono uppercase tracking-[0.12em] text-sky-600 dark:text-sky-400 font-semibold">
                  Case Quick Slide-Bar
                </p>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-50 truncate mt-0.5">
                  {investigation ? investigation.analyzedDomain : 'No Active Case'}
                </h2>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close quick inspector"
                className="p-2 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {!investigation ? (
              <div className="p-8 text-center space-y-3 my-auto">
                <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                  No investigation loaded yet
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Run a URL scan or open an entry from Investigation History to inspect its telemetry across portals.
                </p>
                <button
                  type="button"
                  onClick={() => navigateAndClose('scanner')}
                  className="px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700"
                >
                  Open URL Scanner
                </button>
              </div>
            ) : (
              <>
                {/* Category Tabs inside Slide Bar */}
                <div className="px-4 pt-3 pb-2 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60">
                  <div
                    role="tablist"
                    aria-label="Inspector category"
                    className="grid grid-cols-4 gap-1 p-1 rounded-lg bg-slate-200/70 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-[11px]"
                  >
                    {(
                      [
                        ['overview', 'Verdict'],
                        ['feeds', 'TI Feeds'],
                        ['evidence', 'Indicators'],
                        ['actions', 'Portals'],
                      ] as const
                    ).map(([id, label]) => (
                      <button
                        key={id}
                        type="button"
                        role="tab"
                        aria-selected={category === id}
                        onClick={() => setCategory(id)}
                        className={`py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                          category === id
                            ? 'bg-white dark:bg-slate-800 text-slate-950 dark:text-slate-50 shadow-xs'
                            : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Drawer Body */}
                <div className="flex-1 overflow-y-auto p-5 space-y-5 text-xs">
                  {category === 'overview' && (
                    <div className="space-y-4">
                      <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 space-y-2">
                        <div className="flex items-center justify-between text-slate-500 dark:text-slate-400 font-mono">
                          <span>{investigation.id}</span>
                          <span>{investigation.riskAssessment.confidence} Confidence</span>
                        </div>
                        <p className="text-base font-bold text-slate-900 dark:text-slate-50">
                          {investigation.finalAssessment.verdict}
                        </p>
                        <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-slate-800 font-mono tabular-nums">
                          <span className="text-slate-500 dark:text-slate-400">
                            {investigation.riskAssessment.classification}
                          </span>
                          <span className="text-lg font-bold text-slate-900 dark:text-slate-50">
                            {investigation.riskAssessment.score}/100
                          </span>
                        </div>
                      </div>

                      <div className="space-y-1.5">
                        <p className="font-semibold text-slate-800 dark:text-slate-200">
                          Normalized Target URL
                        </p>
                        <p className="font-mono text-[11px] break-all text-slate-600 dark:text-slate-400 p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950">
                          {investigation.normalizedUrl}
                        </p>
                      </div>

                      <div className="space-y-1.5">
                        <p className="font-semibold text-slate-800 dark:text-slate-200">
                          Conclusion Summary
                        </p>
                        <p className="text-slate-600 dark:text-slate-400 leading-relaxed whitespace-pre-wrap">
                          {investigation.finalAssessment.conclusionNarrative}
                        </p>
                      </div>
                    </div>
                  )}

                  {category === 'feeds' && (
                    <div className="space-y-3">
                      <p className="text-slate-500 dark:text-slate-400">
                        Active threat intelligence responses recorded for this target:
                      </p>
                      <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
                        {investigation.intelligenceResults
                          .filter((r) => r.status !== 'NOT CONFIGURED')
                          .map((r) => (
                            <div key={r.providerId} className="p-3.5 space-y-1">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-semibold text-slate-900 dark:text-slate-100">
                                  {r.providerName}
                                </span>
                                <span
                                  className={`font-mono tabular-nums font-semibold ${
                                    r.threatMatches > 0
                                      ? 'text-red-600 dark:text-red-400'
                                      : 'text-emerald-600 dark:text-emerald-400'
                                  }`}
                                >
                                  {r.threatMatches} hit{r.threatMatches === 1 ? '' : 's'}
                                </span>
                              </div>
                              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                                {r.summary}
                              </p>
                            </div>
                          ))}
                      </div>
                    </div>
                  )}

                  {category === 'evidence' && (
                    <div className="space-y-3">
                      <p className="text-slate-500 dark:text-slate-400">
                        Top recorded indicators ({investigation.indicators.length} total):
                      </p>
                      <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
                        {investigation.indicators.slice(0, 10).map((ind) => (
                          <div key={ind.id} className="p-3.5 space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-semibold text-slate-700 dark:text-slate-300">
                                {ind.id} · {ind.layer}
                              </span>
                              <span
                                className={`font-mono tabular-nums font-semibold ${
                                  ind.weightApplied > 0
                                    ? 'text-red-600 dark:text-red-400'
                                    : ind.weightApplied < 0
                                      ? 'text-emerald-600 dark:text-emerald-400'
                                      : 'text-slate-500'
                                }`}
                              >
                                {ind.weightApplied > 0 ? `+${ind.weightApplied}` : ind.weightApplied} pts
                              </span>
                            </div>
                            <p className="font-medium text-slate-900 dark:text-slate-100">
                              {ind.title}
                            </p>
                            <p className="text-slate-500 dark:text-slate-400">{ind.source}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {category === 'actions' && (
                    <div className="space-y-2.5">
                      <p className="text-slate-500 dark:text-slate-400 mb-2">
                        Jump directly to any portal for this investigation:
                      </p>
                      {(
                        [
                          {
                            tab: 'domain' as NavTab,
                            title: 'Domain & TLS Telemetry',
                            sub: 'DNS, RDAP registration age, and SSL issuer',
                            Icon: Globe,
                          },
                          {
                            tab: 'analysis' as NavTab,
                            title: 'Full Threat Analysis',
                            sub: 'Interactive layer weights and full ledger',
                            Icon: Activity,
                          },
                          {
                            tab: 'insights' as NavTab,
                            title: 'Investigator Insights & AI',
                            sub: 'Test hypotheses and ask forensic questions',
                            Icon: Compass,
                          },
                          {
                            tab: 'assessment' as NavTab,
                            title: 'Final Security Assessment',
                            sub: '15-point forensic conclusion & next steps',
                            Icon: Scale,
                          },
                          {
                            tab: 'reports' as NavTab,
                            title: 'Forensic Report Centre',
                            sub: 'Analyst approval and multi-page PDF export',
                            Icon: FileText,
                          },
                        ] as const
                      ).map(({ tab, title, sub, Icon }) => (
                        <button
                          key={tab}
                          type="button"
                          onClick={() => navigateAndClose(tab)}
                          className="w-full p-3.5 rounded-xl border border-slate-200 dark:border-slate-800 hover:border-sky-500/60 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors flex items-center justify-between gap-3 text-left"
                        >
                          <div className="flex items-center gap-3 min-w-0">
                            <Icon className="w-4 h-4 text-sky-600 dark:text-sky-400 shrink-0" />
                            <div className="min-w-0">
                              <p className="font-semibold text-slate-900 dark:text-slate-100">
                                {title}
                              </p>
                              <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                                {sub}
                              </p>
                            </div>
                          </div>
                          <ArrowUpRight className="w-4 h-4 text-slate-400 shrink-0" />
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </>
            )}
          </motion.aside>
        </div>
      )}
    </AnimatePresence>
  );
};
