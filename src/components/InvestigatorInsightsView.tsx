import React, { useState } from 'react';
import {
  Bot,
  Compass,
  HelpCircle,
  Lightbulb,
  Plus,
  Send,
  ShieldCheck,
} from 'lucide-react';
import type {
  HypothesisEvaluationStatus,
  InvestigationRecord,
} from '../types/phishguard.ts';
import { CategorySlideBar } from './CategorySlideBar.tsx';

interface InvestigatorInsightsViewProps {
  activeInvestigation: InvestigationRecord | null;
  submittingHypothesis: boolean;
  onAddHypothesis: (hypothesisText: string) => void;
  onAskAssistant: (question: string) => Promise<{ answer: string; model: string }>;
}

const PRESET_HYPOTHESES = [
  'This website may be impersonating a banking institution.',
  'This domain may be involved in phishing.',
  'This URL may redirect users to a malicious destination.',
  'This website may be collecting credentials fraudulently.',
];

const QUICK_AI_QUESTIONS = [
  'Why is this URL suspicious?',
  'Which finding is the strongest evidence?',
  'Is my phishing hypothesis supported?',
  'What evidence contradicts my assumption?',
  'What should I investigate next?',
  'Why are two threat intelligence providers reporting different results?',
];

function evalColor(status: HypothesisEvaluationStatus): string {
  switch (status) {
    case 'Supported':
      return 'text-red-600 dark:text-red-400';
    case 'Partially Supported':
      return 'text-amber-600 dark:text-amber-400';
    case 'Contradicted':
      return 'text-emerald-600 dark:text-emerald-400';
    case 'Not Supported':
      return 'text-slate-600 dark:text-slate-400';
    default:
      return 'text-sky-600 dark:text-sky-400';
  }
}

export const InvestigatorInsightsView: React.FC<InvestigatorInsightsViewProps> = ({
  activeInvestigation,
  submittingHypothesis,
  onAddHypothesis,
  onAskAssistant,
}) => {
  const [hypInput, setHypInput] = useState('');
  const [questionInput, setQuestionInput] = useState('');
  const [askingAi, setAskingAi] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [messages, setMessages] = useState<
    Array<{ role: 'investigator' | 'assistant'; text: string; model?: string }>
  >([]);
  const [insightCategory, setInsightCategory] = useState<
    'all' | 'hypotheses' | 'hints' | 'assistant'
  >('all');

  if (!activeInvestigation) {
    return (
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-10 text-center">
        <Compass className="w-10 h-10 mx-auto text-slate-400 mb-3" />
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
          Investigator Insight & Forensic Guidance
        </h2>
        <p className="text-sm text-slate-600 dark:text-slate-400 max-w-lg mx-auto mt-1">
          Run or select an investigation first to test investigator hypotheses, inspect forensic hints, and query the evidence-grounded reasoning assistant.
        </p>
      </div>
    );
  }

  const handleSubmitHypothesis = (e: React.FormEvent) => {
    e.preventDefault();
    if (!hypInput.trim() || submittingHypothesis) return;
    onAddHypothesis(hypInput.trim());
    setHypInput('');
  };

  const handleAsk = async (q: string) => {
    const trimmed = q.trim();
    if (!trimmed || askingAi) return;
    setAskingAi(true);
    setAiError(null);
    setMessages((prev) => [...prev, { role: 'investigator', text: trimmed }]);
    setQuestionInput('');
    try {
      const res = await onAskAssistant(trimmed);
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', text: res.answer, model: res.model },
      ]);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Assistant request failed.');
    } finally {
      setAskingAi(false);
    }
  };

  const indicatorLookup = new Map(activeInvestigation.indicators.map((i) => [i.id, i]));

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
            Investigator Insight & Forensic Guidance
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">
            Evaluate investigative hypotheses strictly against technical indicators, review contextual hints, and verify analytical confidence for{' '}
            <span className="font-mono text-slate-800 dark:text-slate-200">
              {activeInvestigation.analyzedDomain}
            </span>.
          </p>
        </div>
        <CategorySlideBar
          layoutGroupId="insights-category-bar"
          ariaLabel="Investigator insights categories"
          value={insightCategory}
          onChange={setInsightCategory}
          options={[
            { id: 'all', label: 'All Categories' },
            { id: 'hypotheses', label: 'Hypotheses', count: activeInvestigation.hypotheses.length },
            { id: 'hints', label: 'Forensic Hints', count: activeInvestigation.hints.length },
            { id: 'assistant', label: 'AI Assistant' },
          ]}
        />
      </div>

      {/* Hypothesis Submission + Evaluations */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {(insightCategory === 'all' || insightCategory === 'hypotheses' || insightCategory === 'hints') && (
        <div
          className={`${
            insightCategory === 'all' ? 'lg:col-span-7' : 'lg:col-span-12'
          } space-y-6`}
        >
          {(insightCategory === 'all' || insightCategory === 'hypotheses') && (
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50 mb-1">
              Test an Investigation Hypothesis
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
              Submit multiple hypotheses to evaluate whether current technical evidence supports, weakens, or contradicts your suspicion.
            </p>
            <form onSubmit={handleSubmitHypothesis} className="flex flex-col sm:flex-row gap-2.5">
              <input
                type="text"
                value={hypInput}
                onChange={(e) => setHypInput(e.target.value)}
                placeholder="Enter hypothesis (e.g., This domain is impersonating PayPal to harvest credentials)..."
                className="flex-1 px-3.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
              <button
                type="submit"
                disabled={submittingHypothesis || hypInput.trim().length < 5}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{submittingHypothesis ? 'Evaluating...' : 'Evaluate Hypothesis'}</span>
              </button>
            </form>
            <div className="flex flex-wrap gap-1.5 mt-3">
              {PRESET_HYPOTHESES.map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => setHypInput(preset)}
                  className="px-2.5 py-1 text-[11px] rounded-md bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700 text-left transition-colors"
                >
                  {preset}
                </button>
              ))}
            </div>
          </div>
          )}

          {/* Hypothesis Evaluation Results */}
          {(insightCategory === 'all' || insightCategory === 'hypotheses') && (
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl divide-y divide-slate-200 dark:divide-slate-800">
            <div className="px-5 py-3.5">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                Structured Hypothesis Evaluations ({activeInvestigation.hypotheses.length})
              </h3>
            </div>
            {activeInvestigation.hypotheses.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                No hypotheses submitted for this investigation yet. Use the form above to test a hypothesis against collected indicators.
              </div>
            ) : (
              activeInvestigation.hypotheses.map((h) => (
                <div key={h.id} className="p-5 space-y-3 text-xs">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <p className="text-[11px] font-mono text-slate-400">
                        INVESTIGATOR HYPOTHESIS · {h.id}
                      </p>
                      <p className="text-sm font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
                        {h.hypothesisText}
                      </p>
                    </div>
                    <span className={`text-xs font-semibold ${evalColor(h.evaluation)}`}>
                      EVALUATION: {h.evaluation.toUpperCase()}
                    </span>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-100 dark:border-slate-800/80">
                    <div>
                      <p className="font-semibold text-slate-700 dark:text-slate-300 mb-1">
                        SUPPORTING EVIDENCE
                      </p>
                      {h.supportingIndicatorIds.length === 0 ? (
                        <p className="text-slate-500 dark:text-slate-400">
                          No supporting technical indicators observed.
                        </p>
                      ) : (
                        <ul className="space-y-1 text-slate-600 dark:text-slate-300">
                          {h.supportingIndicatorIds.map((id) => {
                            const ind = indicatorLookup.get(id);
                            return (
                              <li key={id}>
                                <span className="font-mono font-semibold">[{id}]</span>{' '}
                                {ind ? `${ind.title} (${ind.source})` : id}
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </div>

                    <div>
                      <p className="font-semibold text-slate-700 dark:text-slate-300 mb-1">
                        CONTRADICTORY EVIDENCE
                      </p>
                      {h.contradictoryIndicatorIds.length === 0 ? (
                        <p className="text-slate-500 dark:text-slate-400">
                          No contradictory benign indicators recorded.
                        </p>
                      ) : (
                        <ul className="space-y-1 text-slate-600 dark:text-slate-300">
                          {h.contradictoryIndicatorIds.map((id) => {
                            const ind = indicatorLookup.get(id);
                            return (
                              <li key={id}>
                                <span className="font-mono font-semibold">[{id}]</span>{' '}
                                {ind ? `${ind.title} (${ind.source})` : id}
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-100 dark:border-slate-800/80">
                    <div>
                      <p className="font-semibold text-slate-700 dark:text-slate-300 mb-1">
                        MISSING EVIDENCE
                      </p>
                      {h.missingEvidence.length === 0 ? (
                        <p className="text-slate-500 dark:text-slate-400">None identified.</p>
                      ) : (
                        <ul className="list-disc list-inside space-y-0.5 text-slate-600 dark:text-slate-400">
                          {h.missingEvidence.map((m, i) => (
                            <li key={i}>{m}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                    <div>
                      <p className="font-semibold text-slate-700 dark:text-slate-300 mb-1">
                        INVESTIGATOR GUIDANCE
                      </p>
                      <ul className="list-disc list-inside space-y-0.5 text-slate-700 dark:text-slate-300">
                        {h.guidance.map((g, i) => (
                          <li key={i}>{g}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
          )}

          {/* Intelligent Investigation Hints */}
          {(insightCategory === 'all' || insightCategory === 'hints') && (
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl divide-y divide-slate-200 dark:divide-slate-800">
            <div className="px-5 py-3.5 flex items-center gap-2">
              <Lightbulb className="w-4 h-4 text-amber-500" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                Intelligent Investigation Hints ({activeInvestigation.hints.length})
              </h3>
            </div>
            {activeInvestigation.hints.map((hint) => (
              <div key={hint.id} className="p-5 text-xs space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sm text-slate-900 dark:text-slate-100">
                    {hint.title}
                  </span>
                  <span className="text-slate-500 dark:text-slate-400">
                    {hint.category} · Priority: {hint.priority.toUpperCase()}
                  </span>
                </div>
                <p className="text-slate-600 dark:text-slate-400">{hint.rationale}</p>
                <ul className="list-disc list-inside space-y-1 text-slate-700 dark:text-slate-300 pt-1">
                  {hint.nextSteps.map((step, idx) => (
                    <li key={idx}>{step}</li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
          )}
        </div>
        )}

        {/* Right Column: AI Reasoning Assistant + Confidence Breakdown */}
        {(insightCategory === 'all' || insightCategory === 'assistant') && (
        <div
          className={`${
            insightCategory === 'all' ? 'lg:col-span-5' : 'lg:col-span-12'
          } space-y-6`}
        >
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 space-y-3">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-sky-600 dark:text-sky-400" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                Investigation Confidence & Coverage
              </h3>
            </div>
            <dl className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              <div className="py-2 flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Confidence Level</dt>
                <dd className="font-semibold text-slate-900 dark:text-slate-100">
                  {activeInvestigation.riskAssessment.confidence}
                </dd>
              </div>
              <div className="py-2 flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Evidence Strength</dt>
                <dd className="font-medium text-slate-800 dark:text-slate-200">
                  {activeInvestigation.riskAssessment.evidenceStrength}
                </dd>
              </div>
              <div className="py-2 flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Source Coverage</dt>
                <dd className="font-mono tabular-nums text-slate-800 dark:text-slate-200">
                  {activeInvestigation.riskAssessment.sourceCoverage.queriedSuccessfully}/
                  {activeInvestigation.riskAssessment.sourceCoverage.totalProviders} TI feeds ·{' '}
                  {activeInvestigation.riskAssessment.sourceCoverage.technicalLayersCompleted}/5 layers
                </dd>
              </div>
              <div className="py-2 flex justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400">Corroboration</dt>
                <dd className="text-right text-slate-800 dark:text-slate-200">
                  {activeInvestigation.riskAssessment.corroborationLevel}
                </dd>
              </div>
            </dl>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              {activeInvestigation.riskAssessment.confidenceExplanation}
            </p>
          </div>

          {/* Gemini Investigator Reasoning Assistant */}
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl flex flex-col overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Bot className="w-4 h-4 text-sky-600 dark:text-sky-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                  Investigator Reasoning Assistant
                </h3>
              </div>
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                Evidence-Grounded
              </span>
            </div>

            <div className="p-4 space-y-3 max-h-[420px] overflow-y-auto text-xs">
              {messages.length === 0 && (
                <div className="space-y-2.5 text-slate-600 dark:text-slate-400">
                  <p>
                    Ask questions about this investigation. Responses cite actual indicator IDs (e.g.{' '}
                    <code className="font-mono">[IND-01]</code>) and provider records without fabricating evidence.
                  </p>
                  <div className="flex flex-col gap-1.5">
                    {QUICK_AI_QUESTIONS.map((q) => (
                      <button
                        key={q}
                        type="button"
                        onClick={() => handleAsk(q)}
                        disabled={askingAi}
                        className="flex items-center gap-2 text-left px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50 text-slate-700 dark:text-slate-300 transition-colors"
                      >
                        <HelpCircle className="w-3.5 h-3.5 shrink-0 text-sky-600 dark:text-sky-400" />
                        <span>{q}</span>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {messages.map((m, idx) => (
                <div
                  key={idx}
                  className={`p-3 rounded-lg ${
                    m.role === 'investigator'
                      ? 'bg-sky-50 dark:bg-sky-950/40 text-slate-900 dark:text-slate-100 ml-6'
                      : 'bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200 mr-2'
                  }`}
                >
                  <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-400 mb-1">
                    {m.role === 'investigator' ? 'Investigator' : 'Forensic Reasoning'}
                  </p>
                  <div className="whitespace-pre-wrap leading-relaxed">{m.text}</div>
                </div>
              ))}

              {askingAi && (
                <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-slate-500">
                  Synthesizing evidence from {activeInvestigation.indicators.length} technical indicators...
                </div>
              )}

              {aiError && (
                <div className="p-3 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-red-700 dark:text-red-300">
                  {aiError}
                </div>
              )}
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleAsk(questionInput);
              }}
              className="p-3 border-t border-slate-200 dark:border-slate-800 flex gap-2"
            >
              <input
                type="text"
                value={questionInput}
                onChange={(e) => setQuestionInput(e.target.value)}
                placeholder="Ask about evidence, conflicts, or next steps..."
                className="flex-1 px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
              <button
                type="submit"
                disabled={askingAi || !questionInput.trim()}
                aria-label="Send question to investigator assistant"
                className="px-3 py-2 rounded-lg bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50 transition-colors"
              >
                <Send className="w-3.5 h-3.5" />
              </button>
            </form>
          </div>
        </div>
        )}
      </div>
    </div>
  );
};
