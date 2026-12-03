import React, { useState } from 'react';
import {
  Activity,
  AlertCircle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  ExternalLink,
  Globe,
  Lock,
  RotateCw,
  Search,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import type {
  DetectionLayer,
  IndicatorCategory,
  InvestigationRecord,
  TechnicalIndicator,
} from '../types/phishguard.ts';
import { CategorySlideBar } from './CategorySlideBar.tsx';
import { InteractiveUrlAnatomy } from './InteractiveUrlAnatomy.tsx';
import { RiskGauge } from './RiskGauge.tsx';

interface ScannerAndAnalysisViewProps {
  mode: 'scanner' | 'domain' | 'analysis';
  activeInvestigation: InvestigationRecord | null;
  scanning: boolean;
  scanStageIndex: number;
  onScan: (payload: {
    url: string;
    liveBehaviourInspection: boolean;
    allowVirusTotalSubmission: boolean;
    initialHypothesis: string;
  }) => void;
  onNavigate: (tab: string) => void;
}

const SCAN_STAGES = [
  'Layer 1: Parsing URL structure, encoding & homographs',
  'Layer 2: Resolving DNS, RDAP registration & TLS certificate',
  'Layer 3: Evaluating website behaviour & SSRF boundaries',
  'Layer 4: Querying configured Threat Intelligence providers',
  'Layer 5: Computing deduplicated score, hints & final verdict',
];

const QUICK_TEST_URLS = [
  { label: 'Legitimate (Google)', url: 'https://www.google.com/accounts' },
  { label: 'Lookalike (PayPal fixture)', url: 'https://login-paypa1-security.example/signin/verify' },
  { label: 'Subdomain Stuffing', url: 'https://accounts.google.com.security-verify-session.example/auth/login' },
  { label: 'IP-Literal Login', url: 'http://198.51.100.42/banking/login.php?verify=account' },
];

function severityBadgeText(sev: TechnicalIndicator['severity']): string {
  switch (sev) {
    case 'critical':
      return 'text-red-700 dark:text-red-400';
    case 'high':
      return 'text-orange-700 dark:text-orange-400';
    case 'medium':
      return 'text-amber-700 dark:text-amber-400';
    case 'low':
      return 'text-sky-700 dark:text-sky-400';
    default:
      return 'text-emerald-700 dark:text-emerald-400';
  }
}

export const ScannerAndAnalysisView: React.FC<ScannerAndAnalysisViewProps> = ({
  mode,
  activeInvestigation,
  scanning,
  scanStageIndex,
  onScan,
  onNavigate,
}) => {
  const [urlInput, setUrlInput] = useState('');
  const [liveInspection, setLiveInspection] = useState(false);
  const [allowVtSubmit, setAllowVtSubmit] = useState(false);
  const [initialHypothesis, setInitialHypothesis] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'all' | IndicatorCategory>('all');
  const [layerFilter, setLayerFilter] = useState<'all' | DetectionLayer>('all');
  const [indicatorSearch, setIndicatorSearch] = useState('');
  const [expandedInd, setExpandedInd] = useState<string | null>(null);
  const [copiedDefanged, setCopiedDefanged] = useState(false);
  const [sectionCategory, setSectionCategory] = useState<
    'all' | 'layers' | 'infrastructure' | 'threat_intel' | 'ledger'
  >('all');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim() || scanning) return;
    onScan({
      url: urlInput.trim(),
      liveBehaviourInspection: liveInspection,
      allowVirusTotalSubmission: allowVtSubmit,
      initialHypothesis: initialHypothesis.trim(),
    });
  };

  const handleCopyDefanged = async (rawUrl: string) => {
    const defanged = rawUrl
      .replace(/^https:/i, 'hxxps:')
      .replace(/^http:/i, 'hxxp:')
      .replace(/\./g, '[.]');
    try {
      await navigator.clipboard.writeText(defanged);
      setCopiedDefanged(true);
      setTimeout(() => setCopiedDefanged(false), 2000);
    } catch {
      // Clipboard fallback ignored if blocked by browser context
    }
  };

  const filteredIndicators = (activeInvestigation?.indicators ?? []).filter((ind) => {
    if (categoryFilter !== 'all' && ind.category !== categoryFilter) return false;
    if (layerFilter !== 'all' && ind.layer !== layerFilter) return false;
    if (indicatorSearch.trim()) {
      const q = indicatorSearch.toLowerCase();
      return (
        ind.title.toLowerCase().includes(q) ||
        ind.description.toLowerCase().includes(q) ||
        ind.source.toLowerCase().includes(q) ||
        ind.id.toLowerCase().includes(q)
      );
    }
    return true;
  });

  return (
    <div className="space-y-6">
      {/* URL Scanner Form */}
      {(mode === 'scanner' || !activeInvestigation) && (
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-6">
          <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-2 mb-4">
            <div>
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-50">
                Multi-Layer URL & Phishing Scanner
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Inspects URL structure, DNS/RDAP/TLS infrastructure, SSRF-safe HTTP behaviour, Threat Intelligence feeds, and local heuristics.
              </p>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="flex flex-col sm:flex-row gap-3">
              <div className="relative flex-1">
                <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="Enter target URL (e.g., https://login-paypa1-security.example/signin)"
                  aria-label="Target URL to analyze"
                  className="w-full pl-10 pr-4 py-2.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>
              <button
                type="submit"
                disabled={scanning || !urlInput.trim()}
                className="px-5 py-2.5 text-sm font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                {scanning ? 'Analyzing Target...' : 'Analyze URL'}
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <label className="flex items-start gap-2.5 p-3 rounded-lg border border-slate-200 dark:border-slate-800 cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50">
                <input
                  type="checkbox"
                  checked={liveInspection}
                  onChange={(e) => setLiveInspection(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 text-sky-600 focus:ring-sky-500"
                />
                <span>
                  <span className="font-medium text-slate-800 dark:text-slate-200 block">
                    Enable Safe Live HTTP & Redirect Inspection (Layer 3)
                  </span>
                  <span className="text-slate-500 dark:text-slate-400">
                    Traces redirects & checks HTML login forms server-side with strict SSRF IP blocking. No scripts are executed.
                  </span>
                </span>
              </label>

              <label className="flex items-start gap-2.5 p-3 rounded-lg border border-slate-200 dark:border-slate-800 cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50">
                <input
                  type="checkbox"
                  checked={allowVtSubmit}
                  onChange={(e) => setAllowVtSubmit(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 text-sky-600 focus:ring-sky-500"
                />
                <span>
                  <span className="font-medium text-slate-800 dark:text-slate-200 block">
                    Allow Active VirusTotal URL Submission (if unindexed)
                  </span>
                  <span className="text-slate-500 dark:text-slate-400">
                    Disabled by default. Automatically blocked if URL contains tokens, passwords, or session parameters.
                  </span>
                </span>
              </label>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Optional Initial Investigator Hypothesis
              </label>
              <input
                type="text"
                value={initialHypothesis}
                onChange={(e) => setInitialHypothesis(e.target.value)}
                placeholder="e.g., This website may be impersonating a banking institution to harvest credentials."
                className="w-full px-3.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1 text-xs text-slate-500 dark:text-slate-400">
              <span>Sample targets:</span>
              {QUICK_TEST_URLS.map((sample) => (
                <button
                  key={sample.label}
                  type="button"
                  onClick={() => setUrlInput(sample.url)}
                  className="px-2.5 py-1 rounded-md bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors whitespace-nowrap"
                >
                  {sample.label}
                </button>
              ))}
            </div>
          </form>

          {scanning && (
            <div className="mt-5 pt-5 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
              <div className="flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-300">
                <span>Executing 5-Layer Detection Pipeline...</span>
                <span className="font-mono tabular-nums">
                  Stage {Math.min(scanStageIndex + 1, SCAN_STAGES.length)} / {SCAN_STAGES.length}
                </span>
              </div>
              <div className="w-full h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                <div
                  className="h-full bg-sky-600 transition-transform duration-300 origin-left"
                  style={{
                    transform: `scaleX(${Math.min(1, (scanStageIndex + 1) / SCAN_STAGES.length)})`,
                  }}
                />
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-5 gap-2 text-[11px]">
                {SCAN_STAGES.map((label, idx) => (
                  <div
                    key={label}
                    className={`p-2 rounded-lg border ${
                      idx <= scanStageIndex
                        ? 'border-sky-500/40 bg-sky-50/50 dark:bg-sky-950/30 text-sky-700 dark:text-sky-300'
                        : 'border-slate-200 dark:border-slate-800 text-slate-400'
                    }`}
                  >
                    {label}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {mode === 'scanner' && urlInput.trim() && (
        <InteractiveUrlAnatomy url={urlInput} title="Live Pre-Scan URL Anatomy" />
      )}

      {!activeInvestigation && !scanning && (
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-10 text-center">
          <Shield className="w-10 h-10 mx-auto text-slate-400 mb-3" />
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-50">
            No Investigation Selected
          </h3>
          <p className="text-sm text-slate-600 dark:text-slate-400 max-w-lg mx-auto mt-1">
            Submit a URL above to execute the 5-layer detection engine, or select a completed case from Investigation History.
          </p>
        </div>
      )}

      {activeInvestigation && (
        <>
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <p className="text-[11px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                Forensic Categories
              </p>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Switch between all telemetry or isolate a specific forensic category.
              </p>
            </div>
            <CategorySlideBar
              layoutGroupId="scanner-category-bar"
              ariaLabel="Forensic telemetry categories"
              value={sectionCategory}
              onChange={setSectionCategory}
              options={[
                { id: 'all', label: 'All Categories' },
                { id: 'layers', label: 'Score & Layers' },
                { id: 'infrastructure', label: 'DNS, RDAP & TLS' },
                { id: 'threat_intel', label: 'TI & Behaviour' },
                {
                  id: 'ledger',
                  label: 'Indicator Ledger',
                  count: activeInvestigation.indicators.length,
                },
              ]}
            />
          </div>

          {/* Risk Overview & Layer Contributions */}
          {(sectionCategory === 'all' || sectionCategory === 'layers') && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 mb-2">
                  <span className="font-mono">{activeInvestigation.id}</span>
                  <span>Confidence: {activeInvestigation.riskAssessment.confidence}</span>
                </div>
                <RiskGauge
                  score={activeInvestigation.riskAssessment.score}
                  classification={activeInvestigation.riskAssessment.classification}
                />
              </div>
              <div className="mt-4 pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-slate-500 dark:text-slate-400">Final Verdict</span>
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    {activeInvestigation.finalAssessment.verdict}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-500 dark:text-slate-400">TI Providers Queried</span>
                  <span className="font-mono tabular-nums text-slate-800 dark:text-slate-200">
                    {activeInvestigation.riskAssessment.sourceCoverage.queriedSuccessfully} /{' '}
                    {activeInvestigation.riskAssessment.sourceCoverage.totalProviders} (
                    {activeInvestigation.riskAssessment.sourceCoverage.reportingMatches} matches)
                  </span>
                </div>
                <p className="text-slate-600 dark:text-slate-400 pt-1 leading-relaxed">
                  {activeInvestigation.riskAssessment.confidenceExplanation}
                </p>
              </div>
            </div>

            <div className="lg:col-span-8 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 flex flex-col justify-between">
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                      Detection Layer Score Contributions & Target Telemetry
                    </h3>
                    <p className="text-xs font-mono text-slate-500 dark:text-slate-400 break-all mt-0.5">
                      {activeInvestigation.normalizedUrl}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleCopyDefanged(activeInvestigation.normalizedUrl)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                    >
                      {copiedDefanged ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedDefanged ? 'Copied Defanged' : 'Defang & Copy IOC'}</span>
                    </button>
                    {!activeInvestigation.websiteBehaviour.inspected && (
                      <button
                        type="button"
                        disabled={scanning}
                        onClick={() =>
                          onScan({
                            url: activeInvestigation.submittedUrl,
                            liveBehaviourInspection: true,
                            allowVirusTotalSubmission: false,
                            initialHypothesis: '',
                          })
                        }
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap"
                      >
                        <RotateCw className="w-3.5 h-3.5" />
                        <span>Run Live HTTP Check</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => onNavigate('insights')}
                      className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                    >
                      Investigator Insights
                    </button>
                    <button
                      type="button"
                      onClick={() => onNavigate('assessment')}
                      className="px-3 py-1.5 text-xs font-medium rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90 transition-opacity whitespace-nowrap"
                    >
                      Final Assessment
                    </button>
                  </div>
                </div>

                <div className="space-y-2">
                  <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                    <span>Click any layer below to filter technical indicators</span>
                    {layerFilter !== 'all' && (
                      <button
                        type="button"
                        onClick={() => setLayerFilter('all')}
                        className="font-medium text-sky-600 dark:text-sky-400 hover:underline"
                      >
                        Clear layer filter ({layerFilter})
                      </button>
                    )}
                  </div>
                  {activeInvestigation.riskAssessment.layerContributions.map((lc) => {
                    const widthPct = Math.min(100, Math.abs(lc.points));
                    const isPos = lc.points > 0;
                    const isNeg = lc.points < 0;
                    const isSelected = layerFilter === lc.layer;
                    return (
                      <button
                        key={lc.layer}
                        type="button"
                        onClick={() =>
                          setLayerFilter((prev) => (prev === lc.layer ? 'all' : lc.layer))
                        }
                        className={`w-full text-left p-2 rounded-lg border transition-colors space-y-1 ${
                          isSelected
                            ? 'border-sky-500 bg-sky-50/70 dark:bg-sky-950/30'
                            : 'border-transparent hover:bg-slate-50 dark:hover:bg-slate-800/40'
                        }`}
                      >
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-medium text-slate-700 dark:text-slate-300">
                            {lc.layer}{' '}
                            <span className="text-slate-400 font-normal">
                              ({lc.indicatorCount} indicator{lc.indicatorCount === 1 ? '' : 's'})
                            </span>
                          </span>
                          <span
                            className={`font-mono tabular-nums font-semibold ${
                              isPos
                                ? 'text-red-600 dark:text-red-400'
                                : isNeg
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : 'text-slate-500'
                            }`}
                          >
                            {lc.points > 0 ? `+${lc.points}` : lc.points} pts
                          </span>
                        </div>
                        <div className="w-full h-2 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                          <div
                            className={`h-full rounded-full ${
                              isPos
                                ? 'bg-red-500'
                                : isNeg
                                  ? 'bg-emerald-500'
                                  : 'bg-slate-400'
                            }`}
                            style={{ width: `${lc.points === 0 ? 0 : Math.max(4, widthPct)}%` }}
                          />
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {activeInvestigation.riskAssessment.missingChecks.length > 0 && (
                <div className="mt-4 pt-3 border-t border-slate-200 dark:border-slate-800 text-xs text-amber-700 dark:text-amber-400">
                  <span className="font-semibold">Coverage Gaps: </span>
                  {activeInvestigation.riskAssessment.missingChecks.join(' · ')}
                </div>
              )}
            </div>
          </div>
          )}

          {/* Interactive URL Anatomy of Investigated Target */}
          {(sectionCategory === 'all' || sectionCategory === 'layers') && (
            <InteractiveUrlAnatomy
              url={activeInvestigation.normalizedUrl}
              title="Target URL Segment Inspection"
            />
          )}

          {/* Domain, DNS, RDAP, TLS & Behaviour Panels */}
          {(mode === 'domain' || mode === 'scanner' || mode === 'analysis') &&
            (sectionCategory === 'all' ||
              sectionCategory === 'infrastructure' ||
              sectionCategory === 'threat_intel') && (
            <div
              className={`grid grid-cols-1 ${
                sectionCategory === 'all' ? 'lg:grid-cols-2' : ''
              } gap-6`}
            >
              {/* Layer 1 & 2: Domain, RDAP & TLS */}
              {(sectionCategory === 'all' || sectionCategory === 'infrastructure') && (
              <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
                    <Globe className="w-4 h-4 text-sky-600 dark:text-sky-400" />
                    <span>Domain, DNS, RDAP & TLS Infrastructure</span>
                  </h3>
                  <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                    {activeInvestigation.analyzedDomain}
                  </span>
                </div>

                <dl className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  <div className="py-2.5 flex justify-between gap-4">
                    <dt className="text-slate-500 dark:text-slate-400">URL Structure Metrics</dt>
                    <dd className="font-mono tabular-nums text-right text-slate-800 dark:text-slate-200">
                      Len {activeInvestigation.urlStructure.urlLength} · Subdomains{' '}
                      {activeInvestigation.urlStructure.subdomainCount} · %Enc{' '}
                      {activeInvestigation.urlStructure.percentEncodingCount}
                    </dd>
                  </div>
                  <div className="py-2.5 flex justify-between gap-4">
                    <dt className="text-slate-500 dark:text-slate-400">Public Resolved IPs</dt>
                    <dd className="font-mono tabular-nums text-right text-slate-800 dark:text-slate-200">
                      {activeInvestigation.domainAnalysis.publicIps.join(', ') ||
                        activeInvestigation.domainAnalysis.dnsError ||
                        'None'}
                    </dd>
                  </div>
                  <div className="py-2.5 flex justify-between gap-4">
                    <dt className="text-slate-500 dark:text-slate-400">DNS Mail Auth (SPF / DMARC)</dt>
                    <dd className="text-right text-slate-800 dark:text-slate-200">
                      SPF: {activeInvestigation.domainAnalysis.hasSpf ? 'Present' : 'Absent'} · DMARC:{' '}
                      {activeInvestigation.domainAnalysis.hasDmarc ? 'Present' : 'Absent'}
                    </dd>
                  </div>
                  <div className="py-2.5 flex justify-between gap-4">
                    <dt className="text-slate-500 dark:text-slate-400">
                      Domain Registration Date (RDAP)
                    </dt>
                    <dd className="font-mono tabular-nums text-right text-slate-800 dark:text-slate-200">
                      {activeInvestigation.domainAnalysis.rdapAvailable &&
                      activeInvestigation.domainAnalysis.domainRegisteredAt
                        ? `${activeInvestigation.domainAnalysis.domainRegisteredAt.slice(0, 10)} (${activeInvestigation.domainAnalysis.domainAgeDays}d)`
                        : activeInvestigation.domainAnalysis.rdapError || 'Unavailable'}
                    </dd>
                  </div>
                  <div className="py-2.5 flex justify-between gap-4">
                    <dt className="text-slate-500 dark:text-slate-400">Registrar</dt>
                    <dd className="text-right text-slate-800 dark:text-slate-200">
                      {activeInvestigation.domainAnalysis.registrar || 'Unavailable'}
                    </dd>
                  </div>
                  <div className="py-2.5 flex justify-between gap-4">
                    <dt className="text-slate-500 dark:text-slate-400">
                      TLS Certificate Issuance (Distinct)
                    </dt>
                    <dd className="font-mono tabular-nums text-right text-slate-800 dark:text-slate-200">
                      {activeInvestigation.domainAnalysis.tlsInspected
                        ? `${activeInvestigation.domainAnalysis.tlsValid ? 'Trusted' : 'Untrusted'} · Issued ${activeInvestigation.domainAnalysis.tlsValidFrom?.slice(0, 10) ?? 'N/A'}`
                        : activeInvestigation.domainAnalysis.tlsError || 'Not inspected'}
                    </dd>
                  </div>
                  {activeInvestigation.domainAnalysis.tlsIssuer && (
                    <div className="py-2.5 flex justify-between gap-4">
                      <dt className="text-slate-500 dark:text-slate-400">TLS Issuer</dt>
                      <dd className="text-right text-slate-800 dark:text-slate-200">
                        {activeInvestigation.domainAnalysis.tlsIssuer}
                      </dd>
                    </div>
                  )}
                </dl>
              </div>
              )}

              {/* Layer 3 & 4: Website Behaviour + TI Feed Summary */}
              {(sectionCategory === 'all' || sectionCategory === 'threat_intel') && (
              <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
                    <Activity className="w-4 h-4 text-sky-600 dark:text-sky-400" />
                    <span>Website Behaviour & Threat Intelligence</span>
                  </h3>
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    {activeInvestigation.websiteBehaviour.inspected ? 'Live Inspected' : 'Static / Safe Mode'}
                  </span>
                </div>

                {activeInvestigation.websiteBehaviour.inspected ? (
                  <div className="space-y-2 text-xs">
                    <div className="flex justify-between">
                      <span className="text-slate-500 dark:text-slate-400">HTTP Status / Redirects</span>
                      <span className="font-mono tabular-nums text-slate-800 dark:text-slate-200">
                        HTTP {activeInvestigation.websiteBehaviour.httpStatus ?? '—'} ·{' '}
                        {activeInvestigation.websiteBehaviour.redirectChain.length} hop(s)
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500 dark:text-slate-400">Final Destination Domain</span>
                      <span className="font-mono text-slate-800 dark:text-slate-200">
                        {activeInvestigation.websiteBehaviour.finalDomain}
                        {activeInvestigation.websiteBehaviour.crossDomainRedirect && ' (Cross-Domain!)'}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500 dark:text-slate-400">Page Title / Password Form</span>
                      <span className="text-slate-800 dark:text-slate-200 truncate max-w-xs">
                        {activeInvestigation.websiteBehaviour.pageTitle || 'No title'} ·{' '}
                        {activeInvestigation.websiteBehaviour.hasPasswordInput
                          ? 'Password input present'
                          : 'No password input'}
                      </span>
                    </div>
                  </div>
                ) : (
                  <p className="text-xs text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-slate-950 p-3 rounded-lg border border-slate-200 dark:border-slate-800 flex items-center gap-2">
                    <Lock className="w-3.5 h-3.5 shrink-0" />
                    <span>{activeInvestigation.websiteBehaviour.skippedReason}</span>
                  </p>
                )}

                <div className="pt-2 border-t border-slate-200 dark:border-slate-800 divide-y divide-slate-200 dark:divide-slate-800">
                  {activeInvestigation.intelligenceResults
                    .filter((r) => r.status !== 'NOT CONFIGURED')
                    .map((r) => (
                    <div key={r.providerId} className="py-2.5 flex items-start justify-between gap-3 text-xs">
                      <div className="min-w-0">
                        <p className="font-medium text-slate-800 dark:text-slate-200">
                          {r.providerName}
                          <span className="ml-2 font-normal text-slate-500 dark:text-slate-400">
                            · {r.status}
                          </span>
                        </p>
                        <p className="text-slate-600 dark:text-slate-400 mt-0.5 leading-relaxed">
                          {r.summary}
                        </p>
                      </div>
                      <span
                        className={`font-mono tabular-nums font-semibold shrink-0 ${
                          r.threatMatches > 0
                            ? 'text-red-600 dark:text-red-400'
                            : r.verdict === 'error'
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-slate-600 dark:text-slate-300'
                        }`}
                      >
                        {r.threatMatches} hit{r.threatMatches === 1 ? '' : 's'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
              )}
            </div>
          )}

          {/* Expandable Evidence Indicators */}
          {(sectionCategory === 'all' || sectionCategory === 'ledger') && (
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                  Technical Evidence & Indicator Ledger
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Every indicator preserves layer attribution, raw vs. deduplicated weight, and observation timestamp.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={indicatorSearch}
                  onChange={(e) => setIndicatorSearch(e.target.value)}
                  placeholder="Filter indicators..."
                  className="px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
                <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg text-xs">
                  {(
                    [
                      ['all', 'All'],
                      ['confirmed_intel', 'Confirmed TI'],
                      ['technical_high', 'High Tech'],
                      ['negative_contradictory', 'Contradictory'],
                    ] as const
                  ).map(([val, lbl]) => (
                    <button
                      key={val}
                      type="button"
                      onClick={() => setCategoryFilter(val)}
                      className={`px-2.5 py-1 rounded-md font-medium transition-colors whitespace-nowrap ${
                        categoryFilter === val
                          ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-50 shadow-xs'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                      }`}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {filteredIndicators.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
                No technical indicators match the active filter.
              </div>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredIndicators.map((ind) => {
                  const open = expandedInd === ind.id;
                  return (
                    <div key={ind.id} className="p-4 hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <div className="flex items-start justify-between gap-4">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs">
                            <span className="font-mono font-semibold text-slate-700 dark:text-slate-200">
                              {ind.id}
                            </span>
                            <span className={`font-semibold uppercase ${severityBadgeText(ind.severity)}`}>
                              {ind.severity}
                            </span>
                            <span className="text-slate-400">·</span>
                            <span className="text-slate-600 dark:text-slate-400">{ind.layer}</span>
                            <span className="text-slate-400">·</span>
                            <span className="text-slate-500 dark:text-slate-400">{ind.source}</span>
                            {ind.deduplicated && (
                              <>
                                <span className="text-slate-400">·</span>
                                <span className="text-sky-600 dark:text-sky-400">
                                  Deduplicated corroboration
                                </span>
                              </>
                            )}
                          </div>
                          <h4 className="text-sm font-medium text-slate-900 dark:text-slate-100 mt-1">
                            {ind.title}
                          </h4>
                          <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5 leading-relaxed">
                            {ind.description}
                          </p>
                        </div>

                        <div className="flex items-center gap-3 shrink-0">
                          <span
                            className={`text-xs font-mono tabular-nums font-semibold ${
                              ind.weightApplied > 0
                                ? 'text-red-600 dark:text-red-400'
                                : ind.weightApplied < 0
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : 'text-slate-500'
                            }`}
                          >
                            {ind.weightApplied > 0 ? `+${ind.weightApplied}` : ind.weightApplied} pts
                          </span>
                          <button
                            type="button"
                            onClick={() => setExpandedInd(open ? null : ind.id)}
                            aria-label={`Toggle details for ${ind.id}`}
                            className="p-1.5 rounded-md text-slate-500 hover:bg-slate-200/60 dark:hover:bg-slate-700/60"
                          >
                            {open ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                          </button>
                        </div>
                      </div>

                      {open && (
                        <div className="mt-3 pt-3 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400 grid grid-cols-1 sm:grid-cols-3 gap-2 font-mono">
                          <div>Code: {ind.code}</div>
                          <div>Raw Weight: {ind.rawWeight} pts</div>
                          <div>Observed: {new Date(ind.observedAt).toLocaleString()}</div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
          )}
        </>
      )}
    </div>
  );
};

export { AlertCircle, CheckCircle2, ExternalLink, ShieldAlert };
