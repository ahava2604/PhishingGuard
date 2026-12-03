import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  KeyRound,
  Lock,
  Radar,
  RefreshCw,
  Settings,
  ShieldAlert,
  Trash2,
  Wrench,
  XCircle,
} from 'lucide-react';
import type {
  ApiHealthLog,
  IntelligenceResult,
  InvestigationRecord,
  ProviderId,
  ProviderStatusLabel,
  ProviderStatusSummary,
} from '../types/phishguard.ts';
import { CategorySlideBar } from './CategorySlideBar.tsx';
import { ProviderLogo } from './ProviderLogo.tsx';

interface AuditFinding {
  area: string;
  diagnosis: string;
  remediation: string;
  status: string;
}

export interface LiveProbeResult {
  target: string;
  domain: string;
  resolvedPublicIps: string[];
  results: IntelligenceResult[];
}

interface ThreatSourcesViewProps {
  providers: ProviderStatusSummary[];
  logs: ApiHealthLog[];
  activeInvestigation: InvestigationRecord | null;
  auditFindings: AuditFinding[];
  testingProviderId: ProviderId | null;
  refreshingAll: boolean;
  probing: boolean;
  probeResult: LiveProbeResult | null;
  adminState: {
    requiresClaim: boolean;
    envPassConfigured: boolean;
    authenticated: boolean;
  };
  onTestProvider: (id: ProviderId) => Promise<void> | void;
  onRefreshAll: () => void;
  onProbeTarget: (target: string) => Promise<void>;
  onNavigateToConfig: () => void;
  onClaimAdmin: (passcode: string) => Promise<void>;
  onLoginAdmin: (passcode: string) => Promise<void>;
  onSaveProviderKey: (id: ProviderId, apiKey: string) => Promise<boolean>;
  onDeleteProviderKey: (id: ProviderId) => Promise<void>;
  onToggleWebRisk: (enabled: boolean) => Promise<void>;
}

const QUICK_PROBE_TARGETS = ['google.com', 'example.org/login', '198.51.100.42'];

function statusMeta(status: ProviderStatusLabel): {
  textClass: string;
  Icon: React.FC<{ className?: string }>;
} {
  switch (status) {
    case 'CONNECTED':
    case 'AVAILABLE':
      return { textClass: 'text-emerald-600 dark:text-emerald-400', Icon: CheckCircle2 };
    case 'NOT CONFIGURED':
      return { textClass: 'text-amber-600 dark:text-amber-400', Icon: Settings };
    case 'RATE LIMITED':
      return { textClass: 'text-orange-600 dark:text-orange-400', Icon: Clock };
    case 'ERROR':
      return { textClass: 'text-red-600 dark:text-red-400', Icon: XCircle };
    default:
      return { textClass: 'text-slate-500 dark:text-slate-400', Icon: AlertTriangle };
  }
}

export const ThreatSourcesView: React.FC<ThreatSourcesViewProps> = ({
  providers,
  logs,
  activeInvestigation,
  auditFindings,
  testingProviderId,
  refreshingAll,
  probing,
  probeResult,
  adminState,
  onTestProvider,
  onRefreshAll,
  onProbeTarget,
  onNavigateToConfig,
  onClaimAdmin,
  onLoginAdmin,
  onSaveProviderKey,
  onDeleteProviderKey,
  onToggleWebRisk,
}) => {
  const [expandedId, setExpandedId] = useState<ProviderId | null>(null);
  const [configuringId, setConfiguringId] = useState<ProviderId | null>(null);
  const [showAudit, setShowAudit] = useState(false);
  const [probeInput, setProbeInput] = useState('');
  const [logStatusFilter, setLogStatusFilter] = useState<'ALL' | 'CONNECTED' | 'ISSUES'>('ALL');
  const [logProviderFilter, setLogProviderFilter] = useState<string>('ALL');

  const [passcode, setPasscode] = useState('');
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [keyDrafts, setKeyDrafts] = useState<Record<string, string>>({});
  const [savingId, setSavingId] = useState<ProviderId | null>(null);
  const [sourceCategory, setSourceCategory] = useState<
    'all' | 'keyless' | 'api_keys' | 'probe' | 'logs'
  >('all');

  const activeProviders = providers.filter((p) => p.configured);
  const keylessProviders = activeProviders.filter((p) => !p.requiresApiKey);
  const apiKeyProviders = activeProviders.filter((p) => p.requiresApiKey);
  const filteredProviders =
    sourceCategory === 'keyless'
      ? keylessProviders
      : sourceCategory === 'api_keys'
        ? apiKeyProviders
        : activeProviders;
  const visibleLogs = useMemo(() => {
    return logs
      .filter((l) => l.status !== 'NOT CONFIGURED')
      .filter((l) => {
        if (logStatusFilter === 'CONNECTED' && l.status !== 'CONNECTED') return false;
        if (logStatusFilter === 'ISSUES' && l.status === 'CONNECTED') return false;
        if (logProviderFilter !== 'ALL' && l.providerId !== logProviderFilter) return false;
        return true;
      });
  }, [logs, logStatusFilter, logProviderFilter]);

  const healthyCount = activeProviders.filter(
    (p) => p.status === 'CONNECTED' || p.status === 'AVAILABLE'
  ).length;
  const latencies = activeProviders
    .map((p) => p.responseTimeMs)
    .filter((ms): ms is number => ms !== null);
  const avgLatencyMs =
    latencies.length > 0
      ? Math.round(latencies.reduce((sum, ms) => sum + ms, 0) / latencies.length)
      : null;

  const queriedInActive = activeInvestigation
    ? activeInvestigation.riskAssessment.sourceCoverage.queriedSuccessfully
    : 0;
  const matchedInActive = activeInvestigation
    ? activeInvestigation.riskAssessment.sourceCoverage.reportingMatches
    : 0;

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passcode.trim()) return;
    setAuthBusy(true);
    setAuthError(null);
    try {
      if (adminState.requiresClaim) {
        await onClaimAdmin(passcode);
      } else {
        await onLoginAdmin(passcode);
      }
      setPasscode('');
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSaveAndTest = async (id: ProviderId) => {
    const val = (keyDrafts[id] || '').trim();
    if (!val) return;
    setSavingId(id);
    try {
      const saved = await onSaveProviderKey(id, val);
      if (saved) {
        setKeyDrafts((prev) => ({ ...prev, [id]: '' }));
        await onTestProvider(id);
      }
    } finally {
      setSavingId(null);
    }
  };

  const handleProbeSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!probeInput.trim() || probing) return;
    await onProbeTarget(probeInput.trim());
  };

  const renderProviderRow = (p: ProviderStatusSummary) => {
    const { textClass, Icon } = statusMeta(p.status);
    const isExpanded = expandedId === p.id;
    const isConfiguring = configuringId === p.id;
    const probeMatch = probeResult?.results.find((r) => r.providerId === p.id);
    const activeResult =
      probeMatch ??
      activeInvestigation?.intelligenceResults.find((r) => r.providerId === p.id);

    const configLabel = !p.requiresApiKey
      ? 'Keyless Live Feed'
      : `Configured (${p.configSource}: ${p.maskedHint})`;

    return (
      <div key={p.id} className="p-5">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="flex items-start gap-3.5">
            <div className="p-2.5 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 shrink-0">
              <ProviderLogo providerId={p.id} className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                  {p.name}
                </h3>
                <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${textClass}`}>
                  <Icon className="w-3.5 h-3.5" />
                  {p.status}
                </span>
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  · {configLabel}
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                {p.roleDescription}
              </p>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 mt-2 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                <span>Requests: {p.requestsPerformed}</span>
                <span aria-hidden="true">·</span>
                <span>Latency: {p.responseTimeMs !== null ? `${p.responseTimeMs} ms` : '—'}</span>
                <span aria-hidden="true">·</span>
                <span>
                  Last Success:{' '}
                  {p.lastSuccessfulCheck
                    ? new Date(p.lastSuccessfulCheck).toLocaleString()
                    : 'Never'}
                </span>
                {p.feedStats && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="text-slate-700 dark:text-slate-300">{p.feedStats}</span>
                  </>
                )}
                {activeResult && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span
                      className={`font-semibold ${
                        activeResult.threatMatches > 0
                          ? 'text-red-600 dark:text-red-400'
                          : 'text-slate-800 dark:text-slate-200'
                      }`}
                    >
                      {probeMatch ? 'Probe Hits' : 'Active Scan Hits'}: {activeResult.threatMatches}
                    </span>
                  </>
                )}
              </div>
              {probeMatch && (
                <p className="mt-1.5 text-xs text-sky-700 dark:text-sky-300">
                  {probeMatch.summary}
                </p>
              )}
              {p.lastError && (
                <p className="mt-1.5 text-xs text-red-600 dark:text-red-400 flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                  <span>{p.lastError}</span>
                </p>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {p.requiresApiKey && (
              <button
                type="button"
                onClick={() => setConfiguringId(isConfiguring ? null : p.id)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
              >
                <KeyRound className="w-3.5 h-3.5" />
                <span>{isConfiguring ? 'Close Key' : 'Update Key'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => onTestProvider(p.id)}
              disabled={testingProviderId === p.id}
              className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              {testingProviderId === p.id ? 'Testing...' : 'Test Connection'}
            </button>
            <button
              type="button"
              onClick={() => setExpandedId(isExpanded ? null : p.id)}
              className="inline-flex items-center gap-1 px-3 py-2 text-xs font-medium rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              <span>Details</span>
              {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            </button>
          </div>
        </div>

        {isConfiguring && p.requiresApiKey && (
          <div className="mt-4 pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
            {!adminState.authenticated ? (
              <div className="space-y-2.5 max-w-xl">
                <div className="flex items-center gap-2 text-xs font-medium text-slate-900 dark:text-slate-100">
                  <Lock className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400" />
                  <span>
                    {adminState.requiresClaim
                      ? 'Create Administrator Passcode (min 8 chars) to manage API keys'
                      : adminState.envPassConfigured
                        ? 'Enter server ADMIN_PASSCODE to manage credentials'
                        : 'Unlock Administrator Session to manage credentials'}
                  </span>
                </div>
                <form onSubmit={handleAuthSubmit} className="flex flex-col sm:flex-row gap-2.5">
                  <input
                    type="password"
                    value={passcode}
                    onChange={(e) => setPasscode(e.target.value)}
                    placeholder={
                      adminState.requiresClaim
                        ? 'Create passcode (min 8 chars)'
                        : 'Enter admin passcode'
                    }
                    className="flex-1 px-3.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                  />
                  <button
                    type="submit"
                    disabled={authBusy || !passcode}
                    className="px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    {authBusy
                      ? 'Verifying...'
                      : adminState.requiresClaim
                        ? 'Set Passcode & Unlock'
                        : 'Unlock Setup'}
                  </button>
                </form>
                {authError && <p className="text-xs text-red-600 dark:text-red-400">{authError}</p>}
              </div>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs">
                  <span className="text-slate-700 dark:text-slate-300">
                    Update <code className="font-mono">{p.keyEnvVar}</code> in encrypted server vault (AES-256-GCM):
                  </span>
                  {p.id === 'google_safe_browsing' && (
                    <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(p.webRiskEnabled)}
                        onChange={(e) => onToggleWebRisk(e.target.checked)}
                        className="rounded border-slate-300 text-sky-600"
                      />
                      <span>Use Google Web Risk v1 (Commercial)</span>
                    </label>
                  )}
                </div>

                <div className="flex flex-col sm:flex-row gap-2.5">
                  <input
                    type="password"
                    autoComplete="off"
                    value={keyDrafts[p.id] ?? ''}
                    onChange={(e) => setKeyDrafts((prev) => ({ ...prev, [p.id]: e.target.value }))}
                    placeholder={`Paste ${p.keyEnvVar} (never exposed to browser)`}
                    className="flex-1 px-3.5 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                  />
                  <button
                    type="button"
                    onClick={() => handleSaveAndTest(p.id)}
                    disabled={savingId === p.id || !(keyDrafts[p.id] ?? '').trim()}
                    className="px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    {savingId === p.id ? 'Saving & Testing...' : 'Save & Test Connection'}
                  </button>
                  {p.configSource === 'vault' && (
                    <button
                      type="button"
                      onClick={() => onDeleteProviderKey(p.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-red-300 dark:border-red-900 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 whitespace-nowrap shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>Remove Key</span>
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {isExpanded && (
          <div className="mt-4 pt-4 border-t border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="space-y-1.5">
              <p className="font-medium text-slate-800 dark:text-slate-200">Endpoint & Quota Telemetry</p>
              <p className="font-mono text-slate-600 dark:text-slate-400 break-all">
                Endpoint: {p.endpoint}
              </p>
              <p className="text-slate-600 dark:text-slate-400">
                Credential Mode:{' '}
                <code className="font-mono">
                  {p.requiresApiKey ? p.keyEnvVar : 'None required (Keyless live feed)'}
                </code>
              </p>
              <p className="text-slate-600 dark:text-slate-400">
                Quota / Status: {p.quotaInfo ?? 'Operational'}
              </p>
              {p.feedStats && (
                <p className="text-slate-600 dark:text-slate-400">
                  Feed Telemetry: {p.feedStats}
                </p>
              )}
              {activeResult && (
                <p className="text-slate-700 dark:text-slate-300 pt-1">
                  Latest Result: {activeResult.summary}
                </p>
              )}
            </div>
            <div className="space-y-1.5">
              <p className="font-medium text-slate-800 dark:text-slate-200">
                {p.requiresApiKey ? 'Provider Configuration' : 'Feed Architecture'}
              </p>
              <ol className="list-decimal list-inside space-y-1 text-slate-600 dark:text-slate-400">
                {p.setupGuide.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ol>
            </div>
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
            Threat Intelligence Sources & Connectivity
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">
            Probe active feeds directly, test individual endpoints, or inspect live diagnostic logs.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => setShowAudit((v) => !v)}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            <Wrench className="w-3.5 h-3.5" />
            <span>{showAudit ? 'Hide System Audit' : 'View Technical Audit'}</span>
          </button>
          <button
            type="button"
            onClick={onNavigateToConfig}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            <Settings className="w-3.5 h-3.5" />
            <span>API Configuration</span>
          </button>
          <button
            type="button"
            onClick={onRefreshAll}
            disabled={refreshingAll}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshingAll ? 'animate-spin' : ''}`} />
            <span>{refreshingAll ? 'Refreshing...' : 'Refresh Sources'}</span>
          </button>
        </div>
      </div>

      {/* Separated 5-Metric Bar */}
      <div className="grid grid-cols-2 lg:grid-cols-5 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Active TI Sources</p>
          <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-50">
            {activeProviders.length}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Enabled feeds & APIs</p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Connected & Healthy</p>
          <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
            {healthyCount} / {activeProviders.length}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Live operational status</p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Avg Response Latency</p>
          <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-50">
            {avgLatencyMs !== null ? `${avgLatencyMs} ms` : '—'}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Across active feeds</p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Queried (Current Scan)</p>
          <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-sky-600 dark:text-sky-400">
            {activeInvestigation ? queriedInActive : '—'}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {activeInvestigation ? 'Completed source checks' : 'No active investigation'}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Reporting Threat Matches</p>
          <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-50">
            {activeInvestigation ? matchedInActive : '—'}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {activeInvestigation && queriedInActive > 0 && matchedInActive === 0
              ? 'Zero matches is a clean finding'
              : 'Confirmed provider hits'}
          </p>
        </div>
      </div>

      {/* Category-Wise Slide Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Filter Threat Intelligence Portal by source category, live prober, or diagnostic logs:
        </p>
        <CategorySlideBar
          layoutGroupId="threat-sources-category-bar"
          ariaLabel="Threat sources categories"
          value={sourceCategory}
          onChange={setSourceCategory}
          options={[
            { id: 'all', label: 'All Modules' },
            { id: 'keyless', label: 'Keyless Live Feeds', count: keylessProviders.length },
            ...(apiKeyProviders.length > 0
              ? [{ id: 'api_keys' as const, label: 'API Key Sources', count: apiKeyProviders.length }]
              : []),
            { id: 'probe', label: 'Live Source Probe' },
            { id: 'logs', label: 'Health Logs', count: visibleLogs.length },
          ]}
        />
      </div>

      {/* Interactive Live Source Probe */}
      {(sourceCategory === 'all' || sourceCategory === 'probe') && (
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div className="flex items-center gap-2">
            <Radar className="w-4 h-4 text-sky-600 dark:text-sky-400 shrink-0" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
              Interactive Live Feed Probe
            </h3>
          </div>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Query any URL, domain, or public IP directly across active sources
          </span>
        </div>

        <form onSubmit={handleProbeSubmit} className="flex flex-col sm:flex-row gap-2.5">
          <input
            type="text"
            value={probeInput}
            onChange={(e) => setProbeInput(e.target.value)}
            placeholder="Enter domain, URL, or IP (e.g., https://www.google.com or 198.51.100.42)"
            aria-label="Live threat feed probe target"
            className="flex-1 px-3.5 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
          />
          <button
            type="submit"
            disabled={probing || !probeInput.trim()}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            {probing ? 'Probing Feeds...' : 'Check Active Sources'}
          </button>
        </form>

        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2 text-slate-500 dark:text-slate-400">
            <span>Quick probe:</span>
            {QUICK_PROBE_TARGETS.map((sample) => (
              <button
                key={sample}
                type="button"
                onClick={() => {
                  setProbeInput(sample);
                  onProbeTarget(sample);
                }}
                disabled={probing}
                className="px-2.5 py-1 rounded-md bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700 font-mono transition-colors whitespace-nowrap"
              >
                {sample}
              </button>
            ))}
          </div>

          {probeResult && (
            <span className="font-mono text-slate-600 dark:text-slate-300">
              Probed: {probeResult.domain}
              {probeResult.resolvedPublicIps.length > 0
                ? ` · Public IP(s): ${probeResult.resolvedPublicIps.join(', ')}`
                : ''}
            </span>
          )}
        </div>
      </div>
      )}

      {showAudit && (
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                Module 1 Technical Audit & Remediation Record
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Root causes verified against codebase inspection and architectural fixes applied.
              </p>
            </div>
            <span className="text-xs font-medium text-emerald-600 dark:text-emerald-400">
              Audit Verified
            </span>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {auditFindings.map((f) => (
              <div key={f.area} className="py-3 first:pt-0 last:pb-0 grid grid-cols-1 md:grid-cols-12 gap-3 text-sm">
                <div className="md:col-span-3 font-medium text-slate-900 dark:text-slate-100">
                  {f.area}
                </div>
                <div className="md:col-span-4 text-slate-600 dark:text-slate-400 text-xs leading-relaxed">
                  {f.diagnosis}
                </div>
                <div className="md:col-span-4 text-slate-700 dark:text-slate-300 text-xs leading-relaxed">
                  {f.remediation}
                </div>
                <div className="md:col-span-1 text-right text-xs font-medium text-emerald-600 dark:text-emerald-400">
                  {f.status}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Active Threat Intelligence Sources */}
      {(sourceCategory === 'all' || sourceCategory === 'keyless' || sourceCategory === 'api_keys') && (
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl divide-y divide-slate-200 dark:divide-slate-800">
        {filteredProviders.map(renderProviderRow)}
      </div>
      )}

      {/* Connection Diagnostics & Error Logs */}
      {(sourceCategory === 'all' || sourceCategory === 'logs') && (
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
              Connection Diagnostics & API Health Logs
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Recorded HTTP statuses, response times, and diagnostic telemetry from live source checks.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={logProviderFilter}
              onChange={(e) => setLogProviderFilter(e.target.value)}
              aria-label="Filter logs by source"
              className="px-2.5 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-800 dark:text-slate-200"
            >
              <option value="ALL">All Active Sources</option>
              {activeProviders.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg text-xs">
              {(
                [
                  ['ALL', 'All'],
                  ['CONNECTED', 'Healthy'],
                  ['ISSUES', 'Errors'],
                ] as const
              ).map(([val, lbl]) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => setLogStatusFilter(val)}
                  className={`px-2.5 py-1 rounded-md font-medium transition-colors whitespace-nowrap ${
                    logStatusFilter === val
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

        {visibleLogs.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No diagnostic entries match the active filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Timestamp</th>
                  <th className="py-2.5 px-4 font-medium">Provider</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">HTTP</th>
                  <th className="py-2.5 px-4 font-medium text-right">Latency</th>
                  <th className="py-2.5 px-4 font-medium">Diagnostic Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {visibleLogs.map((log) => {
                  const meta = statusMeta(log.status);
                  return (
                    <tr key={log.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {new Date(log.checkedAt).toLocaleString()}
                      </td>
                      <td className="py-2.5 px-4 font-medium text-slate-800 dark:text-slate-200 whitespace-nowrap">
                        {log.providerName}
                      </td>
                      <td className={`py-2.5 px-4 font-medium whitespace-nowrap ${meta.textClass}`}>
                        {log.status}
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-600 dark:text-slate-300">
                        {log.httpStatus ?? '—'}
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-600 dark:text-slate-300">
                        {log.responseTimeMs !== null ? `${log.responseTimeMs} ms` : '—'}
                      </td>
                      <td className="py-2.5 px-4 text-slate-600 dark:text-slate-400">
                        {log.errorMessage ?? 'Connection healthy'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      )}
    </div>
  );
};
