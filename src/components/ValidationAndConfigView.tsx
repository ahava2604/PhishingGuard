import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  FlaskConical,
  KeyRound,
  Lock,
  Play,
  Shield,
  Trash2,
  XCircle,
} from 'lucide-react';
import type {
  ProviderId,
  ProviderStatusSummary,
  ValidationSuiteSummary,
} from '../types/phishguard.ts';
import { CategorySlideBar } from './CategorySlideBar.tsx';

interface ValidationSuiteViewProps {
  validationResult: ValidationSuiteSummary | null;
  runningValidation: boolean;
  onRunValidation: () => void;
}

export const ValidationSuiteView: React.FC<ValidationSuiteViewProps> = ({
  validationResult,
  runningValidation,
  onRunValidation,
}) => {
  const [fixtureCategory, setFixtureCategory] = useState<
    'all' | 'impersonation' | 'obfuscation' | 'ti_fixtures' | 'baseline'
  >('all');

  const filteredCases = useMemo(() => {
    if (!validationResult) return [];
    return validationResult.cases.filter((c) => {
      if (fixtureCategory === 'all') return true;
      const cat = c.category.toLowerCase();
      if (fixtureCategory === 'impersonation') {
        return cat.includes('impersonation') || cat.includes('subdomain');
      }
      if (fixtureCategory === 'obfuscation') {
        return cat.includes('ip-literal') || cat.includes('obfuscation');
      }
      if (fixtureCategory === 'ti_fixtures') {
        return cat.includes('phishing') || cat.includes('malware');
      }
      return (
        cat.includes('baseline') ||
        cat.includes('error') ||
        cat.includes('resilience')
      );
    });
  }, [validationResult, fixtureCategory]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
            Detection Engine Validation & Benchmark Suite
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">
            Executes all 10 mandated safe test fixtures (without visiting malicious hosts) and computes Precision, Recall, FPR, and FNR from actual outcomes.
          </p>
        </div>
        <button
          type="button"
          onClick={onRunValidation}
          disabled={runningValidation}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
        >
          <Play className="w-3.5 h-3.5" />
          <span>{runningValidation ? 'Running 10 Test Cases...' : 'Run 10-Case Validation Suite'}</span>
        </button>
      </div>

      {!validationResult ? (
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-10 text-center">
          <FlaskConical className="w-10 h-10 mx-auto text-slate-400 mb-3" />
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-50">
            Validation Benchmark Ready
          </h3>
          <p className="text-sm text-slate-600 dark:text-slate-400 max-w-lg mx-auto mt-1">
            Click "Run 10-Case Validation Suite" to evaluate legitimate domains, lookalikes, subdomain stuffing, IP-literals, percent-encoding, phishing/malware fixtures, invalid URLs, and offline heuristic fallback.
          </p>
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-5 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
            <div className="p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Fixtures Passed</p>
              <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                {validationResult.passedCases} / {validationResult.totalCases}
              </p>
              <p className="mt-1 text-[11px] text-slate-500">
                TP {validationResult.truePositives} · TN {validationResult.trueNegatives} · FP{' '}
                {validationResult.falsePositives} · FN {validationResult.falseNegatives}
              </p>
            </div>
            <div className="p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Observed Precision</p>
              <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-50">
                {validationResult.precision !== null
                  ? `${(validationResult.precision * 100).toFixed(1)}%`
                  : 'N/A'}
              </p>
              <p className="mt-1 text-[11px] text-slate-500">TP / (TP + FP)</p>
            </div>
            <div className="p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Observed Recall</p>
              <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-50">
                {validationResult.recall !== null
                  ? `${(validationResult.recall * 100).toFixed(1)}%`
                  : 'N/A'}
              </p>
              <p className="mt-1 text-[11px] text-slate-500">TP / (TP + FN)</p>
            </div>
            <div className="p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">False Positive Rate</p>
              <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-50">
                {validationResult.falsePositiveRate !== null
                  ? `${(validationResult.falsePositiveRate * 100).toFixed(1)}%`
                  : 'N/A'}
              </p>
              <p className="mt-1 text-[11px] text-slate-500">FP / (FP + TN)</p>
            </div>
            <div className="p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">False Negative Rate</p>
              <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-50">
                {validationResult.falseNegativeRate !== null
                  ? `${(validationResult.falseNegativeRate * 100).toFixed(1)}%`
                  : 'N/A'}
              </p>
              <p className="mt-1 text-[11px] text-slate-500">FN / (FN + TP)</p>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Filter benchmark fixtures by attack/evaluation category:
            </p>
            <CategorySlideBar
              layoutGroupId="validation-category-bar"
              ariaLabel="Validation benchmark categories"
              value={fixtureCategory}
              onChange={setFixtureCategory}
              options={[
                { id: 'all', label: 'All Fixtures', count: validationResult.cases.length },
                { id: 'impersonation', label: 'Brand & Subdomain', count: 2 },
                { id: 'obfuscation', label: 'IP & Obfuscation', count: 2 },
                { id: 'ti_fixtures', label: 'TI Fixtures', count: 2 },
                { id: 'baseline', label: 'Baseline & Resilience', count: 4 },
              ]}
            />
          </div>

          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <tr>
                    <th className="py-3 px-4 font-medium">Case</th>
                    <th className="py-3 px-4 font-medium">Safe Fixture Input</th>
                    <th className="py-3 px-4 font-medium">Score</th>
                    <th className="py-3 px-4 font-medium">Actual Verdict</th>
                    <th className="py-3 px-4 font-medium">Result</th>
                    <th className="py-3 px-4 font-medium">Notes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {filteredCases.map((c) => (
                    <tr key={c.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span className="font-mono font-semibold text-slate-800 dark:text-slate-200 block">
                          {c.id} · {c.name}
                        </span>
                        <span className="text-[11px] text-slate-500">{c.category}</span>
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-slate-600 dark:text-slate-400 max-w-xs break-all">
                        {c.inputUrl}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                        {c.riskScore}/100
                      </td>
                      <td className="py-3 px-4 font-medium text-slate-800 dark:text-slate-200 whitespace-nowrap">
                        {c.actualVerdict}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        {c.passedExpectation ? (
                          <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-semibold">
                            <CheckCircle2 className="w-3.5 h-3.5" /> PASS
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400 font-semibold">
                            <XCircle className="w-3.5 h-3.5" /> FAIL
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-slate-600 dark:text-slate-400">{c.notes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};

interface AdminApiConfigViewProps {
  providers: ProviderStatusSummary[];
  adminState: {
    requiresClaim: boolean;
    envPassConfigured: boolean;
    authenticated: boolean;
  };
  onClaimAdmin: (passcode: string) => Promise<void>;
  onLoginAdmin: (passcode: string) => Promise<void>;
  onLogoutAdmin: () => Promise<void>;
  onSaveProviderKey: (id: ProviderId, apiKey: string) => Promise<boolean | void>;
  onDeleteProviderKey: (id: ProviderId) => Promise<void>;
  onToggleWebRisk: (enabled: boolean) => Promise<void>;
}

export const AdminApiConfigView: React.FC<AdminApiConfigViewProps> = ({
  providers,
  adminState,
  onClaimAdmin,
  onLoginAdmin,
  onLogoutAdmin,
  onSaveProviderKey,
  onDeleteProviderKey,
  onToggleWebRisk,
}) => {
  const [passcode, setPasscode] = useState('');
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [keyDrafts, setKeyDrafts] = useState<Record<string, string>>({});
  const [savingProvider, setSavingProvider] = useState<ProviderId | null>(null);
  const [configCategory, setConfigCategory] = useState<'all' | 'vault' | 'deployment'>('all');

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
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

  const handleSaveKey = async (id: ProviderId) => {
    const val = (keyDrafts[id] || '').trim();
    if (!val) return;
    setSavingProvider(id);
    try {
      await onSaveProviderKey(id, val);
      setKeyDrafts((prev) => ({ ...prev, [id]: '' }));
    } finally {
      setSavingProvider(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50">
            Administrator Threat Intelligence API Configuration
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">
            Keys are encrypted at rest on the server (AES-256-GCM) or loaded from server environment variables. Keys are never returned to the browser.
          </p>
        </div>
        {adminState.authenticated && (
          <button
            type="button"
            onClick={onLogoutAdmin}
            className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            Lock Admin Session
          </button>
        )}
      </div>

      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Governance &amp; Vault categories:
        </p>
        <CategorySlideBar
          layoutGroupId="config-category-bar"
          ariaLabel="API configuration categories"
          value={configCategory}
          onChange={setConfigCategory}
          options={[
            { id: 'all', label: 'All Settings' },
            { id: 'vault', label: 'Admin Auth & API Vault' },
            { id: 'deployment', label: 'Production Env Guide' },
          ]}
        />
      </div>

      {(configCategory === 'all' || configCategory === 'vault') && (
      !adminState.authenticated ? (
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-6 max-w-lg">
          <div className="flex items-center gap-2.5 mb-2">
            <Lock className="w-4 h-4 text-sky-600 dark:text-sky-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
              {adminState.requiresClaim
                ? 'First-Run Administrator Setup'
                : 'Administrator Sign-In Required'}
            </h3>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400 mb-4 leading-relaxed">
            {adminState.requiresClaim
              ? 'No ADMIN_PASSCODE is set on the server yet. Create an administrator passcode (minimum 8 characters) to protect Threat Intelligence API credential management.'
              : adminState.envPassConfigured
                ? 'Enter the server ADMIN_PASSCODE configured in your environment secrets to unlock provider key management.'
                : 'Enter your claimed administrator passcode to unlock provider key management.'}
          </p>
          <form onSubmit={handleAuthSubmit} className="space-y-3">
            <input
              type="password"
              value={passcode}
              onChange={(e) => setPasscode(e.target.value)}
              placeholder={
                adminState.requiresClaim ? 'Create admin passcode (min 8 chars)' : 'Enter admin passcode'
              }
              className="w-full px-3.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
            {authError && (
              <p className="text-xs text-red-600 dark:text-red-400">{authError}</p>
            )}
            <button
              type="submit"
              disabled={authBusy || !passcode}
              className="px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50 transition-colors"
            >
              {authBusy
                ? 'Verifying...'
                : adminState.requiresClaim
                  ? 'Set Admin Passcode & Unlock'
                  : 'Unlock API Configuration'}
            </button>
          </form>
        </div>
      ) : (
        <div className="space-y-4">
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Keyless public feeds ({providers.filter((p) => !p.requiresApiKey).map((p) => p.name).join(', ')}) run automatically with zero credentials. Configure optional commercial/authenticated provider keys below:
          </p>
          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl divide-y divide-slate-200 dark:divide-slate-800">
            {providers
              .filter((p) => p.requiresApiKey)
              .map((p) => (
            <div key={p.id} className="p-5 space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <KeyRound className="w-4 h-4 text-sky-600 dark:text-sky-400" />
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                      {p.name}
                    </h3>
                    <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                      · {p.keyEnvVar}
                    </span>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    {p.configured
                      ? `Active credential from ${p.configSource === 'env' ? 'server environment' : 'encrypted server vault'} (${p.maskedHint})`
                      : 'CONFIGURATION REQUIRED — No credential stored'}
                  </p>
                </div>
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
                  placeholder={`Enter ${p.keyEnvVar} value (stored server-side only)`}
                  className="flex-1 px-3.5 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
                <button
                  type="button"
                  onClick={() => handleSaveKey(p.id)}
                  disabled={savingProvider === p.id || !(keyDrafts[p.id] ?? '').trim()}
                  className="px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  {savingProvider === p.id ? 'Saving...' : 'Save Secret'}
                </button>
                {p.configSource === 'vault' && (
                  <button
                    type="button"
                    onClick={() => onDeleteProviderKey(p.id)}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-red-300 dark:border-red-900 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 whitespace-nowrap shrink-0"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>Clear Vault Key</span>
                  </button>
                )}
              </div>

              <div className="text-[11px] text-slate-500 dark:text-slate-400 space-y-0.5">
                {p.setupGuide.map((line, i) => (
                  <p key={i}>
                    {i + 1}. {line}
                  </p>
                ))}
              </div>
              </div>
            ))}
          </div>
        </div>
      ))}

      {(configCategory === 'all' || configCategory === 'deployment') && (
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 text-xs text-slate-600 dark:text-slate-400 flex items-start gap-3">
        <Shield className="w-4 h-4 text-sky-600 dark:text-sky-400 mt-0.5 shrink-0" />
        <div className="space-y-1">
          <p className="font-semibold text-slate-800 dark:text-slate-200">
            Netlify & Production Deployment Secret Handling
          </p>
          <p>
            For Netlify deployments, configure <code className="font-mono">VIRUSTOTAL_API_KEY</code>,{' '}
            <code className="font-mono">GOOGLE_SAFE_BROWSING_API_KEY</code>,{' '}
            <code className="font-mono">URLHAUS_AUTH_KEY</code>,{' '}
            <code className="font-mono">PHISHTANK_APP_KEY</code>,{' '}
            <code className="font-mono">ABUSEIPDB_API_KEY</code>, and{' '}
            <code className="font-mono">GEMINI_API_KEY</code> inside Netlify Site Settings → Environment Variables. The included{' '}
            <code className="font-mono">netlify/functions/api.ts</code> reads exclusively from server-side <code className="font-mono">process.env</code>.
          </p>
        </div>
      </div>
      )}
    </div>
  );
};
