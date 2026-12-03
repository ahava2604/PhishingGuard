import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRightOpen,
  Search,
  Shield,
  Sun,
  X,
} from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { ActiveCaseSlideDrawer } from './components/ActiveCaseSlideDrawer.tsx';
import { CategorySlideBar } from './components/CategorySlideBar.tsx';
import { FinalAssessmentView } from './components/FinalAssessmentView.tsx';
import {
  InvestigationHistoryView,
  ReportCentreView,
} from './components/HistoryAndReportsView.tsx';
import { InteractiveUrlAnatomy } from './components/InteractiveUrlAnatomy.tsx';
import { InvestigatorInsightsView } from './components/InvestigatorInsightsView.tsx';
import { ScannerAndAnalysisView } from './components/ScannerAndAnalysisView.tsx';
import {
  ThreatSourcesView,
  type LiveProbeResult,
} from './components/ThreatSourcesView.tsx';
import {
  AdminApiConfigView,
  ValidationSuiteView,
} from './components/ValidationAndConfigView.tsx';
import { WelcomePortalView } from './components/WelcomePortalView.tsx';
import {
  PORTAL_CATEGORIES,
  findPortalByTab,
  type NavTab,
  type PortalCategoryId,
} from './config/portals.ts';
import type {
  ApiHealthLog,
  InvestigationRecord,
  InvestigationSummary,
  InvestigatorUser,
  ProviderId,
  ProviderStatusSummary,
  ValidationSuiteSummary,
} from './types/phishguard.ts';

interface AuditFinding {
  area: string;
  diagnosis: string;
  remediation: string;
  status: string;
}

interface ToastItem {
  id: number;
  message: string;
  tone: 'info' | 'success' | 'error';
}

export default function App() {
  const [darkMode, setDarkMode] = useState(true);
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [caseDrawerOpen, setCaseDrawerOpen] = useState(false);
  const [expandedPortals, setExpandedPortals] = useState<Record<PortalCategoryId, boolean>>({
    detection: true,
    intelligence: true,
    reporting: true,
    governance: true,
  });
  const [overviewCategory, setOverviewCategory] = useState<
    'all' | 'scanner' | 'distribution' | 'connectivity' | 'recent'
  >('all');

  const [providers, setProviders] = useState<ProviderStatusSummary[]>([]);
  const [providerLogs, setProviderLogs] = useState<ApiHealthLog[]>([]);
  const [auditFindings, setAuditFindings] = useState<AuditFinding[]>([]);
  const [history, setHistory] = useState<InvestigationSummary[]>([]);
  const [activeInvestigation, setActiveInvestigation] = useState<InvestigationRecord | null>(null);
  const [validationResult, setValidationResult] = useState<ValidationSuiteSummary | null>(null);

  const [scanning, setScanning] = useState(false);
  const [scanStageIndex, setScanStageIndex] = useState(0);
  const [testingProviderId, setTestingProviderId] = useState<ProviderId | null>(null);
  const [refreshingAll, setRefreshingAll] = useState(false);
  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState<LiveProbeResult | null>(null);
  const [submittingHypothesis, setSubmittingHypothesis] = useState(false);
  const [savingReport, setSavingReport] = useState(false);
  const [runningValidation, setRunningValidation] = useState(false);
  const [historyScoreFilter, setHistoryScoreFilter] = useState<{
    min: number;
    max: number;
    label: string;
  } | null>(null);

  const [quickUrl, setQuickUrl] = useState('');
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  // Investigator & Admin bearer tokens kept strictly in React memory (never persisted in localStorage)
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [currentUser, setCurrentUser] = useState<InvestigatorUser | null>(null);
  const [adminToken, setAdminToken] = useState<string | null>(null);
  const [adminState, setAdminState] = useState({
    requiresClaim: true,
    envPassConfigured: false,
    authenticated: false,
  });

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
  }, [darkMode]);

  const notify = useCallback((message: string, tone: ToastItem['tone'] = 'info') => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev.slice(-3), { id, message, tone }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  const resetPortalSession = useCallback((notice?: string) => {
    setAuthToken(null);
    setCurrentUser(null);
    setHistory([]);
    setActiveInvestigation(null);
    setValidationResult(null);
    setProbeResult(null);
    setActiveTab('overview');
    if (notice) notify(notice, 'info');
  }, [notify]);

  const loadBootstrapData = useCallback(async (tokenOverride?: string | null) => {
    try {
      const effectiveAuthToken = tokenOverride !== undefined ? tokenOverride : authToken;
      const adminHeaders: Record<string, string> = {};
      if (adminToken) adminHeaders.Authorization = `Bearer ${adminToken}`;

      const [provRes, logsRes, auditRes, adminRes] = await Promise.all([
        fetch('/api/providers'),
        fetch('/api/providers/logs'),
        fetch('/api/audit-summary'),
        fetch('/api/admin/status', { headers: adminHeaders }),
      ]);

      if (provRes.ok) {
        const d = (await provRes.json()) as { providers: ProviderStatusSummary[] };
        setProviders(d.providers);
      }
      if (logsRes.ok) {
        const d = (await logsRes.json()) as { logs: ApiHealthLog[] };
        setProviderLogs(d.logs);
      }
      if (auditRes.ok) {
        const d = (await auditRes.json()) as { findings: AuditFinding[] };
        setAuditFindings(d.findings);
      }
      if (adminRes.ok) {
        const d = (await adminRes.json()) as typeof adminState;
        setAdminState(d);
      }

      if (effectiveAuthToken) {
        const histRes = await fetch('/api/investigations', {
          headers: { Authorization: `Bearer ${effectiveAuthToken}` },
        });
        if (histRes.status === 401) {
          resetPortalSession('Your investigator session expired. Please sign in again.');
          return;
        }
        if (histRes.ok) {
          const d = (await histRes.json()) as { investigations: InvestigationSummary[] };
          setHistory(d.investigations);
        }
      }
    } catch {
      notify('Unable to reach backend API server.', 'error');
    }
  }, [adminToken, authToken, notify, resetPortalSession]);

  useEffect(() => {
    loadBootstrapData();
  }, [loadBootstrapData]);

  // If keyless feeds haven't finished their initial startup check yet, refresh once after 2s
  useEffect(() => {
    const hasPendingKeyless = providers.some(
      (p) => !p.requiresApiKey && p.status !== 'CONNECTED' && p.status !== 'ERROR'
    );
    if (!hasPendingKeyless) return;
    const timer = setTimeout(() => {
      loadBootstrapData();
    }, 2000);
    return () => clearTimeout(timer);
  }, [providers, loadBootstrapData]);

  const selectInvestigation = async (id: string) => {
    if (!authToken) return;
    try {
      const res = await fetch(`/api/investigations/${encodeURIComponent(id)}`, {
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (res.status === 401) {
        resetPortalSession('Session expired. Please sign in again.');
        return;
      }
      if (!res.ok) throw new Error('Investigation not found');
      const data = (await res.json()) as { investigation: InvestigationRecord };
      setActiveInvestigation(data.investigation);
      setActiveTab('analysis');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to load investigation.', 'error');
    }
  };

  const handleDeleteInvestigation = async (id: string) => {
    if (!authToken) return;
    const res = await fetch(`/api/investigations/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (res.status === 401) {
      resetPortalSession('Session expired. Please sign in again.');
      return;
    }
    if (res.ok) {
      setHistory((prev) => prev.filter((item) => item.id !== id));
      if (activeInvestigation?.id === id) setActiveInvestigation(null);
      notify(`Deleted investigation ${id}.`, 'info');
    }
  };

  const handleScan = useCallback(async (
    payload: {
      url: string;
      liveBehaviourInspection: boolean;
      allowVirusTotalSubmission: boolean;
      initialHypothesis: string;
    },
    tokenOverride?: string | null
  ) => {
    const token = tokenOverride ?? authToken;
    if (!token) {
      notify('Please sign in or enter as Guest Analyst to start an investigation.', 'error');
      return;
    }
    setScanning(true);
    setScanStageIndex(0);
    const timer = setInterval(() => {
      setScanStageIndex((i) => (i < 4 ? i + 1 : i));
    }, 350);

    try {
      const res = await fetch('/api/investigations/scan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(payload),
      });
      if (res.status === 401) {
        resetPortalSession('Session expired. Please sign in again.');
        return;
      }
      const data = (await res.json()) as { investigation?: InvestigationRecord; error?: string };
      if (!res.ok || !data.investigation) {
        throw new Error(data.error || 'URL scan failed.');
      }
      setActiveInvestigation(data.investigation);
      setActiveTab('analysis');
      notify(
        `Analysis complete: ${data.investigation.finalAssessment.verdict} (${data.investigation.riskAssessment.score}/100)`,
        data.investigation.riskAssessment.score >= 60 ? 'error' : 'success'
      );
      await loadBootstrapData(token);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Scan error.', 'error');
    } finally {
      clearInterval(timer);
      setScanning(false);
    }
  }, [authToken, loadBootstrapData, notify, resetPortalSession]);

  const handlePortalAuthSuccess = useCallback(
    (token: string, user: InvestigatorUser, pendingUrl?: string, targetTab?: NavTab) => {
      setAuthToken(token);
      setCurrentUser(user);
      setActiveTab(targetTab ?? 'overview');
      notify(`Welcome, ${user.name}! Your PhishGuard AI workspace is ready.`, 'success');
      void loadBootstrapData(token);
      if (pendingUrl && pendingUrl.trim().length > 0) {
        setQuickUrl(pendingUrl.trim());
        void handleScan(
          {
            url: pendingUrl.trim(),
            liveBehaviourInspection: false,
            allowVirusTotalSubmission: false,
            initialHypothesis: '',
          },
          token
        );
      }
    },
    [handleScan, loadBootstrapData, notify]
  );

  const handleSignOut = async () => {
    if (authToken) {
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { Authorization: `Bearer ${authToken}` },
      }).catch(() => {});
    }
    resetPortalSession('Signed out of PhishGuard AI.');
  };

  const handleTestProvider = async (id: ProviderId) => {
    setTestingProviderId(id);
    try {
      const res = await fetch(`/api/providers/${id}/test`, { method: 'POST' });
      const data = (await res.json()) as {
        provider?: ProviderStatusSummary;
        providers?: ProviderStatusSummary[];
      };
      if (data.providers) setProviders(data.providers);
      const logsRes = await fetch('/api/providers/logs');
      if (logsRes.ok) {
        const l = (await logsRes.json()) as { logs: ApiHealthLog[] };
        setProviderLogs(l.logs);
      }
      if (data.provider) {
        notify(
          `${data.provider.name}: ${data.provider.status}`,
          data.provider.status === 'CONNECTED' ? 'success' : 'info'
        );
      }
    } catch {
      notify('Provider connection test failed.', 'error');
    } finally {
      setTestingProviderId(null);
    }
  };

  const handleRefreshAllProviders = async () => {
    setRefreshingAll(true);
    try {
      const res = await fetch('/api/providers/refresh', { method: 'POST' });
      if (res.ok) {
        const data = (await res.json()) as {
          providers: ProviderStatusSummary[];
          logs: ApiHealthLog[];
        };
        setProviders(data.providers);
        setProviderLogs(data.logs);
        notify('Refreshed all threat intelligence provider diagnostics.', 'success');
      }
    } finally {
      setRefreshingAll(false);
    }
  };

  const handleProbeSources = async (target: string) => {
    if (!authToken) return;
    setProbing(true);
    try {
      const res = await fetch('/api/providers/probe', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({ target }),
      });
      if (res.status === 401) {
        resetPortalSession('Session expired. Please sign in again.');
        return;
      }
      const data = (await res.json()) as LiveProbeResult & {
        providers?: ProviderStatusSummary[];
        logs?: ApiHealthLog[];
        error?: string;
      };
      if (!res.ok) throw new Error(data.error || 'Probe failed.');
      setProbeResult({
        target: data.target,
        domain: data.domain,
        resolvedPublicIps: data.resolvedPublicIps,
        results: data.results,
      });
      if (data.providers) setProviders(data.providers);
      if (data.logs) setProviderLogs(data.logs);
      const totalHits = data.results.reduce((acc, r) => acc + r.threatMatches, 0);
      notify(
        `Probed ${data.domain} across ${data.results.length} active sources (${totalHits} match${totalHits === 1 ? '' : 'es'}).`,
        totalHits > 0 ? 'error' : 'success'
      );
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Live source probe failed.', 'error');
    } finally {
      setProbing(false);
    }
  };

  const handleAddHypothesis = async (hypothesisText: string) => {
    if (!activeInvestigation || !authToken) return;
    setSubmittingHypothesis(true);
    try {
      const res = await fetch(
        `/api/investigations/${encodeURIComponent(activeInvestigation.id)}/hypotheses`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authToken}`,
          },
          body: JSON.stringify({ hypothesisText }),
        }
      );
      if (res.status === 401) {
        resetPortalSession('Session expired. Please sign in again.');
        return;
      }
      const data = (await res.json()) as { investigation?: InvestigationRecord; error?: string };
      if (!res.ok || !data.investigation) throw new Error(data.error || 'Failed to evaluate hypothesis.');
      setActiveInvestigation(data.investigation);
      notify('Investigator hypothesis evaluated against evidence.', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Hypothesis error.', 'error');
    } finally {
      setSubmittingHypothesis(false);
    }
  };

  const handleAskAssistant = async (question: string) => {
    if (!activeInvestigation || !authToken) throw new Error('No active investigation.');
    const res = await fetch(
      `/api/investigations/${encodeURIComponent(activeInvestigation.id)}/ask`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({ question }),
      }
    );
    if (res.status === 401) {
      resetPortalSession('Session expired. Please sign in again.');
      throw new Error('Session expired.');
    }
    const data = (await res.json()) as { answer?: string; model?: string; error?: string };
    if (!res.ok || !data.answer) {
      throw new Error(data.error || 'AI assistant failed to respond.');
    }
    return { answer: data.answer, model: data.model || 'gemini' };
  };

  const handleUpdateReport = async (payload: {
    investigatorRemarks: string;
    approve: boolean;
    approvedBy: string;
  }) => {
    if (!activeInvestigation || !authToken) return;
    setSavingReport(true);
    try {
      const res = await fetch(
        `/api/investigations/${encodeURIComponent(activeInvestigation.id)}/report`,
        {
          method: 'PUT',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authToken}`,
          },
          body: JSON.stringify(payload),
        }
      );
      if (res.status === 401) {
        resetPortalSession('Session expired. Please sign in again.');
        return;
      }
      const data = (await res.json()) as { investigation?: InvestigationRecord; error?: string };
      if (!res.ok || !data.investigation) throw new Error(data.error || 'Report update failed.');
      setActiveInvestigation(data.investigation);
      await loadBootstrapData();
      notify(
        payload.approve ? 'Report approved for PDF export.' : 'Draft remarks saved.',
        'success'
      );
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Report update error.', 'error');
    } finally {
      setSavingReport(false);
    }
  };

  const handleRunValidation = async () => {
    if (!authToken) return;
    setRunningValidation(true);
    try {
      const res = await fetch('/api/validation/run', {
        method: 'POST',
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (res.status === 401) {
        resetPortalSession('Session expired. Please sign in again.');
        return;
      }
      const data = (await res.json()) as { validation?: ValidationSuiteSummary; error?: string };
      if (!res.ok || !data.validation) throw new Error(data.error || 'Validation run failed.');
      setValidationResult(data.validation);
      notify(
        `Validation complete: ${data.validation.passedCases}/${data.validation.totalCases} fixtures passed.`,
        'success'
      );
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Validation failed.', 'error');
    } finally {
      setRunningValidation(false);
    }
  };

  // Admin auth handlers
  const handleClaimAdmin = async (passcode: string) => {
    const res = await fetch('/api/admin/claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passcode }),
    });
    const data = (await res.json()) as { token?: string; error?: string };
    if (!res.ok || !data.token) throw new Error(data.error || 'Setup failed.');
    setAdminToken(data.token);
    setAdminState((s) => ({ ...s, requiresClaim: false, authenticated: true }));
    notify('Administrator session unlocked.', 'success');
  };

  const handleLoginAdmin = async (passcode: string) => {
    const res = await fetch('/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passcode }),
    });
    const data = (await res.json()) as { token?: string; error?: string };
    if (!res.ok || !data.token) throw new Error(data.error || 'Sign-in failed.');
    setAdminToken(data.token);
    setAdminState((s) => ({ ...s, authenticated: true }));
    notify('Administrator session unlocked.', 'success');
  };

  const handleLogoutAdmin = async () => {
    if (adminToken) {
      await fetch('/api/admin/logout', {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminToken}` },
      }).catch(() => {});
    }
    setAdminToken(null);
    setAdminState((s) => ({ ...s, authenticated: false }));
    notify('Administrator session locked.', 'info');
  };

  const handleSaveProviderKey = async (id: ProviderId, apiKey: string): Promise<boolean> => {
    if (!adminToken) throw new Error('Admin authentication required.');
    const res = await fetch(`/api/admin/providers/${id}/key`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ apiKey }),
    });
    const data = (await res.json()) as { providers?: ProviderStatusSummary[]; error?: string };
    if (!res.ok || !data.providers) {
      notify(data.error || 'Failed to store credential.', 'error');
      return false;
    }
    setProviders(data.providers);
    notify('Credential encrypted and saved server-side.', 'success');
    return true;
  };

  const handleDeleteProviderKey = async (id: ProviderId) => {
    if (!adminToken) return;
    const res = await fetch(`/api/admin/providers/${id}/key`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    if (res.ok) {
      const data = (await res.json()) as { providers: ProviderStatusSummary[] };
      setProviders(data.providers);
      notify('Removed stored vault credential.', 'info');
    }
  };

  const handleToggleWebRisk = async (enabled: boolean) => {
    if (!adminToken) return;
    const res = await fetch('/api/admin/providers/google_safe_browsing/mode', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ webRiskEnabled: enabled }),
    });
    if (res.ok) {
      const data = (await res.json()) as { providers: ProviderStatusSummary[] };
      setProviders(data.providers);
      notify(
        enabled ? 'Switched to Google Web Risk v1 (Commercial).' : 'Switched to Google Safe Browsing v4.',
        'success'
      );
    }
  };

  const activeProviders = useMemo(() => providers.filter((p) => p.configured), [providers]);
  const healthyProvidersCount = activeProviders.filter(
    (p) => p.status === 'CONNECTED' || p.status === 'AVAILABLE'
  ).length;
  const highRiskCount = history.filter((h) => h.riskScore >= 60).length;

  const scoreDistribution = useMemo(() => {
    const bins = [
      { label: '0-19 Very Low', min: 0, max: 19, count: 0, color: 'bg-emerald-500' },
      { label: '20-39 Low', min: 20, max: 39, count: 0, color: 'bg-sky-500' },
      { label: '40-59 Moderate', min: 40, max: 59, count: 0, color: 'bg-amber-500' },
      { label: '60-79 High', min: 60, max: 79, count: 0, color: 'bg-orange-500' },
      { label: '80-100 Critical', min: 80, max: 100, count: 0, color: 'bg-red-600' },
    ];
    for (const h of history) {
      if (h.riskScore >= 80) bins[4].count += 1;
      else if (h.riskScore >= 60) bins[3].count += 1;
      else if (h.riskScore >= 40) bins[2].count += 1;
      else if (h.riskScore >= 20) bins[1].count += 1;
      else bins[0].count += 1;
    }
    return bins;
  }, [history]);

  const maxDistCount = Math.max(1, ...scoreDistribution.map((b) => b.count));

  const { portal: activePortal, feature: activeFeature } = useMemo(
    () => findPortalByTab(activeTab),
    [activeTab]
  );

  useEffect(() => {
    setExpandedPortals((prev) =>
      prev[activePortal.id] ? prev : { ...prev, [activePortal.id]: true }
    );
  }, [activePortal.id]);

  const togglePortalAccordion = (portalId: PortalCategoryId) => {
    setExpandedPortals((prev) => ({ ...prev, [portalId]: !prev[portalId] }));
  };

  const toastStack = (
    <div className="fixed bottom-4 right-4 z-50 space-y-2 max-w-sm">
      {toasts.map((t) => (
        <div
          key={t.id}
          role="status"
          className={`px-4 py-3 rounded-lg border shadow-lg text-xs font-medium flex items-center justify-between gap-3 ${
            t.tone === 'error'
              ? 'bg-red-50 dark:bg-red-950 border-red-300 dark:border-red-800 text-red-800 dark:text-red-200'
              : t.tone === 'success'
                ? 'bg-emerald-50 dark:bg-emerald-950 border-emerald-300 dark:border-emerald-800 text-emerald-800 dark:text-emerald-200'
                : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200'
          }`}
        >
          <span>{t.message}</span>
          <button
            type="button"
            onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))}
            aria-label="Dismiss notification"
            className="opacity-60 hover:opacity-100"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      ))}
    </div>
  );

  if (!currentUser || !authToken) {
    return (
      <>
        <WelcomePortalView
          providers={providers}
          darkMode={darkMode}
          onToggleDarkMode={() => setDarkMode((v) => !v)}
          onAuthenticated={handlePortalAuthSuccess}
        />
        {toastStack}
      </>
    );
  }

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Desktop Category Portal Sidebar */}
      <aside
        className={`hidden lg:flex lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 z-20 ${
          sidebarCollapsed ? 'lg:w-[76px]' : 'lg:w-72'
        }`}
      >
        <div className="h-16 px-4 flex items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800">
          <div className={`flex items-center gap-2.5 min-w-0 ${sidebarCollapsed ? 'mx-auto' : ''}`}>
            <Shield className="w-5 h-5 text-sky-600 dark:text-sky-400 shrink-0" />
            {!sidebarCollapsed && (
              <span className="font-display font-bold text-base tracking-tight whitespace-nowrap truncate">
                PhishGuard AI
              </span>
            )}
          </div>
          {!sidebarCollapsed && (
            <button
              type="button"
              onClick={() => setSidebarCollapsed(true)}
              aria-label="Collapse portal sidebar"
              title="Collapse portal sidebar"
              className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
            >
              <PanelLeftClose className="w-4 h-4" />
            </button>
          )}
        </div>

        {sidebarCollapsed && (
          <div className="px-3 py-2 border-b border-slate-200 dark:border-slate-800 flex justify-center">
            <button
              type="button"
              onClick={() => setSidebarCollapsed(false)}
              aria-label="Expand portal sidebar"
              title="Expand portal sidebar"
              className="p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <PanelLeftOpen className="w-4 h-4" />
            </button>
          </div>
        )}

        <nav
          className="flex-1 px-3 py-4 space-y-4 overflow-y-auto"
          aria-label="Category portal navigation"
        >
          {PORTAL_CATEGORIES.map((portal) => {
            const isPortalActive = portal.id === activePortal.id;
            const isOpen = expandedPortals[portal.id];
            return (
              <div key={portal.id} className="space-y-1">
                {sidebarCollapsed ? (
                  <div className="space-y-1 pt-1 border-t first:border-t-0 border-slate-200 dark:border-slate-800">
                    {portal.items.map(({ id, label, Icon }) => {
                      const active = activeTab === id;
                      return (
                        <button
                          key={id}
                          type="button"
                          onClick={() => setActiveTab(id)}
                          title={`${portal.name} · ${label}`}
                          aria-label={`${portal.name}: ${label}`}
                          className={`w-full flex items-center justify-center p-2.5 rounded-lg transition-colors ${
                            active
                              ? 'bg-sky-50 dark:bg-sky-950/70 text-sky-700 dark:text-sky-300 border border-sky-200 dark:border-sky-800'
                              : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                          }`}
                        >
                          <Icon className="w-4 h-4 shrink-0" />
                        </button>
                      );
                    })}
                  </div>
                ) : (
                  <>
                    <button
                      type="button"
                      onClick={() => togglePortalAccordion(portal.id)}
                      aria-expanded={isOpen}
                      className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-left transition-colors ${
                        isPortalActive
                          ? 'text-sky-700 dark:text-sky-300 bg-sky-50/70 dark:bg-sky-950/30'
                          : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                      }`}
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        <span className="font-mono text-[10px] font-semibold opacity-80 shrink-0">
                          {portal.index}
                        </span>
                        <span className="text-[11px] font-semibold uppercase tracking-wider truncate">
                          {portal.name}
                        </span>
                      </span>
                      {isOpen ? (
                        <ChevronDown className="w-3.5 h-3.5 shrink-0 opacity-70" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5 shrink-0 opacity-70" />
                      )}
                    </button>

                    {isOpen && (
                      <div className="space-y-1 pl-1">
                        {portal.items.map(({ id, label, categoryLabel, Icon }) => {
                          const active = activeTab === id;
                          return (
                            <button
                              key={id}
                              type="button"
                              onClick={() => setActiveTab(id)}
                              className={`w-full flex items-center justify-between gap-2 px-3 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                                active
                                  ? 'bg-sky-600 text-white shadow-sm'
                                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                              }`}
                            >
                              <span className="flex items-center gap-2.5 min-w-0">
                                <Icon className="w-4 h-4 shrink-0" />
                                <span className="truncate">{label}</span>
                              </span>
                              <span
                                className={`text-[10px] shrink-0 ${
                                  active
                                    ? 'text-sky-100'
                                    : 'text-slate-400 dark:text-slate-500'
                                }`}
                              >
                                {categoryLabel}
                              </span>
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </>
                )}
              </div>
            );
          })}
        </nav>

        {!sidebarCollapsed && activeInvestigation && (
          <button
            type="button"
            onClick={() => setCaseDrawerOpen(true)}
            className="mx-3 mb-3 p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 hover:border-sky-400 dark:hover:border-sky-600 text-left text-xs transition-colors"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-medium text-sky-600 dark:text-sky-400">
                Slide Case Dossier →
              </span>
              <span className="font-mono tabular-nums text-[11px] font-semibold text-slate-800 dark:text-slate-200">
                {activeInvestigation.riskAssessment.score}/100
              </span>
            </div>
            <p className="font-mono font-semibold text-slate-800 dark:text-slate-200 truncate mt-1">
              {activeInvestigation.analyzedDomain}
            </p>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 truncate">
              {activeInvestigation.finalAssessment.verdict}
            </p>
          </button>
        )}

        <div className="p-3.5 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 text-xs">
          {!sidebarCollapsed && (
            <div className="min-w-0">
              <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                {currentUser.name}
              </p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {currentUser.role === 'guest' ? 'Guest Session' : currentUser.email}
              </p>
            </div>
          )}
          <button
            type="button"
            onClick={handleSignOut}
            aria-label="Sign out"
            title="Sign out to Welcome Portal"
            className={`p-2 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0 ${
              sidebarCollapsed ? 'mx-auto' : ''
            }`}
          >
            <LogOut className="w-3.5 h-3.5" />
          </button>
        </div>
      </aside>

      {/* Mobile Slide-Out Portal Drawer */}
      <AnimatePresence>
        {mobileNavOpen && (
          <div className="fixed inset-0 z-40 lg:hidden flex">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.18 }}
              className="fixed inset-0 bg-slate-950/60"
              onClick={() => setMobileNavOpen(false)}
            />
            <motion.aside
              initial={{ x: '-100%' }}
              animate={{ x: 0 }}
              exit={{ x: '-100%' }}
              transition={{ duration: 0.22, ease: [0.16, 1, 0.3, 1] }}
              className="relative w-72 max-w-[85vw] bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col z-50"
            >
              <div className="h-14 px-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
                <span className="font-display font-bold text-base">PhishGuard Portals</span>
                <button
                  type="button"
                  onClick={() => setMobileNavOpen(false)}
                  aria-label="Close navigation"
                  className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <nav className="flex-1 p-3 space-y-4 overflow-y-auto">
                {PORTAL_CATEGORIES.map((portal) => (
                  <div key={portal.id} className="space-y-1">
                    <p className="px-2.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                      {portal.index} · {portal.name}
                    </p>
                    {portal.items.map(({ id, label, Icon }) => (
                      <button
                        key={id}
                        type="button"
                        onClick={() => {
                          setActiveTab(id);
                          setMobileNavOpen(false);
                        }}
                        className={`w-full flex items-center gap-3 px-3 py-2 text-xs font-medium rounded-lg whitespace-nowrap ${
                          activeTab === id
                            ? 'bg-sky-600 text-white'
                            : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
                        }`}
                      >
                        <Icon className="w-4 h-4 shrink-0" />
                        <span>{label}</span>
                      </button>
                    ))}
                  </div>
                ))}
              </nav>
              <div className="p-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                    {currentUser.name}
                  </p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                    {currentUser.role === 'guest' ? 'Guest Session' : currentUser.email}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setMobileNavOpen(false);
                    void handleSignOut();
                  }}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 text-[11px] font-medium whitespace-nowrap shrink-0"
                >
                  Sign Out
                </button>
              </div>
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      {/* Main Content Area */}
      <div
        className={`flex-1 flex flex-col min-w-0 ${
          sidebarCollapsed ? 'lg:pl-[76px]' : 'lg:pl-72'
        }`}
      >
        {/* Top Bar */}
        <header className="h-16 px-4 sm:px-8 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex items-center justify-between gap-4 sticky top-0 z-10">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open portal navigation menu"
              className="lg:hidden p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-400 hidden sm:inline whitespace-nowrap font-mono text-xs">
                {activePortal.index} · {activePortal.name}
              </span>
              <span className="text-slate-300 dark:text-slate-700 hidden sm:inline">/</span>
              <h1 className="font-semibold text-slate-900 dark:text-slate-50 truncate">
                {activeFeature.label}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setCaseDrawerOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              <PanelRightOpen className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400" />
              <span className="hidden sm:inline">Case Slide-Bar</span>
            </button>
            <button
              type="button"
              onClick={() => setDarkMode((v) => !v)}
              aria-label={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('scanner')}
              className="px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 transition-colors whitespace-nowrap shrink-0"
            >
              New URL Scan
            </button>
          </div>
        </header>

        {/* Category-Wise Portal & Feature Slide Strip */}
        <div className="px-4 sm:px-8 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/90 dark:bg-slate-950/80 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 overflow-x-auto max-w-full">
            <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
              Portal:
            </span>
            <CategorySlideBar
              layoutGroupId="top-portal-category-slider"
              ariaLabel="Switch portal category"
              value={activePortal.id}
              onChange={(portalId) => {
                const targetPortal = PORTAL_CATEGORIES.find((p) => p.id === portalId);
                if (targetPortal && targetPortal.items[0]) {
                  setActiveTab(targetPortal.items[0].id);
                }
              }}
              options={PORTAL_CATEGORIES.map((p) => ({
                id: p.id,
                label: `${p.index} ${p.shortName}`,
              }))}
            />
          </div>

          <div className="flex items-center gap-2 overflow-x-auto max-w-full">
            <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
              Features:
            </span>
            <CategorySlideBar
              layoutGroupId="top-portal-feature-slider"
              ariaLabel="Switch feature in active portal"
              value={activeTab}
              onChange={(featureId) => setActiveTab(featureId)}
              options={activePortal.items.map((item) => ({
                id: item.id,
                label: item.shortLabel,
              }))}
            />
          </div>
        </div>

        <main className="flex-1 p-4 sm:p-8 max-w-[1360px] w-full mx-auto">
          <motion.div
            key={activeTab}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
          >
          {activeTab === 'overview' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Operations Overview Slide Bar
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Focus on specific operational categories or view all telemetry panels together.
                  </p>
                </div>
                <CategorySlideBar
                  layoutGroupId="overview-section-slider"
                  ariaLabel="Filter Command Overview sections"
                  value={overviewCategory}
                  onChange={setOverviewCategory}
                  options={[
                    { id: 'all', label: 'All Overview' },
                    { id: 'scanner', label: 'Quick Scanner' },
                    { id: 'distribution', label: 'Score Distribution' },
                    { id: 'connectivity', label: 'TI Connectivity', count: activeProviders.length },
                    { id: 'recent', label: 'Recent Cases', count: history.length },
                  ]}
                />
              </div>

              {(overviewCategory === 'all' || overviewCategory === 'scanner') && (
              <>
              {/* Hero Quick-Scan Panel */}
              <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-6 space-y-4">
                <div className="max-w-3xl">
                  <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-50 text-balance">
                    Multi-Layer Phishing Detection & Forensic Investigation
                  </h2>
                  <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
                    Submit a suspicious URL to run structural parsing, DNS/RDAP/TLS inspection, local heuristic detection, and real threat intelligence correlation.
                  </p>
                </div>

                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (!quickUrl.trim() || scanning) return;
                    handleScan({
                      url: quickUrl.trim(),
                      liveBehaviourInspection: false,
                      allowVirusTotalSubmission: false,
                      initialHypothesis: '',
                    });
                  }}
                  className="flex flex-col sm:flex-row gap-3"
                >
                  <div className="relative flex-1">
                    <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="text"
                      value={quickUrl}
                      onChange={(e) => setQuickUrl(e.target.value)}
                      placeholder="https://login-paypa1-security.example/signin/verify"
                      aria-label="Quick URL scan input"
                      className="w-full pl-10 pr-4 py-2.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={scanning || !quickUrl.trim()}
                    className="px-5 py-2.5 text-sm font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
                  >
                    {scanning ? 'Analyzing...' : 'Run Investigation'}
                  </button>
                </form>

                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <span>Interactive presets:</span>
                  {[
                    { label: 'Legitimate (Google)', url: 'https://www.google.com/accounts' },
                    { label: 'PayPal Lookalike', url: 'https://login-paypa1-security.example/signin/verify' },
                    { label: 'Subdomain Stuffing', url: 'https://accounts.google.com.security-verify-session.example/auth/login' },
                    { label: 'IP-Literal Login', url: 'http://198.51.100.42/banking/login.php?verify=account' },
                  ].map((sample) => (
                    <button
                      key={sample.label}
                      type="button"
                      onClick={() => setQuickUrl(sample.url)}
                      className="px-2.5 py-1 rounded-md bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors whitespace-nowrap"
                    >
                      {sample.label}
                    </button>
                  ))}
                </div>
              </div>

              {quickUrl.trim() && (
                <InteractiveUrlAnatomy url={quickUrl} title="Live Quick-Scan URL Anatomy" />
              )}

              {/* Interactive 4-Metric KPI Strip */}
              <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800 overflow-hidden">
                <button
                  type="button"
                  onClick={() => {
                    setHistoryScoreFilter(null);
                    setActiveTab('history');
                  }}
                  className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                >
                  <p className="text-xs text-slate-500 dark:text-slate-400">Total Investigations</p>
                  <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-50">
                    {history.length}
                  </p>
                  <p className="mt-1 text-xs text-sky-600 dark:text-sky-400">
                    Open forensic history →
                  </p>
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTab('sources')}
                  className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                >
                  <p className="text-xs text-slate-500 dark:text-slate-400">Active TI Sources</p>
                  <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                    {healthyProvidersCount} / {activeProviders.length}
                  </p>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    {healthyProvidersCount === activeProviders.length && activeProviders.length > 0
                      ? 'Probe live feeds →'
                      : `${healthyProvidersCount} connected`}
                  </p>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setHistoryScoreFilter({ min: 60, max: 100, label: 'High / Critical (60–100)' });
                    setActiveTab('history');
                  }}
                  className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                >
                  <p className="text-xs text-slate-500 dark:text-slate-400">High / Critical Risk URLs</p>
                  <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-red-600 dark:text-red-400">
                    {highRiskCount}
                  </p>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    Filter score ≥ 60 →
                  </p>
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTab('scanner')}
                  className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                >
                  <p className="text-xs text-slate-500 dark:text-slate-400">Independent Engine</p>
                  <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                    5 Layers
                  </p>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    Open full URL scanner →
                  </p>
                </button>
              </div>
              </>
              )}

              {/* Risk Distribution + Provider Health Snapshot */}
              {(overviewCategory === 'all' ||
                overviewCategory === 'distribution' ||
                overviewCategory === 'connectivity') && (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                {(overviewCategory === 'all' || overviewCategory === 'distribution') && (
                <div
                  className={`${
                    overviewCategory === 'distribution' ? 'lg:col-span-12' : 'lg:col-span-6'
                  } border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 space-y-4`}
                >
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                      Observed Risk Score Distribution
                    </h3>
                    <button
                      type="button"
                      onClick={() => setActiveTab('validation')}
                      className="text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline"
                    >
                      Run Validation Suite
                    </button>
                  </div>

                  {history.length === 0 ? (
                    <div className="py-8 text-center text-xs text-slate-500 dark:text-slate-400">
                      No investigations recorded yet. Submit a URL above or run the 10-case Validation Suite to inspect scoring behavior.
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {scoreDistribution.map((bin) => (
                        <button
                          key={bin.label}
                          type="button"
                          onClick={() => {
                            setHistoryScoreFilter({
                              min: bin.min,
                              max: bin.max,
                              label: bin.label,
                            });
                            setActiveTab('history');
                          }}
                          className="w-full text-left p-1.5 -mx-1.5 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors space-y-1"
                        >
                          <div className="flex justify-between text-xs">
                            <span className="text-slate-600 dark:text-slate-300">{bin.label}</span>
                            <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-slate-200">
                              {bin.count}
                            </span>
                          </div>
                          <div className="w-full h-2 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                            <div
                              className={`h-full rounded-full ${bin.color}`}
                              style={{
                                width: `${bin.count === 0 ? 0 : Math.max(6, (bin.count / maxDistCount) * 100)}%`,
                              }}
                            />
                          </div>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                )}

                {(overviewCategory === 'all' || overviewCategory === 'connectivity') && (
                <div
                  className={`${
                    overviewCategory === 'connectivity' ? 'lg:col-span-12' : 'lg:col-span-6'
                  } border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-5 space-y-3`}
                >
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                      Threat Intelligence Connectivity
                    </h3>
                    <button
                      type="button"
                      onClick={() => setActiveTab('sources')}
                      className="text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline"
                    >
                      Open Live Probe
                    </button>
                  </div>

                  <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    {activeProviders.map((p) => (
                      <div key={p.id} className="py-2.5 flex items-center justify-between gap-3">
                        <button
                          type="button"
                          onClick={() => setActiveTab('sources')}
                          className="min-w-0 text-left hover:underline"
                        >
                          <p className="font-medium text-slate-800 dark:text-slate-200 truncate">
                            {p.name}
                          </p>
                          <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                            {!p.requiresApiKey
                              ? p.feedStats || 'Keyless Live Feed'
                              : `Configured (${p.configSource})`}
                            {p.responseTimeMs !== null ? ` · ${p.responseTimeMs} ms` : ''}
                          </p>
                        </button>
                        <div className="flex items-center gap-3 shrink-0">
                          <span
                            className={`font-medium whitespace-nowrap ${
                              p.status === 'CONNECTED' || p.status === 'AVAILABLE'
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : 'text-red-600 dark:text-red-400'
                            }`}
                          >
                            {p.status}
                          </span>
                          <button
                            type="button"
                            onClick={() => handleTestProvider(p.id)}
                            disabled={testingProviderId === p.id}
                            className="px-2.5 py-1 text-[11px] font-medium rounded-md border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                          >
                            {testingProviderId === p.id ? 'Testing...' : 'Test'}
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
                )}
              </div>
              )}

              {/* Recent Investigations */}
              {(overviewCategory === 'all' || overviewCategory === 'recent') && (
              history.length > 0 ? (
                <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl overflow-hidden">
                  <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
                      Recent Investigations
                    </h3>
                    <button
                      type="button"
                      onClick={() => setActiveTab('history')}
                      className="text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline"
                    >
                      View All History
                    </button>
                  </div>
                  <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    {history.slice(0, 5).map((item) => (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => selectInvestigation(item.id)}
                        className="w-full text-left px-5 py-3 hover:bg-slate-50 dark:hover:bg-slate-800/40 flex items-center justify-between gap-4"
                      >
                        <div className="min-w-0">
                          <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                            {item.analyzedDomain} · <span className="font-mono text-slate-500">{item.id}</span>
                          </p>
                          <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                            {item.submittedUrl}
                          </p>
                        </div>
                        <div className="text-right shrink-0">
                          <p className="font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                            {item.riskScore}/100
                          </p>
                          <p className="text-[11px] text-slate-500 dark:text-slate-400">
                            {item.verdict}
                          </p>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              ) : overviewCategory === 'recent' ? (
                <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                  No investigations recorded yet. Switch to Quick Scanner to analyze your first URL.
                </div>
              ) : null
              )}
            </div>
          )}

          {(activeTab === 'scanner' || activeTab === 'domain' || activeTab === 'analysis') && (
            <ScannerAndAnalysisView
              mode={activeTab}
              activeInvestigation={activeInvestigation}
              scanning={scanning}
              scanStageIndex={scanStageIndex}
              onScan={handleScan}
              onNavigate={(t) => setActiveTab(t as NavTab)}
            />
          )}

          {activeTab === 'sources' && (
            <ThreatSourcesView
              providers={providers}
              logs={providerLogs}
              activeInvestigation={activeInvestigation}
              auditFindings={auditFindings}
              testingProviderId={testingProviderId}
              refreshingAll={refreshingAll}
              probing={probing}
              probeResult={probeResult}
              adminState={adminState}
              onTestProvider={handleTestProvider}
              onRefreshAll={handleRefreshAllProviders}
              onProbeTarget={handleProbeSources}
              onNavigateToConfig={() => setActiveTab('config')}
              onClaimAdmin={handleClaimAdmin}
              onLoginAdmin={handleLoginAdmin}
              onSaveProviderKey={handleSaveProviderKey}
              onDeleteProviderKey={handleDeleteProviderKey}
              onToggleWebRisk={handleToggleWebRisk}
            />
          )}

          {activeTab === 'insights' && (
            <InvestigatorInsightsView
              activeInvestigation={activeInvestigation}
              submittingHypothesis={submittingHypothesis}
              onAddHypothesis={handleAddHypothesis}
              onAskAssistant={handleAskAssistant}
            />
          )}

          {activeTab === 'assessment' && (
            <FinalAssessmentView
              activeInvestigation={activeInvestigation}
              onNavigateToReport={() => setActiveTab('reports')}
            />
          )}

          {activeTab === 'history' && (
            <InvestigationHistoryView
              history={history}
              activeId={activeInvestigation?.id ?? null}
              scoreRangeFilter={historyScoreFilter}
              onClearScoreRangeFilter={() => setHistoryScoreFilter(null)}
              onSelectInvestigation={selectInvestigation}
              onDeleteInvestigation={handleDeleteInvestigation}
            />
          )}

          {activeTab === 'reports' && (
            <ReportCentreView
              activeInvestigation={activeInvestigation}
              savingReport={savingReport}
              defaultApproverName={currentUser.name}
              onUpdateReport={handleUpdateReport}
              onNotifyExport={(msg) => notify(msg, 'success')}
            />
          )}

          {activeTab === 'validation' && (
            <ValidationSuiteView
              validationResult={validationResult}
              runningValidation={runningValidation}
              onRunValidation={handleRunValidation}
            />
          )}

          {activeTab === 'config' && (
            <AdminApiConfigView
              providers={providers}
              adminState={adminState}
              onClaimAdmin={handleClaimAdmin}
              onLoginAdmin={handleLoginAdmin}
              onLogoutAdmin={handleLogoutAdmin}
              onSaveProviderKey={handleSaveProviderKey}
              onDeleteProviderKey={handleDeleteProviderKey}
              onToggleWebRisk={handleToggleWebRisk}
            />
          )}
          </motion.div>
        </main>
      </div>

      <ActiveCaseSlideDrawer
        open={caseDrawerOpen}
        investigation={activeInvestigation}
        onClose={() => setCaseDrawerOpen(false)}
        onNavigate={(tab) => setActiveTab(tab)}
      />

      {toastStack}
    </div>
  );
}
