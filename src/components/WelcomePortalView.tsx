import React, { useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  Eye,
  EyeOff,
  Lock,
  Moon,
  PanelLeftOpen,
  Search,
  Shield,
  Sun,
  UserCheck,
  X,
} from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import {
  PORTAL_CATEGORIES,
  type NavTab,
  type PortalCategoryId,
} from '../config/portals.ts';
import type { InvestigatorUser, ProviderStatusSummary } from '../types/phishguard.ts';
import { ProviderLogo } from './ProviderLogo.tsx';

interface WelcomePortalViewProps {
  providers: ProviderStatusSummary[];
  darkMode: boolean;
  onToggleDarkMode: () => void;
  onAuthenticated: (
    token: string,
    user: InvestigatorUser,
    pendingUrl?: string,
    targetTab?: NavTab
  ) => void;
}

export const WelcomePortalView: React.FC<WelcomePortalViewProps> = ({
  providers,
  darkMode,
  onToggleDarkMode,
  onAuthenticated,
}) => {
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [pendingUrl, setPendingUrl] = useState('');
  const [targetTab, setTargetTab] = useState<NavTab>('overview');
  const [activePortalCategory, setActivePortalCategory] =
    useState<PortalCategoryId>('detection');
  const [portalDrawerOpen, setPortalDrawerOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [guestLoading, setGuestLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const emailInputRef = useRef<HTMLInputElement>(null);
  const portalRef = useRef<HTMLDivElement>(null);

  const activeProviders = useMemo(() => providers.filter((p) => p.configured), [providers]);
  const connectedCount = useMemo(
    () => activeProviders.filter((p) => p.status === 'CONNECTED' || p.status === 'AVAILABLE').length,
    [activeProviders]
  );

  const selectedPortalGroup = useMemo(
    () =>
      PORTAL_CATEGORIES.find((g) => g.id === activePortalCategory) ?? PORTAL_CATEGORIES[0],
    [activePortalCategory]
  );

  const focusPortal = (destinationTab?: NavTab) => {
    if (destinationTab) setTargetTab(destinationTab);
    setPortalDrawerOpen(false);
    portalRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    setTimeout(() => {
      emailInputRef.current?.focus();
    }, 250);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);

    try {
      const endpoint = authMode === 'register' ? '/api/auth/register' : '/api/auth/login';
      const body =
        authMode === 'register'
          ? { name: name.trim(), email: email.trim(), password }
          : { email: email.trim(), password };

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });

      const data = (await res.json()) as {
        token?: string;
        user?: InvestigatorUser;
        error?: string;
      };

      if (!res.ok || !data.token || !data.user) {
        setErrorMsg(data.error || 'Authentication failed. Check your details and try again.');
        return;
      }

      onAuthenticated(
        data.token,
        data.user,
        pendingUrl.trim() || undefined,
        pendingUrl.trim() ? 'analysis' : targetTab
      );
    } catch {
      setErrorMsg('Unable to reach the PhishGuard server. Please retry.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleGuestAccess = async () => {
    setErrorMsg(null);
    setGuestLoading(true);
    try {
      const res = await fetch('/api/auth/guest', { method: 'POST' });
      const data = (await res.json()) as {
        token?: string;
        user?: InvestigatorUser;
        error?: string;
      };
      if (!res.ok || !data.token || !data.user) {
        setErrorMsg(data.error || 'Unable to start guest session.');
        return;
      }
      onAuthenticated(
        data.token,
        data.user,
        pendingUrl.trim() || undefined,
        pendingUrl.trim() ? 'analysis' : targetTab
      );
    } catch {
      setErrorMsg('Unable to reach the PhishGuard server. Please retry.');
    } finally {
      setGuestLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Top Bar: 3-zone contract */}
      <header className="h-16 border-b border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-950/90 backdrop-blur sticky top-0 z-20">
        <div className="max-w-6xl mx-auto h-full px-4 sm:px-8 flex items-center justify-between gap-8">
          <a
            href="#top"
            className="flex items-center gap-2.5 shrink-0 whitespace-nowrap text-slate-900 dark:text-slate-50"
          >
            <Shield className="w-5 h-5 text-sky-600 dark:text-sky-400 shrink-0" />
            <span className="font-display font-bold text-base tracking-tight">PhishGuard AI</span>
          </a>

          <nav
            aria-label="Welcome navigation"
            className="hidden md:flex items-center gap-7 text-xs font-medium text-slate-600 dark:text-slate-400"
          >
            <a
              href="#portals"
              className="hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap"
            >
              Portals
            </a>
            <a
              href="#live-feeds"
              className="hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap"
            >
              Live Feeds
            </a>
            <a
              href="#workflow"
              className="hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap"
            >
              Workflow
            </a>
            <button
              type="button"
              onClick={() => focusPortal()}
              className="hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap"
            >
              Sign In
            </button>
          </nav>

          <button
            type="button"
            onClick={() => focusPortal()}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 transition-colors whitespace-nowrap shrink-0"
          >
            Start Investigation
          </button>
        </div>
      </header>

      <main id="top" className="flex-1">
        {/* Welcome Hero + Sign-In Portal */}
        <section className="max-w-6xl mx-auto px-4 sm:px-8 pt-10 pb-14 lg:pt-14 lg:pb-16">
          <motion.div
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.24, ease: [0.16, 1, 0.3, 1] }}
            className="grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-10 items-stretch"
          >
            {/* Left Column: Welcome Proposition & Investigation Pre-Launch */}
            <div className="lg:col-span-7 flex flex-col justify-between space-y-8">
              <div className="space-y-5">
                <p className="text-xs font-mono uppercase tracking-[0.14em] text-sky-600 dark:text-sky-400 font-semibold">
                  PhishGuard AI 2.0 · DFIR &amp; Threat Intelligence Workbench
                </p>
                <h1
                  className="font-display font-bold tracking-tight text-slate-950 dark:text-slate-50 text-balance leading-[1.08]"
                  style={{ fontSize: 'clamp(2.15rem, 3.6vw, 3.25rem)' }}
                >
                  Welcome to PhishGuard AI. Investigate suspicious URLs with verifiable proof.
                </h1>
                <p className="text-base text-slate-600 dark:text-slate-300 max-w-2xl leading-relaxed">
                  Inspect URL structure, authoritative DNS and RDAP registration records, TLS
                  certificates, and live phishing and botnet threat feeds in one deterministic
                  workbench—then move directly from evidence to analyst sign-off.
                </p>

                {/* Pre-load Target URL to Investigate Upon Entry */}
                <div className="pt-2 space-y-2.5 max-w-2xl">
                  <label
                    htmlFor="welcome-target-url"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Optional: queue a URL to scan automatically as soon as you enter
                  </label>
                  <div className="relative">
                    <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      id="welcome-target-url"
                      type="text"
                      value={pendingUrl}
                      onChange={(e) => setPendingUrl(e.target.value)}
                      placeholder="https://login-paypa1-security.example/signin/verify"
                      className="w-full pl-10 pr-4 py-2.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                    />
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span>Sample targets:</span>
                    {[
                      {
                        label: 'PayPal Lookalike',
                        url: 'https://login-paypa1-security.example/signin/verify',
                      },
                      {
                        label: 'Subdomain Stuffing',
                        url: 'https://accounts.google.com.security-verify-session.example/auth/login',
                      },
                      {
                        label: 'Official Google',
                        url: 'https://www.google.com/accounts',
                      },
                    ].map((preset) => (
                      <button
                        key={preset.label}
                        type="button"
                        onClick={() => setPendingUrl(preset.url)}
                        className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:border-sky-500/60 hover:text-sky-600 dark:hover:text-sky-400 transition-colors whitespace-nowrap"
                      >
                        {preset.label}
                      </button>
                    ))}
                    <button
                      type="button"
                      onClick={() => setPortalDrawerOpen(true)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-sky-500/40 bg-sky-50/70 dark:bg-sky-950/40 text-sky-700 dark:text-sky-300 hover:bg-sky-100 dark:hover:bg-sky-950/70 transition-colors whitespace-nowrap"
                    >
                      <PanelLeftOpen className="w-3.5 h-3.5" />
                      <span>Browse Portals Slide-Bar</span>
                    </button>
                  </div>
                </div>
              </div>

              {/* Real Live Operational Metrics */}
              <div className="grid grid-cols-3 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl divide-x divide-slate-200 dark:divide-slate-800 overflow-hidden">
                <div className="p-4">
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">Live TI Feeds</p>
                  <p className="mt-1 text-xl font-semibold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                    {activeProviders.length > 0
                      ? `${connectedCount}/${activeProviders.length}`
                      : 'Loading'}
                  </p>
                  <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    Keyless feeds active
                  </p>
                </div>
                <div className="p-4">
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">Detection Model</p>
                  <p className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-50">
                    5 Layers
                  </p>
                  <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    Deduplicated scoring
                  </p>
                </div>
                <div className="p-4">
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">Auth &amp; Secrets</p>
                  <p className="mt-1 text-xl font-semibold font-mono tabular-nums text-sky-600 dark:text-sky-400">
                    AES-256
                  </p>
                  <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    Server-side scrypt
                  </p>
                </div>
              </div>
            </div>

            {/* Right Column: Investigator Sign-In & Registration Portal */}
            <div
              ref={portalRef}
              id="portal-auth"
              className="lg:col-span-5 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-2xl p-6 sm:p-7 flex flex-col justify-between shadow-sm"
            >
              <div className="space-y-5">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <h2 className="text-lg font-semibold text-slate-950 dark:text-slate-50">
                      Investigator Access Portal
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      Sign in to persist your case history, hypotheses, and approved PDF reports.
                    </p>
                  </div>
                  <Lock className="w-4 h-4 text-sky-600 dark:text-sky-400 shrink-0 mt-1" />
                </div>

                {/* Segmented Mode Tabs */}
                <div
                  role="tablist"
                  aria-label="Authentication mode"
                  className="grid grid-cols-2 p-1 rounded-lg bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={authMode === 'login'}
                    onClick={() => {
                      setAuthMode('login');
                      setErrorMsg(null);
                    }}
                    className={`py-2 text-xs font-medium rounded-md transition-colors ${
                      authMode === 'login'
                        ? 'bg-white dark:bg-slate-800 text-slate-950 dark:text-slate-50 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    Sign In
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={authMode === 'register'}
                    onClick={() => {
                      setAuthMode('register');
                      setErrorMsg(null);
                    }}
                    className={`py-2 text-xs font-medium rounded-md transition-colors ${
                      authMode === 'register'
                        ? 'bg-white dark:bg-slate-800 text-slate-950 dark:text-slate-50 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    Create Account
                  </button>
                </div>

                {errorMsg && (
                  <div
                    role="alert"
                    className="px-3.5 py-2.5 rounded-lg border border-red-300 dark:border-red-800 bg-red-50 dark:bg-red-950/60 text-xs text-red-700 dark:text-red-200"
                  >
                    {errorMsg}
                  </div>
                )}

                <form onSubmit={handleSubmit} className="space-y-3.5">
                  {authMode === 'register' && (
                    <div>
                      <label
                        htmlFor="auth-name"
                        className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
                      >
                        Full Name
                      </label>
                      <input
                        id="auth-name"
                        type="text"
                        required
                        minLength={2}
                        maxLength={80}
                        value={name}
                        onChange={(e) => setName(e.target.value)}
                        placeholder="Aarav Sharma"
                        className="w-full px-3.5 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                      />
                    </div>
                  )}

                  <div>
                    <label
                      htmlFor="auth-email"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
                    >
                      Analyst Email
                    </label>
                    <input
                      ref={emailInputRef}
                      id="auth-email"
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="analyst@soc.example"
                      className="w-full px-3.5 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                    />
                  </div>

                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <label
                        htmlFor="auth-password"
                        className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                      >
                        Password
                      </label>
                      {authMode === 'register' && (
                        <span className="text-[11px] text-slate-500 dark:text-slate-400">
                          Min 8 characters
                        </span>
                      )}
                    </div>
                    <div className="relative">
                      <input
                        id="auth-password"
                        type={showPassword ? 'text' : 'password'}
                        required
                        minLength={8}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="Enter password"
                        className="w-full pl-3.5 pr-10 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword((v) => !v)}
                        aria-label={showPassword ? 'Hide password' : 'Show password'}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                      >
                        {showPassword ? (
                          <EyeOff className="w-4 h-4" />
                        ) : (
                          <Eye className="w-4 h-4" />
                        )}
                      </button>
                    </div>
                  </div>

                  <button
                    type="submit"
                    disabled={submitting || guestLoading}
                    className="w-full py-2.5 px-4 rounded-lg bg-sky-600 text-white text-xs font-semibold hover:bg-sky-700 disabled:opacity-50 transition-colors flex items-center justify-center gap-2"
                  >
                    <span>
                      {submitting
                        ? authMode === 'register'
                          ? 'Creating Account...'
                          : 'Signing In...'
                        : pendingUrl.trim()
                          ? authMode === 'register'
                            ? 'Create Account & Scan URL'
                            : 'Sign In & Scan URL'
                          : authMode === 'register'
                            ? 'Create Account & Enter Workspace'
                            : 'Sign In & Enter Workspace'}
                    </span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </form>
              </div>

              {/* Guest Analyst Entry */}
              <div className="mt-6 pt-5 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                <button
                  type="button"
                  onClick={handleGuestAccess}
                  disabled={submitting || guestLoading}
                  className="w-full py-2.5 px-4 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-800 dark:text-slate-200 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors flex items-center justify-center gap-2"
                >
                  <UserCheck className="w-4 h-4 text-sky-600 dark:text-sky-400" />
                  <span>
                    {guestLoading
                      ? 'Opening Workspace...'
                      : pendingUrl.trim()
                        ? 'Continue as Guest Analyst & Scan URL'
                        : 'Continue as Guest Analyst'}
                  </span>
                </button>
                <p className="text-[11px] text-center text-slate-500 dark:text-slate-400">
                  Immediate access to live threat feeds, URL anatomy scanner, and PDF reporting.
                </p>
              </div>
            </div>
          </motion.div>
        </section>

        {/* Category-Wise Portal Directory with Sliding Category Bar */}
        <section
          id="portals"
          className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/50"
        >
          <div className="max-w-6xl mx-auto px-4 sm:px-8 py-14 space-y-8">
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
              <div className="max-w-2xl">
                <p className="text-xs font-mono uppercase tracking-[0.14em] text-slate-500 dark:text-slate-400">
                  Category-Wise Portals
                </p>
                <h2 className="mt-1.5 text-2xl font-display font-bold text-slate-950 dark:text-slate-50">
                  Every PhishGuard AI capability organized into dedicated investigator portals
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setPortalDrawerOpen(true)}
                className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 self-start md:self-auto"
              >
                <PanelLeftOpen className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400" />
                <span>Open Full Portal Slide-Bar</span>
              </button>
            </div>

            {/* Sliding Portal Category Tabs */}
            <div
              role="tablist"
              aria-label="PhishGuard AI portals"
              className="grid grid-cols-2 lg:grid-cols-4 gap-1.5 p-1.5 rounded-xl bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800"
            >
              {PORTAL_CATEGORIES.map((portal) => {
                const active = portal.id === activePortalCategory;
                return (
                  <button
                    key={portal.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setActivePortalCategory(portal.id)}
                    className={`relative px-3.5 py-2.5 rounded-lg text-left transition-colors ${
                      active
                        ? 'text-slate-950 dark:text-slate-50'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {active && (
                      <motion.span
                        layoutId="welcome-portal-tab"
                        transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
                        className="absolute inset-0 rounded-lg bg-white dark:bg-slate-800 shadow-xs border border-slate-200/80 dark:border-slate-700"
                      />
                    )}
                    <span className="relative z-10 flex items-center justify-between gap-2 text-xs font-semibold">
                      <span className="truncate">
                        {portal.index}. {portal.name}
                      </span>
                      <span className="font-mono text-[11px] text-slate-400 shrink-0">
                        {portal.items.length}
                      </span>
                    </span>
                  </button>
                );
              })}
            </div>

            {/* Active Portal Category Feature Grid */}
            <motion.div
              key={selectedPortalGroup.id}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
              className="space-y-4"
            >
              <p className="text-xs text-slate-600 dark:text-slate-400">
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  {selectedPortalGroup.name}:
                </span>{' '}
                {selectedPortalGroup.description}
              </p>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl divide-y md:divide-y-0 md:divide-x divide-slate-200 dark:divide-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
                {selectedPortalGroup.items.map((item) => {
                  const FeatureIcon = item.Icon;
                  return (
                    <div key={item.id} className="p-6 flex flex-col justify-between space-y-4">
                      <div className="space-y-2">
                        <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                          <span className="font-mono">{item.categoryLabel}</span>
                          <FeatureIcon className="w-4 h-4 text-sky-600 dark:text-sky-400" />
                        </div>
                        <h3 className="text-sm font-semibold text-slate-950 dark:text-slate-50">
                          {item.label}
                        </h3>
                        <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                          {item.summary}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => focusPortal(item.id)}
                        className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-600 dark:text-sky-400 hover:underline self-start"
                      >
                        <span>Enter &amp; open {item.shortLabel}</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  );
                })}
              </div>
            </motion.div>
          </div>
        </section>

        {/* Active Live Threat Intelligence Feeds */}
        <section
          id="live-feeds"
          className="border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
        >
          <div className="max-w-6xl mx-auto px-4 sm:px-8 py-14 space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
              <div>
                <p className="text-xs font-mono uppercase tracking-[0.14em] text-slate-500 dark:text-slate-400">
                  Live Source Connectivity
                </p>
                <h2 className="mt-1.5 text-2xl font-display font-bold text-slate-950 dark:text-slate-50">
                  Active threat intelligence feeds ready on entry
                </h2>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md">
                Only configured and live sources are displayed. Optional commercial API credentials
                can be encrypted inside Administrator Settings.
              </p>
            </div>

            <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl divide-y divide-slate-200 dark:divide-slate-800 overflow-hidden">
              {activeProviders.length === 0 ? (
                <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
                  Checking active threat intelligence providers...
                </div>
              ) : (
                activeProviders.map((provider) => (
                  <div
                    key={provider.id}
                    className="px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="flex items-center gap-3.5 min-w-0">
                      <ProviderLogo providerId={provider.id} className="w-8 h-8 shrink-0" />
                      <div className="min-w-0">
                        <p className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {provider.name}
                        </p>
                        <p className="text-xs text-slate-500 dark:text-slate-400 truncate">
                          {provider.roleDescription}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-5 shrink-0 text-xs font-mono tabular-nums">
                      {provider.feedStats && (
                        <span className="text-slate-500 dark:text-slate-400 hidden md:inline">
                          {provider.feedStats}
                        </span>
                      )}
                      {provider.responseTimeMs !== null && (
                        <span className="text-slate-500 dark:text-slate-400">
                          {provider.responseTimeMs} ms
                        </span>
                      )}
                      <span
                        className={`font-semibold ${
                          provider.status === 'CONNECTED' || provider.status === 'AVAILABLE'
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-amber-600 dark:text-amber-400'
                        }`}
                      >
                        {provider.status}
                      </span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </section>

        {/* Investigator Workflow */}
        <section
          id="workflow"
          className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/50"
        >
          <div className="max-w-6xl mx-auto px-4 sm:px-8 py-14 space-y-6">
            <div>
              <p className="text-xs font-mono uppercase tracking-[0.14em] text-slate-500 dark:text-slate-400">
                Investigation Flow
              </p>
              <h2 className="mt-1.5 text-2xl font-display font-bold text-slate-950 dark:text-slate-50">
                From welcome portal to signed forensic assessment
              </h2>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              {[
                {
                  step: '01',
                  title: 'Sign In & Submit Target',
                  text: 'Authenticate as an investigator or launch a Guest Analyst session. Any queued URL immediately runs across all 5 analysis layers.',
                },
                {
                  step: '02',
                  title: 'Inspect Evidence & Probe Feeds',
                  text: 'Drill into URL token anatomy, DNS/RDAP age, TLS issuers, deduplicated risk contributions, and live source lookups.',
                },
                {
                  step: '03',
                  title: 'Test Hypotheses & Export PDF',
                  text: 'Evaluate investigator hypotheses against recorded telemetry, add analyst remarks, approve the case, and export a formatted PDF report.',
                },
              ].map((step) => (
                <div
                  key={step.step}
                  className="p-6 border border-slate-200 dark:border-slate-800 rounded-xl bg-slate-50 dark:bg-slate-950 space-y-2"
                >
                  <span className="font-mono text-xs font-semibold text-sky-600 dark:text-sky-400">
                    STEP {step.step}
                  </span>
                  <h3 className="text-sm font-semibold text-slate-950 dark:text-slate-50">
                    {step.title}
                  </h3>
                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    {step.text}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Footer */}
      <footer className="border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 py-6">
        <div className="max-w-6xl mx-auto px-4 sm:px-8 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-500 dark:text-slate-400">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-sky-600 dark:text-sky-400" />
            <span className="font-medium text-slate-800 dark:text-slate-200">
              PhishGuard AI 2.0
            </span>
            <span>·</span>
            <span>SSRF-guarded inspection · Encrypted server-side credential vault</span>
          </div>
          <button
            type="button"
            onClick={onToggleDarkMode}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            <span>{darkMode ? 'Light Theme' : 'Dark Theme'}</span>
          </button>
        </div>
      </footer>

      {/* Left Slide-Out Portal Directory Drawer */}
      <AnimatePresence>
        {portalDrawerOpen && (
          <div
            className="fixed inset-0 z-50 flex"
            role="dialog"
            aria-modal="true"
            aria-label="PhishGuard AI Portals Slide-Bar"
          >
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.16 }}
              onClick={() => setPortalDrawerOpen(false)}
              className="fixed inset-0 bg-slate-950/60"
            />
            <motion.aside
              initial={{ x: '-100%' }}
              animate={{ x: 0 }}
              exit={{ x: '-100%' }}
              transition={{ duration: 0.22, ease: [0.16, 1, 0.3, 1] }}
              className="relative w-80 max-w-[85vw] bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col h-full z-10 shadow-2xl"
            >
              <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
                <div className="flex items-center gap-2.5">
                  <Shield className="w-5 h-5 text-sky-600 dark:text-sky-400" />
                  <span className="font-display font-bold text-sm">Portal Directory</span>
                </div>
                <button
                  type="button"
                  onClick={() => setPortalDrawerOpen(false)}
                  aria-label="Close portal slide-bar"
                  className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="flex-1 overflow-y-auto p-4 space-y-5 text-xs">
                {PORTAL_CATEGORIES.map((portal) => (
                  <div key={portal.id} className="space-y-1.5">
                    <div className="px-2 flex items-center justify-between text-[11px] font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400">
                      <span>
                        {portal.index}. {portal.name}
                      </span>
                      <span>{portal.items.length}</span>
                    </div>
                    <div className="space-y-1">
                      {portal.items.map((item) => {
                        const FeatureIcon = item.Icon;
                        return (
                          <button
                            key={item.id}
                            type="button"
                            onClick={() => focusPortal(item.id)}
                            className="w-full flex items-start gap-2.5 px-3 py-2 rounded-lg text-left hover:bg-slate-100 dark:hover:bg-slate-800/70 transition-colors"
                          >
                            <FeatureIcon className="w-4 h-4 text-sky-600 dark:text-sky-400 shrink-0 mt-0.5" />
                            <div className="min-w-0">
                              <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                                {item.label}
                              </p>
                              <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                                {item.categoryLabel}
                              </p>
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </motion.aside>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
};
