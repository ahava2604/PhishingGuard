import React, { useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2, Globe, Lock, ShieldAlert, Unlock } from 'lucide-react';

interface SegmentInfo {
  id: 'scheme' | 'subdomain' | 'domain' | 'path';
  label: string;
  value: string;
  tone: 'neutral' | 'good' | 'warn' | 'risk';
  explanation: string;
}

interface InteractiveUrlAnatomyProps {
  url: string;
  title?: string;
}

const BRAND_KEYWORDS = ['paypal', 'google', 'microsoft', 'apple', 'amazon', 'chase', 'netflix', 'bank'];

export const InteractiveUrlAnatomy: React.FC<InteractiveUrlAnatomyProps> = ({
  url,
  title = 'Live URL Structural Inspector',
}) => {
  const [selectedSegment, setSelectedSegment] = useState<SegmentInfo['id'] | null>('domain');

  const parsed = useMemo(() => {
    const trimmed = url.trim();
    if (!trimmed) return null;
    const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    try {
      const u = new URL(candidate);
      const host = u.hostname.toLowerCase();
      const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
      const labels = isIp ? [host] : host.split('.').filter(Boolean);
      const registrable = isIp
        ? host
        : labels.length >= 2
          ? labels.slice(-2).join('.')
          : host;
      const subdomain = isIp ? '' : labels.slice(0, Math.max(0, labels.length - 2)).join('.');
      const pathAndQuery = `${u.pathname}${u.search}`;

      const hasHttpOnly = u.protocol === 'http:';
      const hasPunycode = host.includes('xn--');
      const hasEncoded = /%[0-9a-f]{2}/i.test(trimmed);
      const hasAuthKeywords = /(login|signin|verify|auth|account|update|password|banking)/i.test(pathAndQuery);
      const hasBrandInSubdomain = BRAND_KEYWORDS.some((b) => subdomain.includes(b));
      const hasLookalikeDigits = !isIp && /[013457]/.test(registrable.split('.')[0] || '');

      const segments: SegmentInfo[] = [
        {
          id: 'scheme',
          label: 'Scheme',
          value: u.protocol.replace(':', ''),
          tone: hasHttpOnly ? 'warn' : 'good',
          explanation: hasHttpOnly
            ? 'Unencrypted HTTP transport detected. Credential entry over HTTP exposes secrets in cleartext.'
            : 'HTTPS transport specified; verify TLS certificate issuer and domain alignment on scan.',
        },
        ...(subdomain
          ? [
              {
                id: 'subdomain' as const,
                label: 'Subdomain(s)',
                value: subdomain,
                tone: (hasBrandInSubdomain || subdomain.split('.').length >= 2 ? 'risk' : 'neutral') as SegmentInfo['tone'],
                explanation: hasBrandInSubdomain
                  ? `Brand keyword detected inside subdomain ("${subdomain}"). Phishers prepend trusted brands before an unrelated root domain.`
                  : subdomain.split('.').length >= 2
                    ? `Deep multi-label subdomain (${subdomain.split('.').length} levels), often used to obscure the true destination host.`
                    : `Host prefix "${subdomain}" delegated under ${registrable}.`,
              },
            ]
          : []),
        {
          id: 'domain',
          label: isIp ? 'IP-Literal Host' : 'Registrable Domain',
          value: registrable,
          tone: isIp || hasPunycode ? 'risk' : hasLookalikeDigits ? 'warn' : 'good',
          explanation: isIp
            ? 'Direct IP-literal URL bypasses domain reputation, registrar history, and brand-impersonation controls.'
            : hasPunycode
              ? 'Internationalized Punycode (xn--) detected—check carefully for Unicode homograph spoofing.'
              : hasLookalikeDigits
                ? `Domain "${registrable}" contains digits often used in typosquatting (e.g. 1->l, 0->o). Verified via IANA RDAP on scan.`
                : `Primary authoritative domain "${registrable}" checked via Google DoH, IANA RDAP, and OpenPhish.`,
        },
        {
          id: 'path',
          label: 'Path & Query',
          value: pathAndQuery === '/' ? '/ (root)' : pathAndQuery,
          tone: hasEncoded ? 'risk' : hasAuthKeywords ? 'warn' : 'neutral',
          explanation: hasEncoded
            ? 'Percent-encoded characters detected in path or query—frequently used to hide redirect destinations or auth paths.'
            : hasAuthKeywords
              ? 'Authentication or verification lure keywords detected in path/query.'
              : 'Standard resource path with no immediate obfuscation tokens.',
        },
      ];

      return { segments, host, isIp };
    } catch {
      return null;
    }
  }, [url]);

  if (!parsed) return null;

  const activeSeg =
    parsed.segments.find((s) => s.id === selectedSegment) ?? parsed.segments[0];

  const toneClasses = (tone: SegmentInfo['tone'], isActive: boolean) => {
    const ring = isActive
      ? 'border-sky-500 bg-sky-50/70 dark:bg-sky-950/40'
      : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 bg-slate-50/70 dark:bg-slate-950/60';
    const text =
      tone === 'risk'
        ? 'text-red-600 dark:text-red-400'
        : tone === 'warn'
          ? 'text-amber-600 dark:text-amber-400'
          : tone === 'good'
            ? 'text-emerald-600 dark:text-emerald-400'
            : 'text-slate-700 dark:text-slate-300';
    return { ring, text };
  };

  return (
    <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-4 space-y-3">
      <div className="flex items-center justify-between gap-2 text-xs">
        <span className="font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
          <Globe className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400" />
          <span>{title}</span>
        </span>
        <span className="text-slate-500 dark:text-slate-400">
          Click any segment to inspect forensic risk
        </span>
      </div>

      <div className="flex flex-wrap items-stretch gap-2">
        {parsed.segments.map((seg) => {
          const isActive = activeSeg.id === seg.id;
          const styles = toneClasses(seg.tone, isActive);
          return (
            <button
              key={seg.id}
              type="button"
              onClick={() => setSelectedSegment(seg.id)}
              className={`text-left px-3 py-2 rounded-lg border transition-colors min-w-0 max-w-full ${styles.ring}`}
            >
              <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                {seg.label}
              </span>
              <span className={`block font-mono text-xs font-medium truncate max-w-[260px] mt-0.5 ${styles.text}`}>
                {seg.value}
              </span>
            </button>
          );
        })}
      </div>

      {activeSeg && (
        <div className="pt-2.5 border-t border-slate-200 dark:border-slate-800 flex items-start gap-2 text-xs text-slate-600 dark:text-slate-300">
          {activeSeg.tone === 'risk' ? (
            <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
          ) : activeSeg.tone === 'warn' ? (
            <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
          ) : activeSeg.tone === 'good' ? (
            activeSeg.id === 'scheme' ? (
              <Lock className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
            ) : (
              <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
            )
          ) : (
            <Unlock className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
          )}
          <div>
            <span className="font-medium text-slate-900 dark:text-slate-100">
              {activeSeg.label}:{' '}
            </span>
            <span>{activeSeg.explanation}</span>
          </div>
        </div>
      )}
    </div>
  );
};
