import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import type {
  ConfidenceLevel,
  DetectionLayer,
  DomainAnalysis,
  IntelligenceResult,
  RiskAssessment,
  RiskClassification,
  TechnicalIndicator,
  UrlStructureAnalysis,
  WebsiteBehaviourAnalysis,
} from '../src/types/phishguard.ts';
import { isPublicIp, verifyPublicFetchTarget } from './networkGuard.ts';

interface BrandEntry {
  brand: string;
  officialDomains: string[];
  keywords: string[];
}

export const KNOWN_BRANDS: BrandEntry[] = [
  { brand: 'PayPal', officialDomains: ['paypal.com', 'paypal.me'], keywords: ['paypal'] },
  { brand: 'Microsoft', officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com'], keywords: ['microsoft', 'office365', 'outlook', 'onedrive'] },
  { brand: 'Apple', officialDomains: ['apple.com', 'icloud.com'], keywords: ['apple', 'icloud', 'appleid'] },
  { brand: 'Google', officialDomains: ['google.com', 'accounts.google.com', 'gmail.com', 'youtube.com'], keywords: ['google', 'gmail', 'googlepay'] },
  { brand: 'Amazon', officialDomains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'aws.amazon.com'], keywords: ['amazon', 'primevideo'] },
  { brand: 'Chase Bank', officialDomains: ['chase.com', 'jpmorganchase.com'], keywords: ['chase', 'jpmorgan'] },
  { brand: 'Bank of America', officialDomains: ['bankofamerica.com', 'bofa.com'], keywords: ['bankofamerica', 'bofa'] },
  { brand: 'Wells Fargo', officialDomains: ['wellsfargo.com'], keywords: ['wellsfargo'] },
  { brand: 'Citibank', officialDomains: ['citi.com', 'citibank.com'], keywords: ['citibank', 'citi'] },
  { brand: 'HSBC', officialDomains: ['hsbc.com', 'hsbc.co.uk'], keywords: ['hsbc'] },
  { brand: 'Netflix', officialDomains: ['netflix.com'], keywords: ['netflix'] },
  { brand: 'DHL', officialDomains: ['dhl.com'], keywords: ['dhl'] },
  { brand: 'FedEx', officialDomains: ['fedex.com'], keywords: ['fedex'] },
  { brand: 'DocuSign', officialDomains: ['docusign.com', 'docusign.net'], keywords: ['docusign'] },
  { brand: 'Dropbox', officialDomains: ['dropbox.com'], keywords: ['dropbox'] },
  { brand: 'Stripe', officialDomains: ['stripe.com'], keywords: ['stripe'] },
  { brand: 'Coinbase', officialDomains: ['coinbase.com'], keywords: ['coinbase'] },
  { brand: 'Binance', officialDomains: ['binance.com', 'binance.us'], keywords: ['binance'] },
  { brand: 'Meta / Facebook', officialDomains: ['facebook.com', 'meta.com', 'instagram.com'], keywords: ['facebook', 'instagram', 'whatsapp'] },
  { brand: 'USPS', officialDomains: ['usps.com'], keywords: ['usps'] },
  { brand: 'IRS', officialDomains: ['irs.gov'], keywords: ['irs'] },
];

const RISKY_TLDS = new Set([
  'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'click', 'link', 'buzz',
  'rest', 'icu', 'cam', 'monster', 'cyou', 'cfd', 'sbs', 'zip', 'mov',
]);

const SUSPICIOUS_TOKENS = [
  'login', 'signin', 'sign-in', 'verify', 'verification', 'update', 'secure',
  'security', 'account', 'webscr', 'banking', 'confirm', 'wallet', 'reset',
  'password', 'suspend', 'unlock', 'auth', 'authenticate', 'billing', 'invoice',
  'support-ticket', 'recover',
];

const SENSITIVE_PARAM_KEYS = new Set([
  'token', 'access_token', 'auth', 'session', 'sessionid', 'sid', 'password',
  'passwd', 'pwd', 'secret', 'api_key', 'apikey', 'key', 'otp', 'code', 'jwt',
]);

const OPEN_REDIRECT_KEYS = new Set([
  'redirect', 'redirect_uri', 'redirect_url', 'next', 'url', 'target', 'dest',
  'destination', 'continue', 'return', 'return_to', 'rurl',
]);

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'net.au', 'org.au',
  'co.jp', 'co.in', 'com.br', 'com.mx', 'co.za', 'co.nz', 'com.sg',
]);

export function extractRegistrableDomain(hostname: string): string {
  const clean = hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  if (!clean || net.isIP(clean)) return clean;
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

function foldHomoglyphs(input: string): string {
  const map: Record<string, string> = {
    '0': 'o',
    '1': 'l',
    '3': 'e',
    '4': 'a',
    '5': 's',
    '7': 't',
    '@': 'a',
    // Cyrillic lookalikes
    '\u0430': 'a', // а
    '\u0435': 'e', // е
    '\u043e': 'o', // о
    '\u0440': 'p', // р
    '\u0441': 'c', // с
    '\u0445': 'x', // х
    '\u0443': 'y', // у
    '\u0456': 'i', // і
    '\u0455': 's', // ѕ
    // Greek lookalikes
    '\u03b1': 'a', // α
    '\u03bf': 'o', // ο
    '\u03b5': 'e', // ε
    '\u03c1': 'p', // ρ
  };
  return input
    .toLowerCase()
    .split('')
    .map((ch) => map[ch] ?? ch)
    .join('')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

export function isOfficialBrandDomain(registrableDomain: string): BrandEntry | null {
  const lower = registrableDomain.toLowerCase();
  for (const b of KNOWN_BRANDS) {
    if (b.officialDomains.includes(lower)) return b;
  }
  return null;
}

export function analyzeUrlStructure(rawInput: string): UrlStructureAnalysis {
  const trimmed = rawInput.trim();
  if (!trimmed || /\s/.test(trimmed)) {
    return {
      valid: false,
      parseError: 'URL is empty or contains whitespace.',
      normalizedUrl: trimmed,
      scheme: '',
      hostname: '',
      registrableDomain: '',
      tld: '',
      port: '',
      pathname: '',
      queryParams: {},
      urlLength: trimmed.length,
      subdomainCount: 0,
      subdomains: [],
      isIpLiteral: false,
      ipVersion: null,
      hasPunycode: false,
      hasUnicodeHomograph: false,
      homographDetails: [],
      hasEmbeddedCredentials: false,
      hasSensitiveQueryParams: false,
      sensitiveParamNames: [],
      percentEncodingCount: 0,
      suspiciousTokens: [],
      brandMentionsInSubdomainOrPath: [],
      openRedirectParams: [],
    };
  }

  let candidate = trimmed;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}([/:?#].*)?$/.test(candidate)) {
      candidate = `https://${candidate}`;
    } else {
      return {
        valid: false,
        parseError: 'Missing valid http:// or https:// URL scheme.',
        normalizedUrl: trimmed,
        scheme: '',
        hostname: '',
        registrableDomain: '',
        tld: '',
        port: '',
        pathname: '',
        queryParams: {},
        urlLength: trimmed.length,
        subdomainCount: 0,
        subdomains: [],
        isIpLiteral: false,
        ipVersion: null,
        hasPunycode: false,
        hasUnicodeHomograph: false,
        homographDetails: [],
        hasEmbeddedCredentials: false,
        hasSensitiveQueryParams: false,
        sensitiveParamNames: [],
        percentEncodingCount: 0,
        suspiciousTokens: [],
        brandMentionsInSubdomainOrPath: [],
        openRedirectParams: [],
      };
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      valid: false,
      parseError: 'Malformed URL structure could not be parsed.',
      normalizedUrl: trimmed,
      scheme: '',
      hostname: '',
      registrableDomain: '',
      tld: '',
      port: '',
      pathname: '',
      queryParams: {},
      urlLength: trimmed.length,
      subdomainCount: 0,
      subdomains: [],
      isIpLiteral: false,
      ipVersion: null,
      hasPunycode: false,
      hasUnicodeHomograph: false,
      homographDetails: [],
      hasEmbeddedCredentials: false,
      hasSensitiveQueryParams: false,
      sensitiveParamNames: [],
      percentEncodingCount: 0,
      suspiciousTokens: [],
      brandMentionsInSubdomainOrPath: [],
      openRedirectParams: [],
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      parseError: `Unsupported protocol "${parsed.protocol}". Only http:// and https:// are accepted.`,
      normalizedUrl: trimmed,
      scheme: parsed.protocol.replace(':', ''),
      hostname: parsed.hostname,
      registrableDomain: '',
      tld: '',
      port: parsed.port,
      pathname: parsed.pathname,
      queryParams: {},
      urlLength: trimmed.length,
      subdomainCount: 0,
      subdomains: [],
      isIpLiteral: false,
      ipVersion: null,
      hasPunycode: false,
      hasUnicodeHomograph: false,
      homographDetails: [],
      hasEmbeddedCredentials: false,
      hasSensitiveQueryParams: false,
      sensitiveParamNames: [],
      percentEncodingCount: 0,
      suspiciousTokens: [],
      brandMentionsInSubdomainOrPath: [],
      openRedirectParams: [],
    };
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!hostname || (!net.isIP(hostname) && !hostname.includes('.'))) {
    return {
      valid: false,
      parseError: 'Hostname is missing a valid public domain label or IP address.',
      normalizedUrl: parsed.href,
      scheme: parsed.protocol.replace(':', ''),
      hostname,
      registrableDomain: hostname,
      tld: '',
      port: parsed.port,
      pathname: parsed.pathname,
      queryParams: {},
      urlLength: parsed.href.length,
      subdomainCount: 0,
      subdomains: [],
      isIpLiteral: false,
      ipVersion: null,
      hasPunycode: false,
      hasUnicodeHomograph: false,
      homographDetails: [],
      hasEmbeddedCredentials: false,
      hasSensitiveQueryParams: false,
      sensitiveParamNames: [],
      percentEncodingCount: 0,
      suspiciousTokens: [],
      brandMentionsInSubdomainOrPath: [],
      openRedirectParams: [],
    };
  }

  const ipVer = net.isIPv4(hostname) ? 'ipv4' : net.isIPv6(hostname) ? 'ipv6' : null;
  const isIpLiteral = ipVer !== null;
  const registrableDomain = isIpLiteral ? hostname : extractRegistrableDomain(hostname);
  const tld = isIpLiteral ? '' : (registrableDomain.split('.').pop() ?? '');

  let subdomains: string[] = [];
  if (!isIpLiteral && hostname.length > registrableDomain.length) {
    const prefix = hostname.slice(0, hostname.length - registrableDomain.length - 1);
    subdomains = prefix.split('.').filter(Boolean);
  }

  // Extract raw hostname before punycode conversion from rawInput to catch Unicode homographs
  const rawAuthorityMatch = candidate.match(/^[a-zA-Z]+:\/\/([^/?#]+)/);
  const rawAuthority = rawAuthorityMatch ? rawAuthorityMatch[1] : hostname;
  const rawHostOnly = (rawAuthority.includes('@') ? rawAuthority.split('@').pop()! : rawAuthority).split(':')[0];

  const hasPunycode = hostname.split('.').some((lbl) => lbl.startsWith('xn--'));
  const homographDetails: string[] = [];
  if (/[^\x00-\x7F]/.test(rawHostOnly)) {
    homographDetails.push(`Non-ASCII characters present in submitted hostname: "${rawHostOnly}"`);
  }
  if (/[\u0400-\u04FF]/.test(rawHostOnly) && /[a-zA-Z]/.test(rawHostOnly)) {
    homographDetails.push('Mixed Cyrillic and Latin script detected (IDN homograph indicator).');
  }
  if (/[\u0370-\u03FF]/.test(rawHostOnly) && /[a-zA-Z]/.test(rawHostOnly)) {
    homographDetails.push('Mixed Greek and Latin script detected (IDN homograph indicator).');
  }
  if (hasPunycode) {
    homographDetails.push(`Punycode label detected in resolved ASCII hostname: "${hostname}"`);
  }

  const queryParams: Record<string, string> = {};
  const sensitiveParamNames: string[] = [];
  const openRedirectParams: string[] = [];

  parsed.searchParams.forEach((value, key) => {
    queryParams[key] = value;
    const lk = key.toLowerCase();
    if (SENSITIVE_PARAM_KEYS.has(lk) || /pass|token|secret|auth/i.test(lk)) {
      sensitiveParamNames.push(key);
    }
    if (OPEN_REDIRECT_KEYS.has(lk)) {
      let decoded = value;
      try {
        decoded = decodeURIComponent(value);
      } catch {
        // ignore invalid percent sequences
      }
      if (/^https?:\/\//i.test(decoded) || /^\/\//.test(decoded)) {
        openRedirectParams.push(`${key}=${decoded.slice(0, 80)}`);
      }
    }
  });

  const hasEmbeddedCredentials = Boolean(parsed.username || parsed.password);
  const hasSensitiveQueryParams = sensitiveParamNames.length > 0 || hasEmbeddedCredentials;

  const percentMatches = trimmed.match(/%[0-9A-Fa-f]{2}/g);
  const percentEncodingCount = percentMatches ? percentMatches.length : 0;

  let decodedFull = parsed.href;
  try {
    decodedFull = decodeURIComponent(parsed.href);
  } catch {
    decodedFull = parsed.href;
  }
  const lowerDecoded = decodedFull.toLowerCase();
  const suspiciousTokens = SUSPICIOUS_TOKENS.filter((tok) => lowerDecoded.includes(tok));

  const officialMatch = isOfficialBrandDomain(registrableDomain);
  const brandMentionsInSubdomainOrPath: string[] = [];
  const subAndPath = `${subdomains.join('.')} ${parsed.pathname} ${parsed.search}`.toLowerCase();
  const foldedSubAndPath = foldHomoglyphs(subAndPath);

  for (const b of KNOWN_BRANDS) {
    if (officialMatch && officialMatch.brand === b.brand) continue;
    for (const kw of b.keywords) {
      if (subAndPath.includes(kw) || foldedSubAndPath.includes(kw)) {
        brandMentionsInSubdomainOrPath.push(b.brand);
        break;
      }
    }
  }

  return {
    valid: true,
    normalizedUrl: parsed.href,
    scheme: parsed.protocol.replace(':', ''),
    hostname,
    registrableDomain,
    tld,
    port: parsed.port,
    pathname: parsed.pathname,
    queryParams,
    urlLength: parsed.href.length,
    subdomainCount: subdomains.length,
    subdomains,
    isIpLiteral,
    ipVersion: ipVer,
    hasPunycode,
    hasUnicodeHomograph: homographDetails.length > 0,
    homographDetails,
    hasEmbeddedCredentials,
    hasSensitiveQueryParams,
    sensitiveParamNames,
    percentEncodingCount,
    suspiciousTokens,
    brandMentionsInSubdomainOrPath,
    openRedirectParams,
  };
}

async function inspectTlsCertificate(hostname: string): Promise<{
  tlsInspected: boolean;
  tlsValid: boolean | null;
  tlsIssuer: string | null;
  tlsSubjectCn: string | null;
  tlsSans: string[];
  tlsValidFrom: string | null;
  tlsValidTo: string | null;
  tlsCertAgeDays: number | null;
  tlsError?: string;
}> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port: 443,
        servername: net.isIP(hostname) ? undefined : hostname,
        rejectUnauthorized: false,
        timeout: 4500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          socket.end();
          if (!cert || !Object.keys(cert).length) {
            resolve({
              tlsInspected: false,
              tlsValid: null,
              tlsIssuer: null,
              tlsSubjectCn: null,
              tlsSans: [],
              tlsValidFrom: null,
              tlsValidTo: null,
              tlsCertAgeDays: null,
              tlsError: 'Peer did not present an X.509 certificate.',
            });
            return;
          }
          const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : null;
          const validTo = cert.valid_to ? new Date(cert.valid_to).toISOString() : null;
          const certAgeDays = validFrom
            ? Math.max(0, Math.floor((Date.now() - new Date(validFrom).getTime()) / 86400000))
            : null;
          const issuerParts = [cert.issuer?.O, cert.issuer?.CN].filter(Boolean);
          const sans = cert.subjectaltname
            ? cert.subjectaltname.split(',').map((s) => s.trim().replace(/^DNS:/, '')).slice(0, 12)
            : [];
          resolve({
            tlsInspected: true,
            tlsValid: authorized,
            tlsIssuer: issuerParts.join(' · ') || null,
            tlsSubjectCn: Array.isArray(cert.subject?.CN)
              ? (cert.subject.CN[0] ?? null)
              : (cert.subject?.CN ?? null),
            tlsSans: sans,
            tlsValidFrom: validFrom,
            tlsValidTo: validTo,
            tlsCertAgeDays: certAgeDays,
          });
        } catch (err) {
          socket.destroy();
          resolve({
            tlsInspected: false,
            tlsValid: null,
            tlsIssuer: null,
            tlsSubjectCn: null,
            tlsSans: [],
            tlsValidFrom: null,
            tlsValidTo: null,
            tlsCertAgeDays: null,
            tlsError: err instanceof Error ? err.message : 'TLS inspection error',
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({
        tlsInspected: false,
        tlsValid: null,
        tlsIssuer: null,
        tlsSubjectCn: null,
        tlsSans: [],
        tlsValidFrom: null,
        tlsValidTo: null,
        tlsCertAgeDays: null,
        tlsError: 'TLS handshake timed out after 4.5s.',
      });
    });

    socket.on('error', (err) => {
      resolve({
        tlsInspected: false,
        tlsValid: null,
        tlsIssuer: null,
        tlsSubjectCn: null,
        tlsSans: [],
        tlsValidFrom: null,
        tlsValidTo: null,
        tlsCertAgeDays: null,
        tlsError: err.message,
      });
    });
  });
}

let cachedIanaRdapServices: Array<[string[], string[]]> | null = null;
let cachedIanaRdapAt = 0;

async function resolveAuthoritativeRdapBaseUrl(registrableDomain: string): Promise<string | null> {
  const tld = registrableDomain.split('.').pop()?.toLowerCase();
  if (!tld) return null;
  if (!cachedIanaRdapServices || Date.now() - cachedIanaRdapAt > 24 * 60 * 60 * 1000) {
    try {
      const resp = await fetch('https://data.iana.org/rdap/dns.json', {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(4500),
      });
      if (resp.ok) {
        const json = (await resp.json()) as { services?: Array<[string[], string[]]> };
        if (Array.isArray(json.services)) {
          cachedIanaRdapServices = json.services;
          cachedIanaRdapAt = Date.now();
        }
      }
    } catch {
      // Fallback below
    }
  }

  if (cachedIanaRdapServices) {
    for (const [tlds, servers] of cachedIanaRdapServices) {
      if (tlds.some((t) => t.toLowerCase() === tld) && servers.length > 0) {
        return servers[0].replace(/\/$/, '');
      }
    }
  }
  return null;
}

async function lookupRdapDomain(registrableDomain: string): Promise<{
  rdapAvailable: boolean;
  domainRegisteredAt: string | null;
  domainUpdatedAt: string | null;
  domainAgeDays: number | null;
  registrar: string | null;
  rdapError?: string;
}> {
  try {
    const baseUrl = await resolveAuthoritativeRdapBaseUrl(registrableDomain);
    const endpoint = baseUrl
      ? `${baseUrl}/domain/${encodeURIComponent(registrableDomain)}`
      : `https://rdap.org/domain/${encodeURIComponent(registrableDomain)}`;

    const resp = await fetch(endpoint, {
      headers: {
        Accept: 'application/rdap+json, application/json',
        'User-Agent': 'PhishGuard-AI/2.0',
      },
      signal: AbortSignal.timeout(5500),
    });
    if (!resp.ok) {
      return {
        rdapAvailable: false,
        domainRegisteredAt: null,
        domainUpdatedAt: null,
        domainAgeDays: null,
        registrar: null,
        rdapError: `RDAP returned HTTP ${resp.status}`,
      };
    }
    const data = (await resp.json()) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      entities?: Array<{ roles?: string[]; vcardArray?: unknown[] }>;
    };
    const regEvent = data.events?.find((e) => e.eventAction === 'registration');
    const updEvent = data.events?.find((e) => e.eventAction === 'last changed');

    let registrar: string | null = null;
    const regEntity = data.entities?.find((en) => en.roles?.includes('registrar'));
    if (regEntity?.vcardArray && Array.isArray(regEntity.vcardArray[1])) {
      const fnEntry = (regEntity.vcardArray[1] as Array<unknown[]>).find(
        (item) => Array.isArray(item) && item[0] === 'fn'
      );
      if (fnEntry && typeof fnEntry[3] === 'string') {
        registrar = fnEntry[3];
      }
    }

    const regAt = regEvent?.eventDate ? new Date(regEvent.eventDate).toISOString() : null;
    const updAt = updEvent?.eventDate ? new Date(updEvent.eventDate).toISOString() : null;
    const ageDays = regAt
      ? Math.max(0, Math.floor((Date.now() - new Date(regAt).getTime()) / 86400000))
      : null;

    return {
      rdapAvailable: true,
      domainRegisteredAt: regAt,
      domainUpdatedAt: updAt,
      domainAgeDays: ageDays,
      registrar,
    };
  } catch (err) {
    return {
      rdapAvailable: false,
      domainRegisteredAt: null,
      domainUpdatedAt: null,
      domainAgeDays: null,
      registrar: null,
      rdapError: err instanceof Error ? err.message : 'RDAP lookup failed',
    };
  }
}

export function detectBrandSimilarity(registrableDomain: string): DomainAnalysis['brandSimilarityMatches'] {
  if (!registrableDomain || net.isIP(registrableDomain)) return [];
  const official = isOfficialBrandDomain(registrableDomain);
  if (official) return [];

  const label = registrableDomain.split('.')[0] ?? '';
  const foldedLabel = foldHomoglyphs(label);
  const matches: DomainAnalysis['brandSimilarityMatches'] = [];

  for (const b of KNOWN_BRANDS) {
    for (const kw of b.keywords) {
      if (foldedLabel.includes(kw)) {
        const isHomoglyphOrLeet = label !== foldedLabel;
        matches.push({
          brand: b.brand,
          officialDomain: b.officialDomains[0],
          distance: isHomoglyphOrLeet ? 1 : 0,
          technique: isHomoglyphOrLeet
            ? `Homoglyph/substitution impersonation ("${label}" folds to "${foldedLabel}")`
            : `Brand keyword embedded in lookalike domain ("${registrableDomain}")`,
        });
        break;
      }
      if (Math.abs(foldedLabel.length - kw.length) <= 2 && kw.length >= 4) {
        const dist = levenshtein(foldedLabel, kw);
        if (dist > 0 && dist <= 2) {
          matches.push({
            brand: b.brand,
            officialDomain: b.officialDomains[0],
            distance: dist,
            technique: `Typosquatting edit distance ${dist} from "${kw}"`,
          });
          break;
        }
      }
    }
  }
  return matches;
}

export async function analyzeDomainAndInfra(
  urlInfo: UrlStructureAnalysis,
  fixtureMode: boolean
): Promise<DomainAnalysis> {
  if (!urlInfo.valid) {
    return {
      registrableDomain: '',
      dnsResolved: false,
      aRecords: [],
      aaaaRecords: [],
      publicIps: [],
      privateOrReservedIps: [],
      mxRecords: [],
      nsRecords: [],
      hasSpf: false,
      hasDmarc: false,
      dnsError: 'URL invalid; DNS and domain checks not run.',
      rdapAvailable: false,
      domainRegisteredAt: null,
      domainUpdatedAt: null,
      domainAgeDays: null,
      registrar: null,
      tlsInspected: false,
      tlsValid: null,
      tlsIssuer: null,
      tlsSubjectCn: null,
      tlsSans: [],
      tlsValidFrom: null,
      tlsValidTo: null,
      tlsCertAgeDays: null,
      brandSimilarityMatches: [],
    };
  }

  const brandSimilarityMatches = detectBrandSimilarity(urlInfo.registrableDomain);

  if (urlInfo.isIpLiteral) {
    const publicIps = isPublicIp(urlInfo.hostname) ? [urlInfo.hostname] : [];
    const privateOrReservedIps = publicIps.length ? [] : [urlInfo.hostname];
    return {
      registrableDomain: urlInfo.hostname,
      dnsResolved: true,
      aRecords: urlInfo.ipVersion === 'ipv4' ? [urlInfo.hostname] : [],
      aaaaRecords: urlInfo.ipVersion === 'ipv6' ? [urlInfo.hostname] : [],
      publicIps,
      privateOrReservedIps,
      mxRecords: [],
      nsRecords: [],
      hasSpf: false,
      hasDmarc: false,
      rdapAvailable: false,
      domainRegisteredAt: null,
      domainUpdatedAt: null,
      domainAgeDays: null,
      registrar: null,
      rdapError: 'IP-literal URL has no domain registration record.',
      tlsInspected: false,
      tlsValid: null,
      tlsIssuer: null,
      tlsSubjectCn: null,
      tlsSans: [],
      tlsValidFrom: null,
      tlsValidTo: null,
      tlsCertAgeDays: null,
      brandSimilarityMatches: [],
    };
  }

  const isReservedExampleTld =
    urlInfo.hostname.endsWith('.example') ||
    urlInfo.hostname.endsWith('.test') ||
    urlInfo.hostname.endsWith('.invalid');

  if (fixtureMode || isReservedExampleTld) {
    return {
      registrableDomain: urlInfo.registrableDomain,
      dnsResolved: false,
      aRecords: [],
      aaaaRecords: [],
      publicIps: [],
      privateOrReservedIps: [],
      mxRecords: [],
      nsRecords: [],
      hasSpf: false,
      hasDmarc: false,
      dnsError: 'Live DNS/RDAP/TLS bypassed in safe test-fixture mode.',
      rdapAvailable: false,
      domainRegisteredAt: null,
      domainUpdatedAt: null,
      domainAgeDays: null,
      registrar: null,
      rdapError: 'Bypassed in safe test-fixture mode.',
      tlsInspected: false,
      tlsValid: null,
      tlsIssuer: null,
      tlsSubjectCn: null,
      tlsSans: [],
      tlsValidFrom: null,
      tlsValidTo: null,
      tlsCertAgeDays: null,
      brandSimilarityMatches,
    };
  }

  const [aRes, aaaaRes, mxRes, nsRes, txtRes, dmarcRes, rdapRes] = await Promise.allSettled([
    dns.resolve4(urlInfo.hostname),
    dns.resolve6(urlInfo.hostname),
    dns.resolveMx(urlInfo.registrableDomain),
    dns.resolveNs(urlInfo.registrableDomain),
    dns.resolveTxt(urlInfo.registrableDomain),
    dns.resolveTxt(`_dmarc.${urlInfo.registrableDomain}`),
    lookupRdapDomain(urlInfo.registrableDomain),
  ]);

  const aRecords = aRes.status === 'fulfilled' ? aRes.value : [];
  const aaaaRecords = aaaaRes.status === 'fulfilled' ? aaaaRes.value : [];
  const allIps = [...aRecords, ...aaaaRecords];
  const publicIps = allIps.filter((ip) => isPublicIp(ip));
  const privateOrReservedIps = allIps.filter((ip) => !isPublicIp(ip));

  const mxRecords =
    mxRes.status === 'fulfilled' ? mxRes.value.map((m) => `${m.exchange} (pri ${m.priority})`) : [];
  const nsRecords = nsRes.status === 'fulfilled' ? nsRes.value : [];
  const txtFlat =
    txtRes.status === 'fulfilled' ? txtRes.value.map((chunks) => chunks.join('')) : [];
  const dmarcFlat =
    dmarcRes.status === 'fulfilled' ? dmarcRes.value.map((chunks) => chunks.join('')) : [];

  const hasSpf = txtFlat.some((t) => t.toLowerCase().includes('v=spf1'));
  const hasDmarc = dmarcFlat.some((t) => t.toLowerCase().includes('v=dmarc1'));
  const dnsResolved = allIps.length > 0 || nsRecords.length > 0;

  let tlsInfo: Awaited<ReturnType<typeof inspectTlsCertificate>> = {
    tlsInspected: false,
    tlsValid: null,
    tlsIssuer: null,
    tlsSubjectCn: null,
    tlsSans: [],
    tlsValidFrom: null,
    tlsValidTo: null,
    tlsCertAgeDays: null,
    tlsError: undefined,
  };

  if (urlInfo.scheme === 'https' && publicIps.length > 0) {
    tlsInfo = await inspectTlsCertificate(urlInfo.hostname);
  } else if (urlInfo.scheme === 'http') {
    tlsInfo.tlsError = 'Submitted URL uses unencrypted HTTP scheme.';
  } else if (privateOrReservedIps.length > 0 && publicIps.length === 0) {
    tlsInfo.tlsError = 'TLS inspection blocked: domain resolved only to non-public IP addresses.';
  }

  const rdap =
    rdapRes.status === 'fulfilled'
      ? rdapRes.value
      : {
          rdapAvailable: false,
          domainRegisteredAt: null,
          domainUpdatedAt: null,
          domainAgeDays: null,
          registrar: null,
          rdapError: 'RDAP lookup failed',
        };

  return {
    registrableDomain: urlInfo.registrableDomain,
    dnsResolved,
    aRecords,
    aaaaRecords,
    publicIps,
    privateOrReservedIps,
    mxRecords,
    nsRecords,
    hasSpf,
    hasDmarc,
    dnsError: dnsResolved ? undefined : 'Hostname did not resolve via public DNS.',
    ...rdap,
    ...tlsInfo,
    brandSimilarityMatches,
  };
}

export async function inspectWebsiteBehaviour(
  urlInfo: UrlStructureAnalysis,
  enabled: boolean,
  fixtureMode: boolean
): Promise<WebsiteBehaviourAnalysis> {
  const base: WebsiteBehaviourAnalysis = {
    inspected: false,
    initialUrl: urlInfo.normalizedUrl,
    finalUrl: null,
    finalDomain: null,
    crossDomainRedirect: false,
    redirectChain: [],
    httpStatus: null,
    pageTitle: null,
    hasPasswordInput: false,
    hasLoginForm: false,
    externalFormAction: null,
    brandMentionsInTitle: [],
    securityHeaders: { hsts: false, csp: false, xFrameOptions: false },
  };

  if (!urlInfo.valid) {
    return { ...base, skippedReason: 'URL invalid.' };
  }
  if (fixtureMode) {
    return { ...base, skippedReason: 'Live HTTP fetch disabled in safe test-fixture mode.' };
  }
  if (!enabled) {
    return { ...base, skippedReason: 'Live website behaviour inspection was not enabled for this scan.' };
  }

  let currentUrl = urlInfo.normalizedUrl;
  const chain: WebsiteBehaviourAnalysis['redirectChain'] = [];
  let finalResp: Response | null = null;

  try {
    for (let step = 1; step <= 6; step++) {
      const guard = await verifyPublicFetchTarget(currentUrl);
      if (!guard.safe) {
        return {
          ...base,
          redirectChain: chain,
          ssrfBlocked: true,
          ssrfBlockReason: guard.reason,
          skippedReason: `Blocked by SSRF protection: ${guard.reason}`,
        };
      }

      const resp = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'User-Agent': 'PhishGuard-Forensic-Inspector/2.0 (Safe-Metadata-Only)',
          Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
        },
        signal: AbortSignal.timeout(5500),
      });

      const curHost = new URL(currentUrl).hostname;
      const curDom = extractRegistrableDomain(curHost);
      chain.push({ step, url: currentUrl, status: resp.status, domain: curDom });

      if (resp.status >= 300 && resp.status < 400) {
        const loc = resp.headers.get('location');
        if (!loc) {
          finalResp = resp;
          break;
        }
        currentUrl = new URL(loc, currentUrl).href;
        continue;
      }

      finalResp = resp;
      break;
    }

    if (!finalResp) {
      return {
        ...base,
        inspected: true,
        redirectChain: chain,
        error: 'Exceeded maximum of 6 redirects.',
      };
    }

    const finalDomain = extractRegistrableDomain(new URL(currentUrl).hostname);
    const crossDomainRedirect =
      Boolean(urlInfo.registrableDomain) && finalDomain !== urlInfo.registrableDomain;

    // Safely read bounded response chunk (max 128 KB), never execute scripts
    const contentType = finalResp.headers.get('content-type') || '';
    let htmlSnippet = '';
    if (contentType.includes('text/html') || contentType.includes('application/xhtml')) {
      const reader = finalResp.body?.getReader();
      if (reader) {
        const chunks: Uint8Array[] = [];
        let total = 0;
        while (total < 131072) {
          const { done, value } = await reader.read();
          if (done || !value) break;
          chunks.push(value);
          total += value.byteLength;
        }
        await reader.cancel().catch(() => {});
        htmlSnippet = Buffer.concat(chunks).toString('utf8');
      }
    }

    const titleMatch = htmlSnippet.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
    const pageTitle = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim().slice(0, 180) : null;
    const hasPasswordInput = /<input[^>]+type\s*=\s*["']?password/i.test(htmlSnippet);
    const hasLoginForm =
      hasPasswordInput || /<form[^>]+(login|signin|auth|verify)/i.test(htmlSnippet);

    let externalFormAction: string | null = null;
    const formMatch = htmlSnippet.match(/<form[^>]+action\s*=\s*["']([^"']+)["']/i);
    if (formMatch?.[1]) {
      try {
        const actionUrl = new URL(formMatch[1], currentUrl);
        const actionDomain = extractRegistrableDomain(actionUrl.hostname);
        if (actionDomain && actionDomain !== finalDomain) {
          externalFormAction = actionUrl.href;
        }
      } catch {
        // ignore relative/invalid form action
      }
    }

    const official = isOfficialBrandDomain(finalDomain);
    const brandMentionsInTitle: string[] = [];
    if (pageTitle) {
      const lt = pageTitle.toLowerCase();
      for (const b of KNOWN_BRANDS) {
        if (official && official.brand === b.brand) continue;
        if (b.keywords.some((kw) => lt.includes(kw))) {
          brandMentionsInTitle.push(b.brand);
        }
      }
    }

    return {
      inspected: true,
      initialUrl: urlInfo.normalizedUrl,
      finalUrl: currentUrl,
      finalDomain,
      crossDomainRedirect,
      redirectChain: chain,
      httpStatus: finalResp.status,
      pageTitle,
      hasPasswordInput,
      hasLoginForm,
      externalFormAction,
      brandMentionsInTitle,
      securityHeaders: {
        hsts: Boolean(finalResp.headers.get('strict-transport-security')),
        csp: Boolean(finalResp.headers.get('content-security-policy')),
        xFrameOptions: Boolean(finalResp.headers.get('x-frame-options')),
      },
    };
  } catch (err) {
    return {
      ...base,
      redirectChain: chain,
      error: err instanceof Error ? err.message : 'Live behaviour inspection failed',
    };
  }
}

export function buildIndicatorsAndScore(params: {
  urlInfo: UrlStructureAnalysis;
  domainAnalysis: DomainAnalysis;
  websiteBehaviour: WebsiteBehaviourAnalysis;
  intelResults: IntelligenceResult[];
}): { indicators: TechnicalIndicator[]; riskAssessment: RiskAssessment } {
  const { urlInfo, domainAnalysis, websiteBehaviour, intelResults } = params;
  const now = new Date().toISOString();
  const rawIndicators: Omit<TechnicalIndicator, 'id' | 'weightApplied' | 'deduplicated'>[] = [];

  if (!urlInfo.valid) {
    rawIndicators.push({
      layer: 'URL Structure',
      code: 'URL_INVALID',
      title: 'Invalid or unparseable URL input',
      description: urlInfo.parseError || 'Input could not be parsed as an HTTP/HTTPS URL.',
      severity: 'info',
      category: 'supporting',
      rawWeight: 0,
      source: 'Layer 1 · URL Parser',
      observedAt: now,
    });
  } else {
    // LAYER 1: URL Structural Analysis
    if (urlInfo.isIpLiteral) {
      rawIndicators.push({
        layer: 'URL Structure',
        code: 'IP_LITERAL_HOST',
        title: `Direct ${urlInfo.ipVersion?.toUpperCase() ?? 'IP'} address used as hostname`,
        description: `URL targets raw IP "${urlInfo.hostname}" instead of a registered domain name, commonly used to bypass domain-based reputation filters.`,
        severity: 'high',
        category: 'technical_high',
        rawWeight: 26,
        source: 'Layer 1 · Structural Parser',
        observedAt: now,
      });
    }

    if (urlInfo.hasEmbeddedCredentials) {
      rawIndicators.push({
        layer: 'URL Structure',
        code: 'EMBEDDED_URL_CREDENTIALS',
        title: 'Userinfo (@) credential deception in URL authority',
        description: 'URL includes username/password syntax before "@", a classic browser deception trick to disguise the real destination host.',
        severity: 'high',
        category: 'technical_high',
        rawWeight: 32,
        source: 'Layer 1 · Structural Parser',
        observedAt: now,
      });
    }

    if (urlInfo.hasUnicodeHomograph || urlInfo.hasPunycode) {
      rawIndicators.push({
        layer: 'URL Structure',
        code: 'PUNYCODE_HOMOGRAPH',
        title: 'IDN Punycode / Unicode homograph indicator detected',
        description: urlInfo.homographDetails.join(' '),
        severity: 'high',
        category: 'technical_high',
        rawWeight: 30,
        source: 'Layer 1 · Homograph Inspector',
        observedAt: now,
      });
    }

    if (urlInfo.brandMentionsInSubdomainOrPath.length > 0) {
      rawIndicators.push({
        layer: 'Independent Heuristics',
        code: 'BRAND_SUBDOMAIN_OR_PATH',
        title: `Brand impersonation in subdomain/path (${urlInfo.brandMentionsInSubdomainOrPath.join(', ')})`,
        description: `Target brand keywords (${urlInfo.brandMentionsInSubdomainOrPath.join(', ')}) appear in subdomains or URL path while the registrable domain is "${urlInfo.registrableDomain}".`,
        severity: 'high',
        category: 'technical_high',
        rawWeight: 34,
        source: 'Layer 5 · Brand Impersonation Heuristic',
        observedAt: now,
      });
    }

    if (urlInfo.subdomainCount >= 3) {
      rawIndicators.push({
        layer: 'URL Structure',
        code: 'EXCESSIVE_SUBDOMAINS',
        title: `Deep subdomain nesting (${urlInfo.subdomainCount} subdomain labels)`,
        description: `Hostname "${urlInfo.hostname}" contains ${urlInfo.subdomainCount} subdomain levels (${urlInfo.subdomains.join('.')}), often used to push the true domain off-screen.`,
        severity: 'medium',
        category: 'supporting',
        rawWeight: 10,
        source: 'Layer 1 · Structural Parser',
        observedAt: now,
      });
    }

    if (urlInfo.percentEncodingCount >= 4) {
      rawIndicators.push({
        layer: 'Independent Heuristics',
        code: 'URL_OBFUSCATION_ENCODING',
        title: `Heavy percent-encoding obfuscation (${urlInfo.percentEncodingCount} encoded sequences)`,
        description: 'Multiple hex-encoded characters appear in the URL path or query string, which can conceal phishing keywords or redirect targets.',
        severity: 'medium',
        category: 'technical_moderate',
        rawWeight: 16,
        source: 'Layer 5 · Obfuscation Heuristic',
        observedAt: now,
      });
    }

    if (urlInfo.openRedirectParams.length > 0) {
      rawIndicators.push({
        layer: 'Independent Heuristics',
        code: 'OPEN_REDIRECT_PATTERN',
        title: 'External URL embedded inside redirect query parameter',
        description: `Detected redirect parameter(s): ${urlInfo.openRedirectParams.join('; ')}.`,
        severity: 'medium',
        category: 'technical_moderate',
        rawWeight: 18,
        source: 'Layer 5 · Redirect Heuristic',
        observedAt: now,
      });
    }

    if (urlInfo.suspiciousTokens.length >= 2) {
      rawIndicators.push({
        layer: 'URL Structure',
        code: 'SUSPICIOUS_AUTH_TOKENS',
        title: `Multiple credential/action keywords in URL (${urlInfo.suspiciousTokens.slice(0, 5).join(', ')})`,
        description: 'URL path/query combines authentication and urgency keywords commonly seen in credential-harvesting lures.',
        severity: 'medium',
        category: 'technical_moderate',
        rawWeight: 14,
        source: 'Layer 1 · Lexical Analyzer',
        observedAt: now,
      });
    }

    if (urlInfo.urlLength > 100) {
      rawIndicators.push({
        layer: 'URL Structure',
        code: 'LONG_URL',
        title: `Unusually long URL (${urlInfo.urlLength} characters)`,
        description: 'Long URLs can obscure suspicious query payloads or trailing domains.',
        severity: 'low',
        category: 'supporting',
        rawWeight: 6,
        source: 'Layer 1 · Structural Parser',
        observedAt: now,
      });
    }

    if (urlInfo.scheme === 'http') {
      rawIndicators.push({
        layer: 'URL Structure',
        code: 'UNENCRYPTED_HTTP',
        title: 'Unencrypted HTTP scheme (no TLS transport)',
        description: 'URL uses plain HTTP rather than HTTPS.',
        severity: 'low',
        category: 'supporting',
        rawWeight: 8,
        source: 'Layer 1 · Scheme Inspector',
        observedAt: now,
      });
    }

    if (urlInfo.tld && RISKY_TLDS.has(urlInfo.tld)) {
      rawIndicators.push({
        layer: 'Independent Heuristics',
        code: 'HIGH_ABUSE_TLD',
        title: `Elevated-abuse top-level domain (.${urlInfo.tld})`,
        description: `Registrable domain uses .${urlInfo.tld}, a TLD with higher observed phishing/spam density. Supporting context only.`,
        severity: 'low',
        category: 'supporting',
        rawWeight: 7,
        source: 'Layer 5 · TLD Risk Heuristic',
        observedAt: now,
      });
    }

    // LAYER 2: Domain & Infrastructure
    if (domainAnalysis.brandSimilarityMatches.length > 0) {
      const top = domainAnalysis.brandSimilarityMatches[0];
      rawIndicators.push({
        layer: 'Domain & Infrastructure',
        code: 'DOMAIN_BRAND_IMPERSONATION',
        title: `Domain lookalike targeting ${top.brand} (${top.officialDomain})`,
        description: top.technique,
        severity: 'high',
        category: 'technical_high',
        rawWeight: 36,
        source: 'Layer 2 · Brand Similarity Engine',
        observedAt: now,
      });
    }

    if (domainAnalysis.domainAgeDays !== null && domainAnalysis.domainAgeDays <= 30) {
      rawIndicators.push({
        layer: 'Domain & Infrastructure',
        code: 'NEWLY_REGISTERED_DOMAIN',
        title: `Newly registered domain (${domainAnalysis.domainAgeDays} days old)`,
        description: `RDAP registration date is ${domainAnalysis.domainRegisteredAt}. Newly registered domains carry elevated phishing prevalence, though age alone never establishes malicious intent.`,
        severity: 'low',
        category: 'supporting',
        rawWeight: 8,
        source: 'Layer 2 · RDAP Lookup',
        observedAt: now,
      });
    } else if (domainAnalysis.domainAgeDays !== null && domainAnalysis.domainAgeDays >= 730) {
      rawIndicators.push({
        layer: 'Domain & Infrastructure',
        code: 'ESTABLISHED_DOMAIN_AGE',
        title: `Established domain age (${Math.floor(domainAnalysis.domainAgeDays / 365)} years)`,
        description: `RDAP confirms registration on ${domainAnalysis.domainRegisteredAt}.`,
        severity: 'info',
        category: 'negative_contradictory',
        rawWeight: -10,
        source: 'Layer 2 · RDAP Lookup',
        observedAt: now,
      });
    }

    if (domainAnalysis.tlsInspected && domainAnalysis.tlsValid === false) {
      rawIndicators.push({
        layer: 'Domain & Infrastructure',
        code: 'INVALID_TLS_CERTIFICATE',
        title: 'Invalid, self-signed, or untrusted TLS certificate',
        description: `TLS handshake failed certificate chain verification (Issuer: ${domainAnalysis.tlsIssuer ?? 'Unknown'}).`,
        severity: 'medium',
        category: 'technical_moderate',
        rawWeight: 16,
        source: 'Layer 2 · TLS Inspector',
        observedAt: now,
      });
    } else if (domainAnalysis.tlsInspected && domainAnalysis.tlsValid === true) {
      rawIndicators.push({
        layer: 'Domain & Infrastructure',
        code: 'VALID_TLS_CERTIFICATE',
        title: 'Valid trusted TLS certificate verified',
        description: `Certificate issued by ${domainAnalysis.tlsIssuer ?? 'trusted CA'} (issued ${domainAnalysis.tlsValidFrom ?? 'N/A'}, distinct from domain registration date).`,
        severity: 'info',
        category: 'negative_contradictory',
        rawWeight: -4,
        source: 'Layer 2 · TLS Inspector',
        observedAt: now,
      });
    }

    if (domainAnalysis.dnsResolved && domainAnalysis.hasDmarc && domainAnalysis.hasSpf) {
      rawIndicators.push({
        layer: 'Domain & Infrastructure',
        code: 'EMAIL_AUTH_CONTROLS',
        title: 'Domain publishes both SPF and DMARC policies',
        description: 'Presence of SPF + DMARC reflects structured domain administration (though attackers occasionally configure DNS hygiene too).',
        severity: 'info',
        category: 'negative_contradictory',
        rawWeight: -4,
        source: 'Layer 2 · DNS TXT/DMARC',
        observedAt: now,
      });
    }

    // Official verified brand domain check (negative/contradictory evidence against phishing)
    const officialBrand = isOfficialBrandDomain(urlInfo.registrableDomain);
    if (officialBrand && !urlInfo.hasEmbeddedCredentials && urlInfo.openRedirectParams.length === 0) {
      rawIndicators.push({
        layer: 'Domain & Infrastructure',
        code: 'VERIFIED_OFFICIAL_DOMAIN',
        title: `Verified official ${officialBrand.brand} registrable domain (${urlInfo.registrableDomain})`,
        description: `The registrable domain matches the canonical ${officialBrand.brand} domain inventory.`,
        severity: 'info',
        category: 'negative_contradictory',
        rawWeight: -22,
        source: 'Layer 2 · Official Domain Inventory',
        observedAt: now,
      });
    }

    // LAYER 3: Website Behaviour
    if (websiteBehaviour.inspected) {
      if (websiteBehaviour.crossDomainRedirect) {
        rawIndicators.push({
          layer: 'Website Behaviour',
          code: 'CROSS_DOMAIN_REDIRECT',
          title: `Cross-domain redirect (${urlInfo.registrableDomain} -> ${websiteBehaviour.finalDomain})`,
          description: `HTTP inspection observed ${websiteBehaviour.redirectChain.length} step(s) ending on a different registrable domain (${websiteBehaviour.finalUrl}).`,
          severity: 'high',
          category: 'technical_high',
          rawWeight: 26,
          source: 'Layer 3 · Safe HTTP Inspector',
          observedAt: now,
        });
      }

      if (websiteBehaviour.externalFormAction) {
        rawIndicators.push({
          layer: 'Website Behaviour',
          code: 'EXTERNAL_FORM_EXFILTRATION',
          title: 'HTML form submits credentials to external domain',
          description: `Form action points to external host: ${websiteBehaviour.externalFormAction}.`,
          severity: 'high',
          category: 'technical_high',
          rawWeight: 32,
          source: 'Layer 3 · DOM Form Inspector',
          observedAt: now,
        });
      }

      if (websiteBehaviour.brandMentionsInTitle.length > 0) {
        rawIndicators.push({
          layer: 'Website Behaviour',
          code: 'TITLE_BRAND_MISMATCH',
          title: `Page title references ${websiteBehaviour.brandMentionsInTitle.join(', ')} on unrelated domain`,
          description: `Observed title "${websiteBehaviour.pageTitle}" while hosted on "${websiteBehaviour.finalDomain}".`,
          severity: 'high',
          category: 'technical_high',
          rawWeight: 28,
          source: 'Layer 3 · Content Title Inspector',
          observedAt: now,
        });
      }

      if (
        websiteBehaviour.hasPasswordInput &&
        !officialBrand &&
        (domainAnalysis.brandSimilarityMatches.length > 0 ||
          urlInfo.brandMentionsInSubdomainOrPath.length > 0 ||
          urlInfo.isIpLiteral ||
          urlInfo.scheme === 'http')
      ) {
        rawIndicators.push({
          layer: 'Website Behaviour',
          code: 'SUSPICIOUS_PASSWORD_FORM',
          title: 'Password input field observed alongside suspicious host signals',
          description: 'Page renders a credential password form on an unverified or lookalike host.',
          severity: 'high',
          category: 'technical_high',
          rawWeight: 22,
          source: 'Layer 3 · Safe HTML Inspector',
          observedAt: now,
        });
      }
    }

    // LAYER 4: Threat Intelligence Correlation
    for (const ti of intelResults) {
      if (ti.providerId === 'phishtank') {
        const verified = Boolean(ti.details?.verified);
        const valid = Boolean(ti.details?.valid);
        const inDb = Boolean(ti.details?.inDatabase);
        if (inDb && verified && valid) {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'PHISHTANK_CONFIRMED_PHISH',
            title: 'Confirmed phishing record in PhishTank',
            description: ti.summary,
            severity: 'critical',
            category: 'confirmed_intel',
            rawWeight: 62,
            source: 'PhishTank Verification API',
            observedAt: ti.queriedAt,
            metadata: ti.details,
          });
        } else if (inDb && !verified) {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'PHISHTANK_UNVERIFIED_SUBMISSION',
            title: 'Unverified PhishTank community submission (not confirmed)',
            description: ti.summary,
            severity: 'medium',
            category: 'supporting',
            rawWeight: 12,
            source: 'PhishTank Verification API',
            observedAt: ti.queriedAt,
            metadata: ti.details,
          });
        } else if (ti.verdict === 'clean_observed') {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'PHISHTANK_NO_MATCH',
            title: 'No confirmed match in PhishTank',
            description: ti.summary,
            severity: 'info',
            category: 'negative_contradictory',
            rawWeight: -4,
            source: 'PhishTank Verification API',
            observedAt: ti.queriedAt,
          });
        }
      }

      if (ti.providerId === 'urlhaus') {
        if (ti.verdict === 'malicious') {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'URLHAUS_MALWARE_URL',
            title: 'Known malware-distribution URL in URLhaus',
            description: ti.summary,
            severity: 'critical',
            category: 'confirmed_intel',
            rawWeight: 65,
            source: 'URLhaus (abuse.ch)',
            observedAt: ti.queriedAt,
            metadata: ti.details,
          });
        } else if (ti.verdict === 'clean_observed') {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'URLHAUS_NO_MATCH',
            title: 'Not listed in URLhaus malware distribution feed',
            description: ti.summary,
            severity: 'info',
            category: 'negative_contradictory',
            rawWeight: -2,
            source: 'URLhaus (abuse.ch)',
            observedAt: ti.queriedAt,
          });
        }
      }

      if (ti.providerId === 'google_safe_browsing') {
        if (ti.verdict === 'malicious') {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'GSB_THREAT_MATCH',
            title: 'Matched Google Safe Browsing / Web Risk threat list',
            description: ti.summary,
            severity: 'critical',
            category: 'confirmed_intel',
            rawWeight: 60,
            source: 'Google Safe Browsing / Web Risk',
            observedAt: ti.queriedAt,
            metadata: ti.details,
          });
        } else if (ti.verdict === 'clean_observed') {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'GSB_NO_MATCH',
            title: 'No match in Google Safe Browsing / Web Risk',
            description: ti.summary,
            severity: 'info',
            category: 'negative_contradictory',
            rawWeight: -6,
            source: 'Google Safe Browsing / Web Risk',
            observedAt: ti.queriedAt,
          });
        }
      }

      if (ti.providerId === 'virustotal') {
        const stats = ti.details?.urlStats as Record<string, number> | undefined;
        const mal = stats?.malicious ?? 0;
        const susp = stats?.suspicious ?? 0;
        if (mal >= 3) {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'VT_MULTI_ENGINE_MALICIOUS',
            title: `VirusTotal multi-engine consensus (${mal} malicious, ${susp} suspicious)`,
            description: ti.summary,
            severity: 'critical',
            category: 'confirmed_intel',
            rawWeight: 58,
            source: 'VirusTotal API v3',
            observedAt: ti.queriedAt,
            metadata: ti.details,
          });
        } else if (mal >= 1 || susp >= 2) {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'VT_LOW_ENGINE_FLAGS',
            title: `VirusTotal limited flags (${mal} malicious, ${susp} suspicious)`,
            description: ti.summary,
            severity: 'medium',
            category: 'technical_moderate',
            rawWeight: 22,
            source: 'VirusTotal API v3',
            observedAt: ti.queriedAt,
            metadata: ti.details,
          });
        } else if (ti.verdict === 'clean_observed') {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'VT_CLEAN_CONSENSUS',
            title: 'VirusTotal engines reported zero malicious detections',
            description: ti.summary,
            severity: 'info',
            category: 'negative_contradictory',
            rawWeight: -8,
            source: 'VirusTotal API v3',
            observedAt: ti.queriedAt,
          });
        }
      }

      if (ti.providerId === 'abuseipdb' && ti.status === 'CONNECTED' && ti.verdict !== 'skipped') {
        const conf = Number(ti.details?.abuseConfidenceScore ?? 0);
        if (conf >= 50) {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'ABUSEIPDB_ELEVATED_IP',
            title: `Public IP AbuseIPDB confidence ${conf}% (${ti.details?.totalReports ?? 0} reports)`,
            description: `${ti.summary} Shared hosting may produce elevated IP scores unrelated to individual websites.`,
            severity: 'medium',
            category: 'supporting',
            rawWeight: 12,
            source: 'AbuseIPDB API v2',
            observedAt: ti.queriedAt,
            metadata: ti.details,
          });
        }
      }

      if (ti.providerId === 'openphish' && ti.status === 'CONNECTED') {
        const exactCount = Number(ti.details?.exactMatchCount ?? 0);
        const hostCount = Number(ti.details?.hostnameMatchCount ?? 0);
        if (exactCount > 0) {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'OPENPHISH_CONFIRMED_PHISH',
            title: 'Exact phishing URL match in OpenPhish Live Feed',
            description: ti.summary,
            severity: 'critical',
            category: 'confirmed_intel',
            rawWeight: 62,
            source: 'OpenPhish Live Feed',
            observedAt: ti.queriedAt,
            metadata: ti.details,
          });
        } else if (hostCount > 0) {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'OPENPHISH_HOST_MATCH',
            title: `Hostname listed in ${hostCount} active OpenPhish phishing URL(s)`,
            description: ti.summary,
            severity: 'high',
            category: 'technical_high',
            rawWeight: 32,
            source: 'OpenPhish Live Feed',
            observedAt: ti.queriedAt,
            metadata: ti.details,
          });
        } else if (ti.verdict === 'clean_observed') {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'OPENPHISH_NO_MATCH',
            title: 'Not listed in OpenPhish active phishing feed',
            description: ti.summary,
            severity: 'info',
            category: 'negative_contradictory',
            rawWeight: -3,
            source: 'OpenPhish Live Feed',
            observedAt: ti.queriedAt,
          });
        }
      }

      if (ti.providerId === 'feodo_tracker' && ti.status === 'CONNECTED') {
        if (ti.threatMatches > 0) {
          rawIndicators.push({
            layer: 'Threat Intelligence',
            code: 'FEODO_C2_IP_MATCH',
            title: 'Resolved public IP matched abuse.ch Feodo Tracker botnet C2 feed',
            description: ti.summary,
            severity: 'high',
            category: 'technical_high',
            rawWeight: 38,
            source: 'abuse.ch Feodo Tracker',
            observedAt: ti.queriedAt,
            metadata: ti.details,
          });
        }
      }
    }
  }

  // Evidence Weighting, Duplicate Suppression & Correlation Controls
  let confirmedIntelCount = 0;
  let brandSignalApplied = false;
  let positiveTotal = 0;
  let negativeTotal = 0;
  const layerBuckets: Record<DetectionLayer, { points: number; count: number }> = {
    'URL Structure': { points: 0, count: 0 },
    'Domain & Infrastructure': { points: 0, count: 0 },
    'Website Behaviour': { points: 0, count: 0 },
    'Threat Intelligence': { points: 0, count: 0 },
    'Independent Heuristics': { points: 0, count: 0 },
  };

  const indicators: TechnicalIndicator[] = rawIndicators.map((ind, idx) => {
    let applied = ind.rawWeight;
    let deduplicated = false;

    // Suppress double-counting multiple confirmed threat intel feeds (corroboration bonus instead of full addition)
    if (ind.category === 'confirmed_intel') {
      confirmedIntelCount += 1;
      if (confirmedIntelCount > 1) {
        applied = 14; // Corroboration boost rather than full +60 double-count
        deduplicated = true;
      }
    }

    // Suppress double-counting brand impersonation across Layer 1/5 & Layer 2
    if (
      ind.code === 'BRAND_SUBDOMAIN_OR_PATH' ||
      ind.code === 'DOMAIN_BRAND_IMPERSONATION'
    ) {
      if (brandSignalApplied) {
        applied = Math.round(ind.rawWeight * 0.35);
        deduplicated = true;
      } else {
        brandSignalApplied = true;
      }
    }

    if (applied > 0) positiveTotal += applied;
    if (applied < 0) negativeTotal += applied;

    layerBuckets[ind.layer].points += applied;
    layerBuckets[ind.layer].count += 1;

    return {
      ...ind,
      id: `IND-${String(idx + 1).padStart(2, '0')}`,
      weightApplied: applied,
      deduplicated,
    };
  });

  // Note: If strong confirmed threat intel exists, negative clean-list weights from other feeds cannot suppress score below High Risk
  const effectiveNegative =
    confirmedIntelCount > 0 ? Math.max(negativeTotal, -8) : negativeTotal;
  const rawScore = Math.round(positiveTotal + effectiveNegative);
  const score = !urlInfo.valid ? 0 : Math.max(0, Math.min(100, rawScore));

  let classification: RiskClassification = 'Very Low Observed Risk';
  if (score >= 80) classification = 'Critical Risk';
  else if (score >= 60) classification = 'High Risk';
  else if (score >= 40) classification = 'Moderate Risk';
  else if (score >= 20) classification = 'Low Risk';

  // Coverage & Confidence calculation (strictly separate from risk score!)
  const configuredProviders = intelResults.filter(
    (r) => r.status !== 'NOT CONFIGURED' && r.status !== 'NOT CHECKED'
  ).length;
  const queriedSuccessfully = intelResults.filter((r) => r.status === 'CONNECTED').length;
  const reportingMatches = intelResults.filter(
    (r) => r.status === 'CONNECTED' && r.threatMatches > 0
  ).length;

  let techLayersDone = 0;
  if (urlInfo.valid) techLayersDone += 1; // Layer 1
  if (domainAnalysis.dnsResolved || domainAnalysis.rdapAvailable || domainAnalysis.tlsInspected) {
    techLayersDone += 1; // Layer 2
  }
  if (websiteBehaviour.inspected) techLayersDone += 1; // Layer 3
  if (queriedSuccessfully > 0) techLayersDone += 1; // Layer 4
  if (urlInfo.valid) techLayersDone += 1; // Layer 5

  const missingChecks: string[] = [];
  const unconfigured = intelResults.filter((r) => r.status === 'NOT CONFIGURED');
  if (unconfigured.length > 0) {
    missingChecks.push(
      `${unconfigured.length} threat intelligence provider(s) unconfigured: ${unconfigured.map((u) => u.providerName).join(', ')}`
    );
  }
  const errored = intelResults.filter((r) => r.status === 'ERROR' || r.status === 'RATE LIMITED');
  if (errored.length > 0) {
    missingChecks.push(
      `Provider request errors/limits: ${errored.map((e) => `${e.providerName} (${e.status})`).join(', ')}`
    );
  }
  if (!domainAnalysis.rdapAvailable && urlInfo.valid && !urlInfo.isIpLiteral) {
    missingChecks.push('Domain registration date (RDAP) unavailable for this domain/mode.');
  }
  if (!domainAnalysis.tlsInspected && urlInfo.valid && urlInfo.scheme === 'https') {
    missingChecks.push('TLS certificate inspection did not complete.');
  }
  if (!websiteBehaviour.inspected && urlInfo.valid) {
    missingChecks.push(
      websiteBehaviour.skippedReason || 'Live HTTP redirect & content inspection was not run.'
    );
  }

  const independentPositiveLayers = new Set(
    indicators.filter((i) => i.weightApplied > 0).map((i) => i.layer)
  ).size;

  let confidence: ConfidenceLevel = 'Low';
  let confidenceExplanation = '';
  if (!urlInfo.valid) {
    confidence = 'Low';
    confidenceExplanation = 'Low confidence because the submitted string is not a valid HTTP/HTTPS URL.';
  } else if (queriedSuccessfully >= 3 && techLayersDone >= 4) {
    confidence = 'High';
    confidenceExplanation = `High analytical coverage: ${queriedSuccessfully} external threat intelligence providers queried successfully alongside ${techLayersDone}/5 technical layers.`;
  } else if (queriedSuccessfully >= 1 || techLayersDone >= 3 || independentPositiveLayers >= 2) {
    confidence = 'Moderate';
    confidenceExplanation = `Moderate coverage: ${techLayersDone}/5 technical layers completed and ${queriedSuccessfully}/${intelResults.length} external threat feeds responded. Additional external feeds or live inspection would raise confidence.`;
  } else {
    confidence = 'Low';
    confidenceExplanation = `Low coverage: ${queriedSuccessfully} external threat feeds responded and ${techLayersDone}/5 technical layers completed. Verdict relies on structural/heuristic analysis only.`;
  }

  const evidenceStrength: RiskAssessment['evidenceStrength'] =
    confirmedIntelCount > 0 || indicators.filter((i) => i.category === 'technical_high').length >= 2
      ? 'Strong'
      : indicators.some((i) => i.weightApplied >= 15)
        ? 'Moderate'
        : 'Limited';

  const corroborationLevel =
    confirmedIntelCount >= 2
      ? `Multi-source threat intelligence corroboration (${confirmedIntelCount} independent feeds)`
      : independentPositiveLayers >= 2
        ? `Cross-layer technical corroboration (${independentPositiveLayers} independent layers)`
        : 'Single-layer or limited corroboration';

  const strongestIndicators = [...indicators]
    .filter((i) => i.weightApplied > 0)
    .sort((a, b) => b.weightApplied - a.weightApplied)
    .slice(0, 5);

  const supportingEvidence = indicators.filter((i) => i.weightApplied > 0);
  const contradictoryEvidence = indicators.filter((i) => i.weightApplied < 0);

  const reasons =
    strongestIndicators.length > 0
      ? strongestIndicators.map((i) => `[${i.id}] ${i.title} (+${i.weightApplied} pts)`)
      : ['No positive risk indicators were triggered across completed inspection layers.'];

  const limitations: string[] = [
    ...missingChecks,
    'Automated analysis reflects point-in-time network and intelligence observations and cannot prove benign intent where zero threat matches exist.',
  ];

  return {
    indicators,
    riskAssessment: {
      score,
      classification,
      confidence,
      confidenceExplanation,
      evidenceStrength,
      sourceCoverage: {
        configuredProviders,
        totalProviders: intelResults.length,
        queriedSuccessfully,
        reportingMatches,
        technicalLayersCompleted: techLayersDone,
        totalTechnicalLayers: 5,
      },
      corroborationLevel,
      missingChecks,
      limitations,
      reasons,
      strongestIndicators,
      supportingEvidence,
      contradictoryEvidence,
      layerContributions: (Object.keys(layerBuckets) as DetectionLayer[]).map((layer) => ({
        layer,
        points: layerBuckets[layer].points,
        indicatorCount: layerBuckets[layer].count,
      })),
    },
  };
}
