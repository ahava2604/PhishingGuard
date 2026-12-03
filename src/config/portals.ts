import type React from 'react';
import {
  Activity,
  Compass,
  FileText,
  FlaskConical,
  Globe,
  History,
  LayoutDashboard,
  LogIn,
  Radio,
  Scale,
  Search,
  Settings,
  ShieldCheck,
} from 'lucide-react';

export type NavTab =
  | 'signin'
  | 'overview'
  | 'scanner'
  | 'sources'
  | 'domain'
  | 'analysis'
  | 'insights'
  | 'assessment'
  | 'history'
  | 'reports'
  | 'validation'
  | 'config';

export type PortalCategoryId =
  | 'signin_portal'
  | 'dashboard'
  | 'live_feeds'
  | 'cases'
  | 'governance';

export interface PortalFeatureItem {
  id: NavTab;
  label: string;
  shortLabel: string;
  categoryLabel: string;
  summary: string;
  requiresInvestigatorAuth?: boolean;
  Icon: React.FC<{ className?: string }>;
}

export interface PortalCategoryGroup {
  id: PortalCategoryId;
  index: string;
  name: string;
  shortName: string;
  description: string;
  Icon: React.FC<{ className?: string }>;
  items: PortalFeatureItem[];
}

export const PORTAL_CATEGORIES: PortalCategoryGroup[] = [
  {
    id: 'signin_portal',
    index: '01',
    name: 'Sign-In & Welcome',
    shortName: 'Sign-In',
    description: 'Welcome launchpad, investigator login, registration, and guest session portal',
    Icon: LogIn,
    items: [
      {
        id: 'signin',
        label: 'Welcome & Sign-In',
        shortLabel: 'Sign-In Portal',
        categoryLabel: 'Auth & Entry',
        summary: 'Sign in with investigator credentials, create an account, or launch a Guest session.',
        requiresInvestigatorAuth: false,
        Icon: LogIn,
      },
    ],
  },
  {
    id: 'dashboard',
    index: '02',
    name: 'Dashboard',
    shortName: 'Dashboard',
    description: 'Command overview, 5-layer URL scanner, DNS/RDAP/TLS telemetry, and evidence breakdown',
    Icon: LayoutDashboard,
    items: [
      {
        id: 'overview',
        label: 'Command Overview',
        shortLabel: 'Overview',
        categoryLabel: 'Operations Hub',
        summary: 'Quick URL launchpad, risk score distribution, and active feed telemetry.',
        requiresInvestigatorAuth: true,
        Icon: LayoutDashboard,
      },
      {
        id: 'scanner',
        label: 'URL Scanner',
        shortLabel: 'Scanner',
        categoryLabel: 'Multi-Layer Scan',
        summary: 'Run 5-layer phishing & malware analysis with optional SSRF-safe HTTP tracing.',
        requiresInvestigatorAuth: true,
        Icon: Search,
      },
      {
        id: 'domain',
        label: 'Domain Intelligence',
        shortLabel: 'Domain & TLS',
        categoryLabel: 'Infrastructure',
        summary: 'Inspect resolved public IPs, SPF/DMARC mail auth, RDAP age, and TLS issuer.',
        requiresInvestigatorAuth: true,
        Icon: Globe,
      },
      {
        id: 'analysis',
        label: 'Threat Analysis',
        shortLabel: 'Threat Analysis',
        categoryLabel: 'Evidence Ledger',
        summary: 'Layer-by-layer score breakdown, deduplicated indicators, and IOC defanging.',
        requiresInvestigatorAuth: true,
        Icon: Activity,
      },
    ],
  },
  {
    id: 'live_feeds',
    index: '03',
    name: 'Live Feeds',
    shortName: 'Live Feeds',
    description: 'Real-time threat intelligence feeds, target prober, hypotheses, and DFIR insights',
    Icon: Radio,
    items: [
      {
        id: 'sources',
        label: 'Live Threat Feeds',
        shortLabel: 'Sources & Probe',
        categoryLabel: 'Real-Time TI',
        summary: 'Inspect OpenPhish, Feodo Tracker, DNS/RDAP feeds, latency tests, and health logs.',
        requiresInvestigatorAuth: false,
        Icon: Radio,
      },
      {
        id: 'insights',
        label: 'Investigator Insights',
        shortLabel: 'Insights & AI',
        categoryLabel: 'Analyst Guidance',
        summary: 'Test investigative hypotheses, review DFIR hints, and query grounded reasoning.',
        requiresInvestigatorAuth: true,
        Icon: Compass,
      },
    ],
  },
  {
    id: 'cases',
    index: '04',
    name: 'Cases & Reports',
    shortName: 'Reports',
    description: 'Formal security verdicts, persisted case archive, and signed PDF export',
    Icon: FileText,
    items: [
      {
        id: 'assessment',
        label: 'Final Assessments',
        shortLabel: 'Assessments',
        categoryLabel: 'Verdict & Proof',
        summary: 'Forensic verdict, supporting vs contradictory evidence, and next steps.',
        requiresInvestigatorAuth: true,
        Icon: Scale,
      },
      {
        id: 'history',
        label: 'Investigation History',
        shortLabel: 'History',
        categoryLabel: 'Case Archive',
        summary: 'Filter and reopen persisted forensic investigations by verdict or risk band.',
        requiresInvestigatorAuth: true,
        Icon: History,
      },
      {
        id: 'reports',
        label: 'Report Centre',
        shortLabel: 'PDF Reports',
        categoryLabel: 'Sign-Off & Export',
        summary: 'Record analyst remarks, approve findings, and export formatted PDF dossiers.',
        requiresInvestigatorAuth: true,
        Icon: FileText,
      },
    ],
  },
  {
    id: 'governance',
    index: '05',
    name: 'Governance & API',
    shortName: 'API & Tests',
    description: '10-case precision/recall benchmarks and encrypted server API vault',
    Icon: ShieldCheck,
    items: [
      {
        id: 'validation',
        label: 'Validation Suite',
        shortLabel: 'Validation',
        categoryLabel: 'Benchmarking',
        summary: 'Execute 10 safe benchmark fixtures and verify precision, recall, FPR, and FNR.',
        requiresInvestigatorAuth: true,
        Icon: FlaskConical,
      },
      {
        id: 'config',
        label: 'API Configuration',
        shortLabel: 'API Vault',
        categoryLabel: 'Admin Secrets',
        summary: 'Manage AES-256 encrypted optional provider keys and Web Risk mode.',
        requiresInvestigatorAuth: false,
        Icon: Settings,
      },
    ],
  },
];

export function findPortalByTab(tab: NavTab): {
  portal: PortalCategoryGroup;
  feature: PortalFeatureItem;
} {
  for (const portal of PORTAL_CATEGORIES) {
    const feature = portal.items.find((item) => item.id === tab);
    if (feature) return { portal, feature };
  }
  return {
    portal: PORTAL_CATEGORIES[0],
    feature: PORTAL_CATEGORIES[0].items[0],
  };
}
