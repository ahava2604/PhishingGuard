export type ProviderId =
  | 'virustotal'
  | 'google_safe_browsing'
  | 'urlhaus'
  | 'phishtank'
  | 'abuseipdb'
  | 'openphish'
  | 'feodo_tracker'
  | 'dns_rdap_intel';

export interface InvestigatorUser {
  id: string;
  name: string;
  email: string;
  role: 'investigator' | 'admin' | 'guest';
  createdAt: string;
}

export type ProviderStatusLabel =
  | 'CONNECTED'
  | 'NOT CONFIGURED'
  | 'ERROR'
  | 'RATE LIMITED'
  | 'NOT CHECKED'
  | 'AVAILABLE';

export type RiskClassification =
  | 'Very Low Observed Risk'
  | 'Low Risk'
  | 'Moderate Risk'
  | 'High Risk'
  | 'Critical Risk';

export type FinalVerdict =
  | 'CONFIRMED PHISHING MATCH'
  | 'KNOWN MALWARE URL'
  | 'HIGH-RISK / STRONGLY SUSPICIOUS'
  | 'SUSPICIOUS'
  | 'LOW OBSERVED RISK'
  | 'INCONCLUSIVE';

export type ConfidenceLevel = 'High' | 'Moderate' | 'Low';

export type HypothesisEvaluationStatus =
  | 'Supported'
  | 'Partially Supported'
  | 'Not Supported'
  | 'Contradicted'
  | 'Requires Further Verification';

export type IndicatorCategory =
  | 'confirmed_intel'
  | 'technical_high'
  | 'technical_moderate'
  | 'supporting'
  | 'negative_contradictory';

export type IndicatorSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type DetectionLayer =
  | 'URL Structure'
  | 'Domain & Infrastructure'
  | 'Website Behaviour'
  | 'Threat Intelligence'
  | 'Independent Heuristics';

export interface TechnicalIndicator {
  id: string;
  layer: DetectionLayer;
  code: string;
  title: string;
  description: string;
  severity: IndicatorSeverity;
  category: IndicatorCategory;
  rawWeight: number;
  weightApplied: number;
  deduplicated: boolean;
  source: string;
  observedAt: string;
  metadata?: Record<string, unknown>;
}

export interface ProviderStatusSummary {
  id: ProviderId;
  name: string;
  roleDescription: string;
  requiresApiKey: boolean;
  status: ProviderStatusLabel;
  configured: boolean;
  configSource: 'env' | 'vault' | 'public_feed' | 'none';
  maskedHint: string | null;
  lastSuccessfulCheck: string | null;
  lastError: string | null;
  requestsPerformed: number;
  quotaInfo: string | null;
  feedStats: string | null;
  responseTimeMs: number | null;
  endpoint: string;
  keyEnvVar: string;
  setupGuide: string[];
  webRiskEnabled?: boolean;
}

export interface ApiHealthLog {
  id: number;
  providerId: ProviderId;
  providerName: string;
  status: ProviderStatusLabel;
  httpStatus: number | null;
  responseTimeMs: number | null;
  errorMessage: string | null;
  checkedAt: string;
}

export interface IntelligenceResult {
  providerId: ProviderId;
  providerName: string;
  role: string;
  status: ProviderStatusLabel;
  queriedAt: string;
  responseTimeMs: number | null;
  threatMatches: number;
  verdict: 'malicious' | 'suspicious' | 'clean_observed' | 'unverified' | 'error' | 'not_configured' | 'skipped';
  summary: string;
  error?: string;
  cached?: boolean;
  details: Record<string, unknown>;
}

export interface UrlStructureAnalysis {
  valid: boolean;
  parseError?: string;
  normalizedUrl: string;
  scheme: string;
  hostname: string;
  registrableDomain: string;
  tld: string;
  port: string;
  pathname: string;
  queryParams: Record<string, string>;
  urlLength: number;
  subdomainCount: number;
  subdomains: string[];
  isIpLiteral: boolean;
  ipVersion: 'ipv4' | 'ipv6' | null;
  hasPunycode: boolean;
  hasUnicodeHomograph: boolean;
  homographDetails: string[];
  hasEmbeddedCredentials: boolean;
  hasSensitiveQueryParams: boolean;
  sensitiveParamNames: string[];
  percentEncodingCount: number;
  suspiciousTokens: string[];
  brandMentionsInSubdomainOrPath: string[];
  openRedirectParams: string[];
}

export interface DomainAnalysis {
  registrableDomain: string;
  dnsResolved: boolean;
  aRecords: string[];
  aaaaRecords: string[];
  publicIps: string[];
  privateOrReservedIps: string[];
  mxRecords: string[];
  nsRecords: string[];
  hasSpf: boolean;
  hasDmarc: boolean;
  dnsError?: string;
  rdapAvailable: boolean;
  domainRegisteredAt: string | null;
  domainUpdatedAt: string | null;
  domainAgeDays: number | null;
  registrar: string | null;
  rdapError?: string;
  tlsInspected: boolean;
  tlsValid: boolean | null;
  tlsIssuer: string | null;
  tlsSubjectCn: string | null;
  tlsSans: string[];
  tlsValidFrom: string | null;
  tlsValidTo: string | null;
  tlsCertAgeDays: number | null;
  tlsError?: string;
  brandSimilarityMatches: Array<{
    brand: string;
    officialDomain: string;
    distance: number;
    technique: string;
  }>;
}

export interface WebsiteBehaviourAnalysis {
  inspected: boolean;
  skippedReason?: string;
  ssrfBlocked?: boolean;
  ssrfBlockReason?: string;
  initialUrl: string;
  finalUrl: string | null;
  finalDomain: string | null;
  crossDomainRedirect: boolean;
  redirectChain: Array<{
    step: number;
    url: string;
    status: number;
    domain: string;
  }>;
  httpStatus: number | null;
  pageTitle: string | null;
  hasPasswordInput: boolean;
  hasLoginForm: boolean;
  externalFormAction: string | null;
  brandMentionsInTitle: string[];
  securityHeaders: {
    hsts: boolean;
    csp: boolean;
    xFrameOptions: boolean;
  };
  error?: string;
}

export interface RiskAssessment {
  score: number;
  classification: RiskClassification;
  confidence: ConfidenceLevel;
  confidenceExplanation: string;
  evidenceStrength: 'Strong' | 'Moderate' | 'Limited';
  sourceCoverage: {
    configuredProviders: number;
    totalProviders: number;
    queriedSuccessfully: number;
    reportingMatches: number;
    technicalLayersCompleted: number;
    totalTechnicalLayers: number;
  };
  corroborationLevel: string;
  missingChecks: string[];
  limitations: string[];
  reasons: string[];
  strongestIndicators: TechnicalIndicator[];
  supportingEvidence: TechnicalIndicator[];
  contradictoryEvidence: TechnicalIndicator[];
  layerContributions: Array<{
    layer: DetectionLayer;
    points: number;
    indicatorCount: number;
  }>;
}

export interface InvestigatorHypothesis {
  id: string;
  investigationId: string;
  hypothesisText: string;
  evaluation: HypothesisEvaluationStatus;
  supportingIndicatorIds: string[];
  contradictoryIndicatorIds: string[];
  missingEvidence: string[];
  guidance: string[];
  createdAt: string;
}

export interface InvestigationHint {
  id: string;
  category: string;
  title: string;
  priority: 'high' | 'medium' | 'low';
  rationale: string;
  nextSteps: string[];
}

export interface FinalAssessment {
  investigationId: string;
  submittedUrl: string;
  analyzedDomain: string;
  completedAt: string;
  riskScore: number;
  riskClassification: RiskClassification;
  confidence: ConfidenceLevel;
  verdict: FinalVerdict;
  conclusionNarrative: string;
  recommendedNextSteps: string[];
  limitations: string[];
}

export interface InvestigationReport {
  id: string;
  investigationId: string;
  status: 'Draft' | 'Approved';
  investigatorRemarks: string;
  approvedBy: string | null;
  approvedAt: string | null;
  generatedAt: string;
}

export interface InvestigationRecord {
  id: string;
  submittedUrl: string;
  normalizedUrl: string;
  analyzedDomain: string;
  createdAt: string;
  completedAt: string;
  scanOptions: {
    liveBehaviourInspection: boolean;
    allowVirusTotalSubmission: boolean;
    fixtureMode: boolean;
  };
  urlStructure: UrlStructureAnalysis;
  domainAnalysis: DomainAnalysis;
  websiteBehaviour: WebsiteBehaviourAnalysis;
  intelligenceResults: IntelligenceResult[];
  indicators: TechnicalIndicator[];
  riskAssessment: RiskAssessment;
  hypotheses: InvestigatorHypothesis[];
  hints: InvestigationHint[];
  finalAssessment: FinalAssessment;
  report: InvestigationReport;
}

export interface InvestigationSummary {
  id: string;
  submittedUrl: string;
  analyzedDomain: string;
  createdAt: string;
  riskScore: number;
  riskClassification: RiskClassification;
  confidence: ConfidenceLevel;
  verdict: FinalVerdict;
  providersQueried: number;
  providersMatched: number;
  reportStatus: 'Draft' | 'Approved';
}

export interface ValidationCaseResult {
  id: string;
  name: string;
  category: string;
  inputUrl: string;
  expectedPositive: boolean;
  predictedPositive: boolean;
  expectedVerdictHint: string;
  actualVerdict: FinalVerdict;
  riskScore: number;
  confidence: ConfidenceLevel;
  providersQueried: number;
  providersMatched: number;
  passedExpectation: boolean;
  notes: string;
}

export interface ValidationSuiteSummary {
  executedAt: string;
  totalCases: number;
  passedCases: number;
  truePositives: number;
  trueNegatives: number;
  falsePositives: number;
  falseNegatives: number;
  precision: number | null;
  recall: number | null;
  falsePositiveRate: number | null;
  falseNegativeRate: number | null;
  cases: ValidationCaseResult[];
}
