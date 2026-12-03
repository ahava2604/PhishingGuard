import crypto from 'node:crypto';
import type {
  DomainAnalysis,
  FinalAssessment,
  FinalVerdict,
  HypothesisEvaluationStatus,
  IntelligenceResult,
  InvestigationHint,
  InvestigatorHypothesis,
  RiskAssessment,
  TechnicalIndicator,
  UrlStructureAnalysis,
  WebsiteBehaviourAnalysis,
} from '../src/types/phishguard.ts';

export function determineFinalVerdict(params: {
  urlInfo: UrlStructureAnalysis;
  indicators: TechnicalIndicator[];
  intelResults: IntelligenceResult[];
  riskAssessment: RiskAssessment;
}): FinalVerdict {
  const { urlInfo, indicators, intelResults, riskAssessment } = params;

  if (!urlInfo.valid) {
    return 'INCONCLUSIVE';
  }

  const hasVerifiedPhish = indicators.some(
    (i) => i.code === 'PHISHTANK_CONFIRMED_PHISH' || i.code === 'OPENPHISH_CONFIRMED_PHISH'
  );
  const gsbMatch = intelResults.find(
    (r) => r.providerId === 'google_safe_browsing' && r.verdict === 'malicious'
  );
  const gsbTypes = ((gsbMatch?.details?.matches as Array<{ threatType?: string }> | undefined) ?? []).map(
    (m) => m.threatType
  );
  const hasGsbPhish = gsbTypes.includes('SOCIAL_ENGINEERING');
  const hasGsbMalware = gsbTypes.includes('MALWARE') || gsbTypes.includes('UNWANTED_SOFTWARE');
  const hasUrlhausMalware = indicators.some((i) => i.code === 'URLHAUS_MALWARE_URL');

  if (hasVerifiedPhish || hasGsbPhish) {
    return 'CONFIRMED PHISHING MATCH';
  }
  if (hasUrlhausMalware || hasGsbMalware) {
    return 'KNOWN MALWARE URL';
  }

  const highTechCount = indicators.filter((i) => i.category === 'technical_high').length;
  const modTechCount = indicators.filter((i) => i.category === 'technical_moderate').length;
  const hasConfirmedVt = indicators.some((i) => i.code === 'VT_MULTI_ENGINE_MALICIOUS');

  if (hasConfirmedVt || riskAssessment.score >= 60 || highTechCount >= 2) {
    return 'HIGH-RISK / STRONGLY SUSPICIOUS';
  }

  if (riskAssessment.score >= 25 || highTechCount >= 1 || modTechCount >= 2) {
    return 'SUSPICIOUS';
  }

  if (riskAssessment.sourceCoverage.technicalLayersCompleted >= 1) {
    return 'LOW OBSERVED RISK';
  }

  return 'INCONCLUSIVE';
}

export function evaluateInvestigatorHypothesis(params: {
  investigationId: string;
  hypothesisText: string;
  urlInfo: UrlStructureAnalysis;
  domainAnalysis: DomainAnalysis;
  websiteBehaviour: WebsiteBehaviourAnalysis;
  intelResults: IntelligenceResult[];
  indicators: TechnicalIndicator[];
  riskAssessment: RiskAssessment;
}): InvestigatorHypothesis {
  const {
    investigationId,
    hypothesisText,
    urlInfo,
    domainAnalysis,
    websiteBehaviour,
    intelResults,
    indicators,
    riskAssessment,
  } = params;

  const lower = hypothesisText.toLowerCase();
  const isBankOrBrandHyp =
    /bank|impersonat|brand|spoof|lookalike|paypal|microsoft|apple|google|chase|financial/.test(lower);
  const isRedirectHyp = /redirect|forward|chain|destination|bounce|lure/.test(lower);
  const isCredentialHyp = /credential|login|password|harvest|form|steal|collect/.test(lower);
  const isMalwareHyp = /malware|payload|dropper|trojan|virus|download|urlhaus/.test(lower);
  const isPhishHyp = /phish|fraud|scam|deceptive/.test(lower);

  const positive = indicators.filter((i) => i.weightApplied > 0);
  const negative = indicators.filter((i) => i.weightApplied < 0);

  let relevantSupporting: TechnicalIndicator[] = [];
  if (isBankOrBrandHyp) {
    relevantSupporting = positive.filter((i) =>
      [
        'DOMAIN_BRAND_IMPERSONATION',
        'BRAND_SUBDOMAIN_OR_PATH',
        'PUNYCODE_HOMOGRAPH',
        'TITLE_BRAND_MISMATCH',
        'PHISHTANK_CONFIRMED_PHISH',
        'GSB_THREAT_MATCH',
      ].includes(i.code)
    );
  } else if (isRedirectHyp) {
    relevantSupporting = positive.filter((i) =>
      ['CROSS_DOMAIN_REDIRECT', 'OPEN_REDIRECT_PATTERN', 'URL_OBFUSCATION_ENCODING'].includes(i.code)
    );
  } else if (isCredentialHyp) {
    relevantSupporting = positive.filter((i) =>
      [
        'SUSPICIOUS_PASSWORD_FORM',
        'EXTERNAL_FORM_EXFILTRATION',
        'SUSPICIOUS_AUTH_TOKENS',
        'EMBEDDED_URL_CREDENTIALS',
        'PHISHTANK_CONFIRMED_PHISH',
      ].includes(i.code)
    );
  } else if (isMalwareHyp) {
    relevantSupporting = positive.filter((i) =>
      ['URLHAUS_MALWARE_URL', 'VT_MULTI_ENGINE_MALICIOUS', 'GSB_THREAT_MATCH'].includes(i.code)
    );
  } else if (isPhishHyp) {
    relevantSupporting = positive;
  } else {
    relevantSupporting = positive;
  }

  // Also include corroborating general positive indicators if domain-specific subset found something
  const supportingIds = Array.from(new Set(relevantSupporting.map((i) => i.id)));
  const contradictoryIds = negative.map((i) => i.id);

  let evaluation: HypothesisEvaluationStatus = 'Requires Further Verification';
  const missingEvidence: string[] = [...riskAssessment.missingChecks];
  const guidance: string[] = [];

  if (!urlInfo.valid) {
    evaluation = 'Requires Further Verification';
    guidance.push('Provide a valid, complete HTTP/HTTPS URL before testing this hypothesis.');
  } else if (
    isRedirectHyp &&
    !websiteBehaviour.inspected &&
    urlInfo.openRedirectParams.length === 0
  ) {
    evaluation = 'Requires Further Verification';
    missingEvidence.unshift('Live HTTP redirect-chain inspection has not been executed.');
    guidance.push(
      'Run safe server-side HTTP redirect inspection (Layer 3) or inspect HTTP 301/302 Location headers manually.'
    );
  } else if (
    isCredentialHyp &&
    !websiteBehaviour.inspected &&
    supportingIds.length === 0
  ) {
    evaluation = 'Requires Further Verification';
    missingEvidence.unshift('HTML form / DOM inspection has not been executed.');
    guidance.push(
      'Inspect the rendered DOM or source HTML in an isolated sandbox to verify whether password inputs or external form POST actions exist.'
    );
  } else if (
    supportingIds.some((id) =>
      indicators.find(
        (x) =>
          x.id === id &&
          (x.category === 'confirmed_intel' || x.category === 'technical_high')
      )
    ) &&
    !indicators.some((i) => i.code === 'VERIFIED_OFFICIAL_DOMAIN')
  ) {
    evaluation =
      supportingIds.length >= 2 ||
      supportingIds.some(
        (id) => indicators.find((x) => x.id === id)?.category === 'confirmed_intel'
      )
        ? 'Supported'
        : 'Partially Supported';
  } else if (supportingIds.length > 0) {
    evaluation = 'Partially Supported';
  } else if (
    indicators.some((i) => i.code === 'VERIFIED_OFFICIAL_DOMAIN') &&
    positive.length === 0
  ) {
    evaluation = 'Contradicted';
  } else if (riskAssessment.sourceCoverage.queriedSuccessfully >= 2 && positive.length === 0) {
    evaluation = 'Not Supported';
  } else {
    evaluation = 'Requires Further Verification';
  }

  if (isBankOrBrandHyp) {
    guidance.push(
      `Compare registrable domain "${urlInfo.registrableDomain}" against the official institution domain.`,
      domainAnalysis.rdapAvailable
        ? `Verify registrar "${domainAnalysis.registrar ?? 'unknown'}" and registration date ${domainAnalysis.domainRegisteredAt ?? 'N/A'}.`
        : 'Perform manual WHOIS/RDAP verification since automated RDAP data was unavailable.'
    );
  }
  if (isRedirectHyp) {
    guidance.push(
      'Review every redirect hop and confirm whether the final destination domain differs from the submitted host.'
    );
  }
  if (intelResults.every((r) => r.threatMatches === 0)) {
    guidance.push(
      'Zero threat intelligence matches does NOT prove safety; prioritize structural, DNS, and isolated content checks.'
    );
  }
  if (guidance.length === 0) {
    guidance.push(
      'Correlate technical indicators with email headers (SPF/DKIM/DMARC) or user-reported delivery context.'
    );
  }

  return {
    id: `HYP-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
    investigationId,
    hypothesisText: hypothesisText.trim(),
    evaluation,
    supportingIndicatorIds: supportingIds,
    contradictoryIndicatorIds: contradictoryIds,
    missingEvidence: Array.from(new Set(missingEvidence)),
    guidance: Array.from(new Set(guidance)),
    createdAt: new Date().toISOString(),
  };
}

export function generateInvestigationHints(params: {
  urlInfo: UrlStructureAnalysis;
  domainAnalysis: DomainAnalysis;
  websiteBehaviour: WebsiteBehaviourAnalysis;
  intelResults: IntelligenceResult[];
  indicators: TechnicalIndicator[];
}): InvestigationHint[] {
  const { urlInfo, domainAnalysis, websiteBehaviour, intelResults, indicators } = params;
  const hints: InvestigationHint[] = [];

  if (!urlInfo.valid) {
    hints.push({
      id: 'HINT-INVALID-URL',
      category: 'Input Validation',
      title: 'Correct malformed URL syntax before escalation',
      priority: 'high',
      rationale: urlInfo.parseError || 'Input failed URL parsing.',
      nextSteps: [
        'Extract the full raw URL including scheme (http/https) from the source email or alert.',
        'Remove defanging brackets ([.], hxxp) cleanly before resubmitting.',
      ],
    });
    return hints;
  }

  if (
    domainAnalysis.brandSimilarityMatches.length > 0 ||
    urlInfo.brandMentionsInSubdomainOrPath.length > 0
  ) {
    const targetBrands = [
      ...domainAnalysis.brandSimilarityMatches.map((m) => `${m.brand} (${m.officialDomain})`),
      ...urlInfo.brandMentionsInSubdomainOrPath,
    ];
    hints.push({
      id: 'HINT-BRAND-CHECK',
      category: 'Brand Impersonation',
      title: 'Verify official ownership vs. registrable domain',
      priority: 'high',
      rationale: `Detected potential impersonation signals referencing: ${Array.from(new Set(targetBrands)).join(', ')}.`,
      nextSteps: [
        `Compare registrable domain "${urlInfo.registrableDomain}" against the institution's verified official domain.`,
        `Inspect subdomain chain "${urlInfo.subdomains.join('.') || '(none)'}" for deceptive brand stuffing.`,
        'Check RDAP registrar & domain creation date separately from TLS certificate issuance date.',
        'Cross-check PhishTank and Google Safe Browsing for active social-engineering takedown status.',
      ],
    });
  }

  if (websiteBehaviour.crossDomainRedirect || urlInfo.openRedirectParams.length > 0) {
    hints.push({
      id: 'HINT-REDIRECT-CHAIN',
      category: 'Redirect Forensics',
      title: 'Preserve and trace multi-hop redirect chain',
      priority: 'high',
      rationale: websiteBehaviour.crossDomainRedirect
        ? `Initial domain "${urlInfo.registrableDomain}" redirected to "${websiteBehaviour.finalDomain}".`
        : `Query string includes open-redirect parameters (${urlInfo.openRedirectParams.join(', ')}).`,
      nextSteps: [
        'Examine each redirect hop status code (301/302/307) and Location header.',
        'Verify whether the initial domain is an abused legitimate open-redirector.',
        'Preserve full redirect artifacts before taking containment or blocklist action.',
      ],
    });
  }

  const connectedProviders = intelResults.filter((r) => r.status === 'CONNECTED');
  const totalMatches = connectedProviders.reduce((acc, r) => acc + r.threatMatches, 0);
  if (totalMatches === 0) {
    hints.push({
      id: 'HINT-ZERO-TI-MATCH',
      category: 'Intelligence Coverage',
      title: 'Do not treat zero threat-intel matches as proof of safety',
      priority: connectedProviders.length === 0 ? 'high' : 'medium',
      rationale:
        connectedProviders.length === 0
          ? 'Zero external threat intelligence providers responded; detection currently relies exclusively on local structural, DNS/RDAP/TLS, and heuristic layers.'
          : `${connectedProviders.length} connected provider(s) returned zero matches, which is common for zero-hour phishing URLs.`,
      nextSteps: [
        'Continue structural, homograph, and domain-age verification.',
        'Inspect landing page behaviour in an isolated browser sandbox if safe.',
        'Document unconfigured or unreachable threat intelligence providers in the final report.',
      ],
    });
  }

  const abuseRes = intelResults.find(
    (r) => r.providerId === 'abuseipdb' && r.status === 'CONNECTED' && r.verdict !== 'skipped'
  );
  if (abuseRes && Number(abuseRes.details?.abuseConfidenceScore ?? 0) >= 25) {
    hints.push({
      id: 'HINT-SHARED-IP',
      category: 'Infrastructure Attribution',
      title: 'Assess shared hosting vs. dedicated infrastructure for IP reputation',
      priority: 'medium',
      rationale: `AbuseIPDB reported ${abuseRes.details?.abuseConfidenceScore}% confidence on ${abuseRes.details?.ipAddress} (${abuseRes.details?.isp ?? 'unknown ISP'}).`,
      nextSteps: [
        'Check whether the IP belongs to a CDN, cloud provider, or shared hosting pool.',
        'Do not attribute malicious intent to the website solely from IP abuse reports.',
        'Use passive DNS / reverse-IP history to inspect co-hosted domains.',
      ],
    });
  }

  if (
    indicators.some((i) => i.code === 'URL_OBFUSCATION_ENCODING' || i.code === 'IP_LITERAL_HOST')
  ) {
    hints.push({
      id: 'HINT-OBFUSCATION',
      category: 'URL Obfuscation',
      title: 'Decode obfuscated URL components and verify host identity',
      priority: 'high',
      rationale: 'URL uses raw IP addressing or heavy percent-encoding.',
      nextSteps: [
        'Decode all percent-encoded path and query segments to uncover hidden brand names or redirect targets.',
        'Check ASN ownership and reverse PTR records for IP-hosted URLs.',
      ],
    });
  }

  return hints;
}

export function buildFinalAssessment(params: {
  investigationId: string;
  urlInfo: UrlStructureAnalysis;
  domainAnalysis: DomainAnalysis;
  intelResults: IntelligenceResult[];
  indicators: TechnicalIndicator[];
  riskAssessment: RiskAssessment;
  hypotheses: InvestigatorHypothesis[];
  hints: InvestigationHint[];
}): FinalAssessment {
  const {
    investigationId,
    urlInfo,
    domainAnalysis,
    intelResults,
    indicators,
    riskAssessment,
    hypotheses,
    hints,
  } = params;

  const verdict = determineFinalVerdict({
    urlInfo,
    indicators,
    intelResults,
    riskAssessment,
  });

  const positiveFindings = riskAssessment.strongestIndicators.map((i) => `${i.title} [${i.id}]`);
  const cleanSources = intelResults
    .filter((r) => r.status === 'CONNECTED' && r.threatMatches === 0)
    .map((r) => r.providerName);

  const contradictoryText =
    riskAssessment.contradictoryEvidence.length > 0
      ? riskAssessment.contradictoryEvidence.map((c) => c.title).join('; ')
      : 'no strong contradictory benign indicators';

  const missingText =
    riskAssessment.missingChecks.length > 0
      ? riskAssessment.missingChecks.join('; ')
      : 'no critical missing checks';

  const hypSummary =
    hypotheses.length > 0
      ? hypotheses.map((h) => `"${h.hypothesisText}" -> ${h.evaluation}`).join('; ')
      : 'No formal investigator hypothesis has been submitted yet (open Investigator Insights to evaluate a hypothesis)';

  const recommendedNextSteps = Array.from(
    new Set(hints.flatMap((h) => h.nextSteps))
  ).slice(0, 6);

  if (recommendedNextSteps.length === 0) {
    recommendedNextSteps.push(
      'Archive investigation evidence and retain URL indicators for correlation if new user reports arrive.'
    );
  }

  const findingsSummary =
    positiveFindings.length > 0
      ? positiveFindings.join('; ')
      : 'no significant malicious or structural phishing indicators in the performed checks';

  const cleanListText =
    cleanSources.length > 0
      ? cleanSources.join(', ')
      : 'none (no connected threat intelligence feeds returned clean observations)';

  const conclusionNarrative = [
    `Based on the available URL structural analysis, domain and infrastructure inspection, threat intelligence lookups, and heuristic evaluation, this target (${urlInfo.normalizedUrl}) exhibits ${findingsSummary}.`,
    positiveFindings.length > 0
      ? `The strongest supporting evidence includes: ${positiveFindings.slice(0, 3).join('; ')}.`
      : 'No strong positive threat indicators were observed across the completed layers.',
    `The following connected intelligence checks returned no known threat matches: ${cleanListText}.`,
    `The investigation also documented contradictory signals (${contradictoryText}) and analytical gaps (${missingText}).`,
    `Investigator hypothesis status: ${hypSummary}.`,
    `Recommended next steps are: ${recommendedNextSteps.slice(0, 3).join(' ')}.`,
    `Overall Verdict: ${verdict} (Risk Score ${riskAssessment.score}/100 · ${riskAssessment.classification} · Analysis Confidence: ${riskAssessment.confidence}). This assessment reflects the available technical evidence at the time of analysis and is not a definitive legal determination.`,
  ].join('\n\n');

  return {
    investigationId,
    submittedUrl: urlInfo.normalizedUrl,
    analyzedDomain: urlInfo.registrableDomain || urlInfo.hostname || '(invalid)',
    completedAt: new Date().toISOString(),
    riskScore: riskAssessment.score,
    riskClassification: riskAssessment.classification,
    confidence: riskAssessment.confidence,
    verdict,
    conclusionNarrative,
    recommendedNextSteps,
    limitations: riskAssessment.limitations,
  };
}
