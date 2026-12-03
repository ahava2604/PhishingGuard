/**
 * Netlify Serverless Function Entrypoint for PhishGuard AI 2.0
 * Reads VIRUSTOTAL_API_KEY, GOOGLE_SAFE_BROWSING_API_KEY, URLHAUS_AUTH_KEY,
 * PHISHTANK_APP_KEY, ABUSEIPDB_API_KEY, and GEMINI_API_KEY exclusively from
 * server-side Netlify Environment Variables.
 */
import { analyzeDomainAndInfra, analyzeUrlStructure, buildIndicatorsAndScore } from '../../server/detectionEngine.ts';
import { buildFinalAssessment, generateInvestigationHints } from '../../server/hypothesisEngine.ts';
import { queryAllThreatIntel } from '../../server/threatIntel.ts';

export const handler = async (event: {
  path: string;
  httpMethod: string;
  body: string | null;
}) => {
  const headers = { 'Content-Type': 'application/json' };

  if (event.httpMethod === 'GET' && event.path.endsWith('/health')) {
    return {
      statusCode: 200,
      headers,
      body: JSON.stringify({ status: 'ok', runtime: 'netlify-functions' }),
    };
  }

  if (event.httpMethod === 'POST' && event.path.endsWith('/scan')) {
    try {
      const payload = JSON.parse(event.body || '{}') as { url?: string; allowVirusTotalSubmission?: boolean };
      const rawUrl = (payload.url || '').trim();
      if (!rawUrl) {
        return { statusCode: 400, headers, body: JSON.stringify({ error: 'URL is required.' }) };
      }
      const urlStructure = analyzeUrlStructure(rawUrl);
      const domainAnalysis = await analyzeDomainAndInfra(urlStructure, false);
      const intelResults = await queryAllThreatIntel({
        url: urlStructure.normalizedUrl,
        domain: urlStructure.registrableDomain || urlStructure.hostname,
        hostname: urlStructure.hostname,
        isIpLiteral: urlStructure.isIpLiteral,
        publicIps: domainAnalysis.publicIps,
        allowVirusTotalSubmission: Boolean(payload.allowVirusTotalSubmission),
        hasSensitiveParams: urlStructure.hasSensitiveQueryParams,
      });
      const { indicators, riskAssessment } = buildIndicatorsAndScore({
        urlInfo: urlStructure,
        domainAnalysis,
        websiteBehaviour: {
          inspected: false,
          skippedReason: 'Use synchronous server mode or enable live inspection flag.',
          initialUrl: urlStructure.normalizedUrl,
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
        },
        intelResults,
      });
      const hints = generateInvestigationHints({
        urlInfo: urlStructure,
        domainAnalysis,
        websiteBehaviour: {
          inspected: false,
          initialUrl: urlStructure.normalizedUrl,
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
        },
        intelResults,
        indicators,
      });
      const finalAssessment = buildFinalAssessment({
        investigationId: `NF-${Date.now()}`,
        urlInfo: urlStructure,
        domainAnalysis,
        intelResults,
        indicators,
        riskAssessment,
        hypotheses: [],
        hints,
      });

      return {
        statusCode: 200,
        headers,
        body: JSON.stringify({ urlStructure, domainAnalysis, intelResults, indicators, riskAssessment, hints, finalAssessment }),
      };
    } catch (err) {
      return {
        statusCode: 500,
        headers,
        body: JSON.stringify({ error: err instanceof Error ? err.message : 'Scan error' }),
      };
    }
  }

  return { statusCode: 404, headers, body: JSON.stringify({ error: 'Not found' }) };
};
