-- PhishGuard AI 2.0 — Supabase PostgreSQL Schema with Row Level Security (RLS)
-- Deploy this migration to Supabase SQL Editor for production Netlify + Supabase deployments.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS public.users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  auth_uid UUID UNIQUE,
  email TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL DEFAULT 'investigator' CHECK (role IN ('admin', 'investigator', 'viewer')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.threat_intelligence_providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  role_description TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  key_env_var TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'NOT CHECKED',
  last_successful_check TIMESTAMPTZ,
  last_error TEXT,
  requests_performed INTEGER NOT NULL DEFAULT 0,
  quota_info TEXT,
  last_response_time_ms INTEGER,
  web_risk_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.api_health_checks (
  id BIGSERIAL PRIMARY KEY,
  provider_id TEXT NOT NULL REFERENCES public.threat_intelligence_providers(id) ON DELETE CASCADE,
  status TEXT NOT NULL,
  http_status INTEGER,
  response_time_ms INTEGER,
  error_message TEXT,
  checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.investigations (
  id TEXT PRIMARY KEY,
  user_id UUID REFERENCES public.users(id) ON DELETE SET NULL,
  submitted_url TEXT NOT NULL,
  normalized_url TEXT NOT NULL,
  analyzed_domain TEXT NOT NULL,
  scan_options JSONB NOT NULL DEFAULT '{}'::jsonb,
  url_structure JSONB NOT NULL DEFAULT '{}'::jsonb,
  domain_analysis JSONB NOT NULL DEFAULT '{}'::jsonb,
  website_behaviour JSONB NOT NULL DEFAULT '{}'::jsonb,
  final_assessment JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.scanned_urls (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  investigation_id TEXT NOT NULL REFERENCES public.investigations(id) ON DELETE CASCADE,
  submitted_url TEXT NOT NULL,
  normalized_url TEXT NOT NULL,
  scheme TEXT NOT NULL,
  hostname TEXT NOT NULL,
  registrable_domain TEXT NOT NULL,
  is_ip_literal BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.intelligence_results (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  investigation_id TEXT NOT NULL REFERENCES public.investigations(id) ON DELETE CASCADE,
  provider_id TEXT NOT NULL REFERENCES public.threat_intelligence_providers(id) ON DELETE CASCADE,
  status TEXT NOT NULL,
  verdict TEXT NOT NULL,
  threat_matches INTEGER NOT NULL DEFAULT 0,
  response_time_ms INTEGER,
  summary TEXT NOT NULL,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  error_message TEXT,
  queried_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.technical_indicators (
  id TEXT NOT NULL,
  investigation_id TEXT NOT NULL REFERENCES public.investigations(id) ON DELETE CASCADE,
  layer TEXT NOT NULL,
  code TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  raw_weight NUMERIC(5,2) NOT NULL,
  weight_applied NUMERIC(5,2) NOT NULL,
  deduplicated BOOLEAN NOT NULL DEFAULT FALSE,
  source TEXT NOT NULL,
  observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  metadata JSONB,
  PRIMARY KEY (investigation_id, id)
);

CREATE TABLE IF NOT EXISTS public.risk_assessments (
  investigation_id TEXT PRIMARY KEY REFERENCES public.investigations(id) ON DELETE CASCADE,
  score INTEGER NOT NULL CHECK (score >= 0 AND score <= 100),
  classification TEXT NOT NULL,
  confidence TEXT NOT NULL,
  assessment JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.investigator_hypotheses (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  investigation_id TEXT NOT NULL REFERENCES public.investigations(id) ON DELETE CASCADE,
  hypothesis_text TEXT NOT NULL,
  evaluation TEXT NOT NULL,
  supporting_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  contradictory_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  missing_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
  guidance JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.investigation_hints (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  investigation_id TEXT NOT NULL REFERENCES public.investigations(id) ON DELETE CASCADE,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  priority TEXT NOT NULL,
  rationale TEXT NOT NULL,
  next_steps JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE TABLE IF NOT EXISTS public.reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  investigation_id TEXT NOT NULL UNIQUE REFERENCES public.investigations(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'Draft' CHECK (status IN ('Draft', 'Approved')),
  investigator_remarks TEXT NOT NULL DEFAULT '',
  approved_by TEXT,
  approved_at TIMESTAMPTZ,
  generated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.audit_events (
  id BIGSERIAL PRIMARY KEY,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  details JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enable Row Level Security across all tables
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threat_intelligence_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.api_health_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.investigations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scanned_urls ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.intelligence_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.technical_indicators ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.risk_assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.investigator_hypotheses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.investigation_hints ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_events ENABLE ROW LEVEL SECURITY;

-- Policies: Users can access only their own investigations; admins can manage providers & view audits.
-- API secrets are NEVER stored in public Supabase tables (stored exclusively in Netlify/Server env vars).

CREATE POLICY users_self_read ON public.users
  FOR SELECT USING (auth.uid() = auth_uid);

CREATE POLICY providers_authenticated_read ON public.threat_intelligence_providers
  FOR SELECT TO authenticated USING (true);

CREATE POLICY investigations_owner_all ON public.investigations
  FOR ALL TO authenticated
  USING (user_id IN (SELECT id FROM public.users WHERE auth_uid = auth.uid()))
  WITH CHECK (user_id IN (SELECT id FROM public.users WHERE auth_uid = auth.uid()));

CREATE POLICY scanned_urls_owner_all ON public.scanned_urls
  FOR ALL TO authenticated
  USING (investigation_id IN (
    SELECT id FROM public.investigations WHERE user_id IN (SELECT id FROM public.users WHERE auth_uid = auth.uid())
  ));

CREATE POLICY intel_results_owner_read ON public.intelligence_results
  FOR SELECT TO authenticated
  USING (investigation_id IN (
    SELECT id FROM public.investigations WHERE user_id IN (SELECT id FROM public.users WHERE auth_uid = auth.uid())
  ));

CREATE POLICY indicators_owner_read ON public.technical_indicators
  FOR SELECT TO authenticated
  USING (investigation_id IN (
    SELECT id FROM public.investigations WHERE user_id IN (SELECT id FROM public.users WHERE auth_uid = auth.uid())
  ));

CREATE POLICY risk_assessments_owner_read ON public.risk_assessments
  FOR SELECT TO authenticated
  USING (investigation_id IN (
    SELECT id FROM public.investigations WHERE user_id IN (SELECT id FROM public.users WHERE auth_uid = auth.uid())
  ));

CREATE POLICY hypotheses_owner_all ON public.investigator_hypotheses
  FOR ALL TO authenticated
  USING (investigation_id IN (
    SELECT id FROM public.investigations WHERE user_id IN (SELECT id FROM public.users WHERE auth_uid = auth.uid())
  ));

CREATE POLICY hints_owner_read ON public.investigation_hints
  FOR SELECT TO authenticated
  USING (investigation_id IN (
    SELECT id FROM public.investigations WHERE user_id IN (SELECT id FROM public.users WHERE auth_uid = auth.uid())
  ));

CREATE POLICY reports_owner_all ON public.reports
  FOR ALL TO authenticated
  USING (investigation_id IN (
    SELECT id FROM public.investigations WHERE user_id IN (SELECT id FROM public.users WHERE auth_uid = auth.uid())
  ));
