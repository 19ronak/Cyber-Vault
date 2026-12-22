-- CyberVault PostgreSQL Initial Schema (Supabase compatible)
-- Idempotent migration: safe to run repeatedly; never drops tables or deletes user data.

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  full_name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  pending_email TEXT,
  password_hash TEXT NOT NULL,
  email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  email_verified_at TIMESTAMPTZ,
  login_notifications_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deleted')),
  deleted_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  user_agent TEXT NOT NULL,
  ip_address TEXT NOT NULL,
  device_label TEXT NOT NULL,
  remember_me BOOLEAN NOT NULL DEFAULT FALSE,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS verification_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_email TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('register', 'email_change')),
  code_hash TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_verif_user_id ON verification_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_verif_token_hash ON verification_tokens(token_hash);

CREATE TABLE IF NOT EXISTS password_reset_otps (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  otp_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  verified_at TIMESTAMPTZ,
  reset_grant_hash TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_reset_otp_user_id ON password_reset_otps(user_id);

CREATE TABLE IF NOT EXISTS login_activity (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  ip_address TEXT NOT NULL,
  user_agent TEXT NOT NULL,
  device_label TEXT NOT NULL,
  location_summary TEXT NOT NULL,
  status TEXT NOT NULL,
  email_notification_status TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_login_activity_user_id ON login_activity(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS login_attempts (
  key TEXT PRIMARY KEY,
  failures INTEGER NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ,
  last_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  module TEXT NOT NULL CHECK (module IN ('file', 'url')),
  scan_status TEXT NOT NULL DEFAULT 'completed',
  limitations_json TEXT NOT NULL DEFAULT '[]',
  target TEXT NOT NULL,
  target_secondary TEXT NOT NULL,
  risk_level TEXT NOT NULL,
  final_assessment TEXT NOT NULL DEFAULT 'Inconclusive',
  malware_detected BOOLEAN NOT NULL DEFAULT FALSE,
  content_analysis_status TEXT,
  risk_score INTEGER NOT NULL DEFAULT 0,
  summary TEXT NOT NULL,
  file_category TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  duration_ms INTEGER NOT NULL DEFAULT 0,
  stages_json TEXT NOT NULL,
  threat_intel_json TEXT NOT NULL,
  details_json TEXT NOT NULL,
  engine_versions_json TEXT,
  contextual_assessment TEXT,
  scoring_notes_json TEXT,
  plain_explanation_json TEXT
);

-- Non-destructive column guards for pre-existing partial schemas
ALTER TABLE scans ADD COLUMN IF NOT EXISTS user_id TEXT;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS scan_status TEXT NOT NULL DEFAULT 'completed';
ALTER TABLE scans ADD COLUMN IF NOT EXISTS limitations_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE scans ADD COLUMN IF NOT EXISTS final_assessment TEXT NOT NULL DEFAULT 'Inconclusive';
ALTER TABLE scans ADD COLUMN IF NOT EXISTS malware_detected BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS content_analysis_status TEXT;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS engine_versions_json TEXT;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS contextual_assessment TEXT;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS scoring_notes_json TEXT;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS plain_explanation_json TEXT;

CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);
CREATE INDEX IF NOT EXISTS idx_scans_module ON scans(module);
CREATE INDEX IF NOT EXISTS idx_scans_risk_level ON scans(risk_level);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_target_secondary ON scans(target_secondary);

CREATE TABLE IF NOT EXISTS scan_findings (
  seq BIGSERIAL NOT NULL,
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  module TEXT NOT NULL,
  name TEXT NOT NULL,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  confidence TEXT NOT NULL DEFAULT 'medium',
  risk_contribution INTEGER NOT NULL DEFAULT 0,
  explanation TEXT NOT NULL,
  evidence TEXT NOT NULL,
  why_it_matters TEXT NOT NULL,
  recommended_action TEXT NOT NULL,
  detection_source TEXT,
  matched_snippet TEXT,
  source_location TEXT,
  mitigating_context TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS seq BIGSERIAL;
ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS confidence TEXT NOT NULL DEFAULT 'medium';
ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS risk_contribution INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS detection_source TEXT;
ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS matched_snippet TEXT;
ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS source_location TEXT;
ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS mitigating_context TEXT;

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON scan_findings(scan_id, seq ASC);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON scan_findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_category ON scan_findings(category);

CREATE TABLE IF NOT EXISTS file_content_analyses (
  scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
  extraction_status TEXT NOT NULL,
  extractor_used TEXT NOT NULL,
  page_count INTEGER,
  line_count INTEGER NOT NULL DEFAULT 0,
  word_count INTEGER NOT NULL DEFAULT 0,
  char_count INTEGER NOT NULL DEFAULT 0,
  suspicious_content BOOLEAN NOT NULL DEFAULT FALSE,
  analysis_score INTEGER NOT NULL DEFAULT 0,
  extracted_urls_json TEXT NOT NULL DEFAULT '[]',
  indicators_json TEXT NOT NULL DEFAULT '[]',
  summary TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS malware_scan_results (
  scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
  clamav_engine TEXT NOT NULL,
  clamav_status TEXT NOT NULL,
  clamav_match TEXT,
  yara_engine TEXT NOT NULL,
  yara_status TEXT NOT NULL,
  yara_matches_count INTEGER NOT NULL DEFAULT 0,
  malware_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
  test_signature_detected BOOLEAN NOT NULL DEFAULT FALSE,
  payload_json TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS app_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_settings (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key TEXT NOT NULL,
  value TEXT NOT NULL,
  PRIMARY KEY (user_id, key)
);

CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  severity TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'file',
  scan_id TEXT,
  module TEXT,
  link_path TEXT,
  read BOOLEAN NOT NULL DEFAULT FALSE,
  dismissed BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE notifications ADD COLUMN IF NOT EXISTS user_id TEXT;
ALTER TABLE notifications ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'file';
ALTER TABLE notifications ADD COLUMN IF NOT EXISTS link_path TEXT;
ALTER TABLE notifications ADD COLUMN IF NOT EXISTS dismissed BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_notifications_user_id ON notifications(user_id, created_at DESC);
