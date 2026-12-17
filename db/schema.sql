-- =====================================================================
-- Mirage — unified SQLite schema (Phases 0–6)
-- Single source of truth: data/mirage.db   (WAL mode)
--
-- Load with:   db.init_db(conn)      or     sqlite3 data/mirage.db < db/schema.sql
-- The file is idempotent (every object is IF NOT EXISTS).
--
-- Provenance of each section:
--   * Phase 0, 2, 3, 4, 5, 6 tables are taken verbatim from the phase specs,
--     with extra integrity constraints layered on top (CHECK / FOREIGN KEY /
--     triggers). Column names and types are unchanged, with ONE addition:
--     policy_audit_log.reason (why a decision was made).
--   * Phase 1 names `apis`, `visual_fingerprints` and `drift_events` in
--     Phase1.md but gives no DDL. Those three tables are derived from the
--     Phase 1 stage map and Dashboard 1 requirements and are marked below.
--   * `graph_nodes` / `graph_edges` are defined once (Phase 3 DDL); Phase 1
--     only requires them to exist ("graph readiness").
--
-- Locked guardrails enforced at the database layer:
--   * Evidence and the policy audit log are append-only (UPDATE/DELETE abort).
--   * Every cited-evidence column must hold a non-empty JSON array
--     ("Zero Uncited Claims"); v_ungrounded_citations lists dangling ids.
--   * scope_id and scope_mode can only be a matching pair
--     (au_bank_real <-> passive_readonly, mock_bank_sandbox <-> sandbox_operational).
--   * Live ticket / SIEM / chat deliveries for passive_readonly findings abort.
-- =====================================================================

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous  = NORMAL;

-- =====================================================================
-- PHASE 0 — Scope & Foundations
-- =====================================================================

CREATE TABLE IF NOT EXISTS scans (
  scan_id      TEXT PRIMARY KEY,
  scope_id     TEXT NOT NULL CHECK (scope_id IN ('au_bank_real', 'mock_bank_sandbox')),
  scope_mode   TEXT NOT NULL CHECK (scope_mode IN ('passive_readonly', 'sandbox_operational')),
  policy_hash  TEXT NOT NULL CHECK (length(policy_hash) = 64),   -- SHA-256 of target_policy.json
  replay_mode  INTEGER NOT NULL DEFAULT 0 CHECK (replay_mode IN (0, 1)), -- 0 live passive APIs, 1 offline replay
  started_at   TEXT NOT NULL,
  completed_at TEXT,
  CHECK (
    (scope_id = 'au_bank_real'      AND scope_mode = 'passive_readonly') OR
    (scope_id = 'mock_bank_sandbox' AND scope_mode = 'sandbox_operational')
  )
);

CREATE TABLE IF NOT EXISTS assets (
  asset_id         TEXT PRIMARY KEY,   -- sha256(scope_id:entity_type:canonical_key)[:16]
  scope_id         TEXT NOT NULL CHECK (scope_id IN ('au_bank_real', 'mock_bank_sandbox')),
  entity_type      TEXT NOT NULL CHECK (entity_type IN ('fqdn', 'ip', 'url_endpoint', 'cert', 'vendor', 'script')),
  canonical_key    TEXT NOT NULL,      -- normalized lowercase hostname / IP / SHA-256
  apex_domain      TEXT,               -- au.bank.in | aubank.in | external vendor apex
  ownership_status TEXT NOT NULL CHECK (ownership_status IN
                     ('CONFIRMED_OWNED', 'SHADOW_CANDIDATE', 'THIRD_PARTY', 'LOOKALIKE', 'UNRESOLVED')),
  environment      TEXT DEFAULT 'unknown',   -- prod | uat | qa | dev | testing | sandbox | legacy | unknown
  first_seen_at    TEXT NOT NULL,
  last_seen_at     TEXT NOT NULL,
  UNIQUE (scope_id, entity_type, canonical_key)
);

CREATE TABLE IF NOT EXISTS evidence (
  evidence_id        TEXT PRIMARY KEY,
  scan_id            TEXT NOT NULL REFERENCES scans(scan_id),
  asset_id           TEXT REFERENCES assets(asset_id),
  source_name        TEXT NOT NULL,    -- certspotter | urlscan | dnspython | grype | ransomware_live
  source_group       TEXT NOT NULL,    -- ct_logs | dns_records | urlscan_render | ip_asn | visual:phash | vuln_db | cti_feed
  source_url         TEXT,
  source_observed_at TEXT,             -- original passive capture timestamp (freshness SLA)
  collected_at       TEXT NOT NULL,    -- UTC timestamp when Mirage ingested the record
  raw_payload_sha256 TEXT NOT NULL CHECK (length(raw_payload_sha256) = 64),
  excerpt_json       JSON NOT NULL CHECK (json_valid(excerpt_json))  -- minimal snippet cited by UI and Qwen3-4B
);

CREATE TABLE IF NOT EXISTS asset_aliases (
  src_asset_id TEXT NOT NULL REFERENCES assets(asset_id),
  dst_asset_id TEXT NOT NULL REFERENCES assets(asset_id),
  relation_type TEXT NOT NULL CHECK (relation_type IN ('migrated_to', 'cname_alias', 'resolves_to', 'shares_cert')),
  evidence_id  TEXT NOT NULL REFERENCES evidence(evidence_id),
  PRIMARY KEY (src_asset_id, dst_asset_id, relation_type)
);

CREATE TABLE IF NOT EXISTS policy_audit_log (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id     TEXT NOT NULL,           -- intentionally NO foreign key: blocked attempts must always be loggable
  phase       INTEGER NOT NULL,
  module_name TEXT NOT NULL,
  target      TEXT NOT NULL,
  action_type TEXT NOT NULL,           -- passive_query | offline_scan | active_probe | ticket_push (no CHECK: an unknown attempted action must still be logged as BLOCKED)
  decision    TEXT NOT NULL CHECK (decision IN ('ALLOWED', 'BLOCKED_BY_POLICY')),
  timestamp   TEXT NOT NULL,
  reason      TEXT                     -- addition to the Phase 0 DDL: human-readable basis for the decision
);

-- =====================================================================
-- PHASE 1 — Seed-to-Inventory Discovery
-- (apis / visual_fingerprints / drift_events: DDL derived from Phase1.md + Dashboard 1)
-- =====================================================================

CREATE TABLE IF NOT EXISTS apis (
  id               TEXT PRIMARY KEY,
  scan_id          TEXT NOT NULL REFERENCES scans(scan_id),
  asset_id         TEXT NOT NULL REFERENCES assets(asset_id),   -- host serving the route
  route            TEXT NOT NULL,                                -- candidate path, e.g. /api/v2/kyc/status
  api_style        TEXT NOT NULL DEFAULT 'unknown' CHECK (api_style IN ('rest', 'soap', 'graphql', 'unknown')),
  http_methods_json JSON CHECK (http_methods_json IS NULL OR json_valid(http_methods_json)),
  discovery_source TEXT NOT NULL,                                -- urlscan_xhr | wayback_cdx | js_route_extractor
  confidence       REAL NOT NULL DEFAULT 0.0 CHECK (confidence BETWEEN 0.0 AND 1.0),
  first_seen_at    TEXT NOT NULL,
  last_seen_at     TEXT NOT NULL,
  evidence_ids     JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1),
  UNIQUE (scan_id, asset_id, route)
);

CREATE TABLE IF NOT EXISTS visual_fingerprints (
  id                      TEXT PRIMARY KEY,
  scan_id                 TEXT NOT NULL REFERENCES scans(scan_id),
  asset_id                TEXT NOT NULL REFERENCES assets(asset_id),
  urlscan_uuid            TEXT,                  -- archived URLScan result id (never a live scan)
  screenshot_path         TEXT,                  -- local copy under data/replay_cache
  page_title              TEXT,
  phash                   TEXT,                  -- 64-bit perceptual hash, hex
  dhash                   TEXT,
  favicon_mmh3            INTEGER,
  favicon_sha256          TEXT,
  dom_hash                TEXT,
  baseline_hamming_distance INTEGER,             -- distance to official AU Bank portal baseline
  similarity_score        REAL CHECK (similarity_score IS NULL OR similarity_score BETWEEN 0.0 AND 1.0),
  captured_at             TEXT,
  evidence_ids            JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1)
);

CREATE TABLE IF NOT EXISTS drift_events (
  id            TEXT PRIMARY KEY,
  scan_id       TEXT NOT NULL REFERENCES scans(scan_id),
  prev_scan_id  TEXT REFERENCES scans(scan_id),
  asset_id      TEXT REFERENCES assets(asset_id),
  event_type    TEXT NOT NULL,                   -- asset_added | asset_removed | cert_changed | dns_changed | redirect_changed | ...
  old_value_json JSON CHECK (old_value_json IS NULL OR json_valid(old_value_json)),
  new_value_json JSON CHECK (new_value_json IS NULL OR json_valid(new_value_json)),
  detected_at   TEXT NOT NULL,
  evidence_ids  JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1)
);

-- =====================================================================
-- PHASE 2 — Fingerprint & Assess
-- =====================================================================

CREATE TABLE IF NOT EXISTS technologies (
  id               TEXT PRIMARY KEY,
  scan_id          TEXT NOT NULL REFERENCES scans(scan_id),
  asset_id         TEXT NOT NULL REFERENCES assets(asset_id),
  product          TEXT NOT NULL,
  cpe              TEXT,
  purl             TEXT,                          -- synthetic PURL passed to Grype CycloneDX SBOM
  version          TEXT,                          -- NULL if unknown (never guessed)
  distro_tag       TEXT,                          -- e.g. Ubuntu, Debian, RHEL
  detection_source TEXT NOT NULL,                 -- webappanalyzer | retirejs | internetdb | header
  confidence       REAL NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
  evidence_ids     JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1)
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
  id                     TEXT PRIMARY KEY,
  scan_id                TEXT NOT NULL REFERENCES scans(scan_id),
  asset_id               TEXT NOT NULL REFERENCES assets(asset_id),
  tech_id                TEXT NOT NULL REFERENCES technologies(id),
  cve_id                 TEXT NOT NULL,
  grype_match_type       TEXT,                    -- cpe-match | exact-direct-match
  cvss_base              REAL CHECK (cvss_base IS NULL OR cvss_base BETWEEN 0.0 AND 10.0),
  epss                   REAL CHECK (epss IS NULL OR epss BETWEEN 0.0 AND 1.0),
  kev                    INTEGER DEFAULT 0 CHECK (kev IN (0, 1)),
  distro_backport_status TEXT CHECK (distro_backport_status IS NULL OR
                           distro_backport_status IN ('unfixed', 'fixed_later_build', 'not_affected', 'unknown')),
  prerequisites_json     JSON CHECK (prerequisites_json IS NULL OR json_valid(prerequisites_json)),
  verdict                TEXT NOT NULL CHECK (verdict IN
                           ('CONFIRMED_AFFECTED', 'POSSIBLE', 'LIKELY_NOT_AFFECTED', 'NOT_APPLICABLE', 'CONFLICT_UNRESOLVED')),
  p_belief               REAL NOT NULL CHECK (p_belief BETWEEN 0.0 AND 1.0),
  p_lo                   REAL NOT NULL CHECK (p_lo BETWEEN 0.0 AND 1.0),
  p_hi                   REAL NOT NULL CHECK (p_hi BETWEEN 0.0 AND 1.0),
  conflict               REAL NOT NULL,           -- conflict score in nats = min(E+, E-); see core/belief_engine.py
  evidence_ids           JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1)
);

CREATE TABLE IF NOT EXISTS misconfigurations (
  id                TEXT PRIMARY KEY,
  scan_id           TEXT NOT NULL REFERENCES scans(scan_id),
  asset_id          TEXT NOT NULL REFERENCES assets(asset_id),
  category          TEXT NOT NULL CHECK (category IN
                      ('dns_email', 'tls_cert', 'http_header', 'secret_leak', 'exposed_doc', 'darkweb_cti')),
  scanner_source    TEXT NOT NULL CHECK (scanner_source IN
                      ('nuclei_passive', 'trufflehog_offline', 'dns_tls_rules', 'cti_passive')),
  rule_id           TEXT NOT NULL,
  severity          TEXT NOT NULL,
  ai_triage_verdict TEXT CHECK (ai_triage_verdict IS NULL OR ai_triage_verdict IN ('verified_risk', 'likely_fp', 'needs_review')),
  summary           TEXT NOT NULL,
  evidence_ids      JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1),
  observed_at       TEXT NOT NULL
);

-- =====================================================================
-- PHASE 3 — Correlate Ecosystem
-- =====================================================================

CREATE TABLE IF NOT EXISTS vendors (
  id              TEXT PRIMARY KEY,
  scan_id         TEXT NOT NULL REFERENCES scans(scan_id),
  vendor_domain   TEXT NOT NULL,
  vendor_name     TEXT,
  tier            INTEGER NOT NULL CHECK (tier IN (3, 4)),   -- 3 direct third-party | 4 fourth-party
  category        TEXT NOT NULL CHECK (category IN
                    ('payment', 'kyc', 'cdn_waf', 'cloud', 'crm_chat', 'analytics', 'email', 'saas')),
  origin_asset_id TEXT NOT NULL REFERENCES assets(asset_id), -- AU Bank asset proving origin
  anchor_type     TEXT NOT NULL CHECK (anchor_type IN
                    ('http_redirect', 'dns_cname', 'spf_include', 'mx_record', 'script_src', 'iframe_src', 'xhr_endpoint', 'form_action')),
  hop_chain_json  JSON NOT NULL CHECK (json_valid(hop_chain_json)),  -- ordered path from au.bank.in / aubank.in
  confidence      REAL NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
  evidence_ids    JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1)
);

CREATE TABLE IF NOT EXISTS script_inventory (
  id                   TEXT PRIMARY KEY,
  scan_id              TEXT NOT NULL REFERENCES scans(scan_id),
  asset_id             TEXT NOT NULL REFERENCES assets(asset_id),
  vendor_id            TEXT REFERENCES vendors(id),
  script_url           TEXT NOT NULL,
  sha256_hash          TEXT,
  has_sri              INTEGER DEFAULT 0 CHECK (has_sri IN (0, 1)),
  csp_covered          INTEGER DEFAULT 0 CHECK (csp_covered IN (0, 1)),
  hash_changed         INTEGER DEFAULT 0 CHECK (hash_changed IN (0, 1)),
  behavior_risk_signal TEXT CHECK (behavior_risk_signal IS NULL OR
                         behavior_risk_signal IN ('none', 'new_external_domain', 'form_access_suspected')),
  h_script_verdict     TEXT NOT NULL CHECK (h_script_verdict IN ('BENIGN', 'MONITOR', 'ESCALATE', 'CONFLICT_UNRESOLVED')),
  evidence_ids         JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1)
);

CREATE TABLE IF NOT EXISTS graph_nodes (
  id             TEXT PRIMARY KEY,
  scan_id        TEXT NOT NULL REFERENCES scans(scan_id),
  node_type      TEXT NOT NULL CHECK (node_type IN
                   ('BankAsset', 'BankingJourney', 'ThirdPartyVendor', 'FourthPartyProvider', 'ExternalScript', 'Vulnerability')),
  label          TEXT NOT NULL,
  journey_weight REAL DEFAULT 0.0,                           -- business criticality weight (journeys only)
  metadata_json  JSON CHECK (metadata_json IS NULL OR json_valid(metadata_json))
);

CREATE TABLE IF NOT EXISTS graph_edges (
  id               TEXT PRIMARY KEY,
  scan_id          TEXT NOT NULL REFERENCES scans(scan_id),
  src_node_id      TEXT NOT NULL REFERENCES graph_nodes(id),  -- dependent (BankingJourney or BankAsset)
  dst_node_id      TEXT NOT NULL REFERENCES graph_nodes(id),  -- provider / vulnerability / script
  edge_kind        TEXT NOT NULL CHECK (edge_kind IN
                     ('hosting', 'dns', 'cdn', 'api_call', 'authentication', 'script_execution', 'data_flow', 'has_vuln')),
  propagation_mode TEXT NOT NULL CHECK (propagation_mode IN ('outage', 'compromise', 'both')),
  probability      REAL NOT NULL CHECK (probability BETWEEN 0.0 AND 1.0),
  evidence_ids     JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1)
);

CREATE TABLE IF NOT EXISTS chokepoint_rankings (
  id                    TEXT PRIMARY KEY,
  scan_id               TEXT NOT NULL REFERENCES scans(scan_id),
  target_node_id        TEXT NOT NULL REFERENCES graph_nodes(id),
  intervention_type     TEXT NOT NULL CHECK (intervention_type IN
                          ('csp_sri_lock', 'provider_failover', 'patch_cve', 'remove_shadow_asset')),
  propagation_mode      TEXT NOT NULL CHECK (propagation_mode IN ('outage', 'compromise')),
  baseline_loss         REAL NOT NULL,
  mitigated_loss        REAL NOT NULL,
  leverage_delta        REAL NOT NULL,                        -- baseline_loss - mitigated_loss
  affected_journeys_json JSON NOT NULL CHECK (json_valid(affected_journeys_json))
);

-- =====================================================================
-- PHASE 4 — Threat Intelligence
-- =====================================================================

CREATE TABLE IF NOT EXISTS ioc_enrichments (
  id              TEXT PRIMARY KEY,
  scan_id         TEXT NOT NULL REFERENCES scans(scan_id),
  target_type     TEXT NOT NULL CHECK (target_type IN ('bank_asset', 'lookalike', 'vendor_domain', 'script_hash', 'ip')),
  target_id       TEXT NOT NULL,                              -- polymorphic (asset_id / vendor id / hash / ip)
  feed_source     TEXT NOT NULL CHECK (feed_source IN ('urlhaus', 'threatfox', 'otx', 'abuseipdb', 'greynoise')),
  ioc_value       TEXT NOT NULL,
  threat_category TEXT NOT NULL CHECK (threat_category IN
                    ('phishing', 'c2', 'malware_host', 'scanner_noise', 'benign_riot')),
  malware_family  TEXT,
  first_seen      TEXT,
  last_seen       TEXT,
  confidence      REAL NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
  evidence_ids    JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1)
);

CREATE TABLE IF NOT EXISTS darkweb_mentions (
  id               TEXT PRIMARY KEY,
  scan_id          TEXT NOT NULL REFERENCES scans(scan_id),
  linked_node_id   TEXT REFERENCES graph_nodes(id),           -- BankAsset or ThirdPartyVendor / FourthPartyProvider node
  source           TEXT NOT NULL CHECK (source IN ('ransomware_live', 'ahmia_clearnet', 'otx_pulse')),
  selector_matched TEXT NOT NULL,
  threat_actor     TEXT,
  mention_type     TEXT NOT NULL CHECK (mention_type IN
                     ('ransomware_claim', 'credential_sale_claim', 'phishing_kit', 'brand_mention', 'false_positive')),
  claim_status     TEXT NOT NULL CHECK (claim_status IN ('UNVERIFIED_CLAIM', 'CORROBORATED_SIGNAL', 'FALSE_POSITIVE')),
  ai_triage_json   JSON CHECK (ai_triage_json IS NULL OR json_valid(ai_triage_json)),  -- Pydantic-validated Qwen3-4B classification
  p_belief         REAL NOT NULL CHECK (p_belief BETWEEN 0.0 AND 1.0),
  discovered_at    TEXT NOT NULL,
  evidence_ids     JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1)
);

CREATE TABLE IF NOT EXISTS infostealer_telemetry (
  id                        TEXT PRIMARY KEY,
  scan_id                   TEXT NOT NULL REFERENCES scans(scan_id),
  domain                    TEXT NOT NULL,                     -- au.bank.in | aubank.in | verified vendor domain
  source                    TEXT NOT NULL,                     -- hudson_rock_cavalier
  compromised_employees     INTEGER DEFAULT 0,                 -- aggregate counts only: no PII, no passwords
  compromised_users         INTEGER DEFAULT 0,
  third_party_domains_count INTEGER DEFAULT 0,
  last_stealer_seen         TEXT,
  delta_since_prev_scan     INTEGER DEFAULT 0,
  observed_at               TEXT NOT NULL,
  evidence_ids              JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1)
);

-- =====================================================================
-- PHASE 5 — Prioritize & Operationalize
-- =====================================================================

CREATE TABLE IF NOT EXISTS prioritized_findings (
  id                        TEXT PRIMARY KEY,
  scan_id                   TEXT NOT NULL REFERENCES scans(scan_id),
  scope_mode                TEXT NOT NULL CHECK (scope_mode IN ('passive_readonly', 'sandbox_operational')),
  finding_type              TEXT NOT NULL CHECK (finding_type IN
                              ('cve', 'misconfiguration', 'script_drift', 'vendor_risk', 'darkweb_threat')),
  source_finding_id         TEXT NOT NULL,                     -- polymorphic (vulnerabilities.id, misconfigurations.id, ...)
  asset_id                  TEXT NOT NULL REFERENCES assets(asset_id),
  composite_score           REAL NOT NULL CHECK (composite_score BETWEEN 0.0 AND 100.0),
  ssvc_decision             TEXT NOT NULL CHECK (ssvc_decision IN ('Act', 'Attend', 'Track*', 'Track')),
  score_breakdown_json      JSON NOT NULL CHECK (json_valid(score_breakdown_json)), -- {exploit, impact, exposure, threat, cvss, p_belief}
  remediation_playbook_json JSON CHECK (remediation_playbook_json IS NULL OR json_valid(remediation_playbook_json)),
  status                    TEXT NOT NULL CHECK (status IN ('open', 'owner_review', 'ticketed', 'remediated', 'verified_closed')),
  evidence_ids              JSON NOT NULL CHECK (json_valid(evidence_ids) AND json_type(evidence_ids) = 'array' AND json_array_length(evidence_ids) >= 1)
);

CREATE TABLE IF NOT EXISTS owner_questions (
  id                      TEXT PRIMARY KEY,
  scan_id                 TEXT NOT NULL REFERENCES scans(scan_id),
  finding_id              TEXT NOT NULL,                       -- polymorphic: Phase 2 emits against vulnerabilities.id, Phase 5 against prioritized_findings.id
  question_text           TEXT NOT NULL,
  supporting_evidence_ids JSON NOT NULL CHECK (json_valid(supporting_evidence_ids) AND json_type(supporting_evidence_ids) = 'array' AND json_array_length(supporting_evidence_ids) >= 1),
  opposing_evidence_ids   JSON NOT NULL CHECK (json_valid(opposing_evidence_ids) AND json_type(opposing_evidence_ids) = 'array'),
  owner_response          TEXT,
  resolved                INTEGER DEFAULT 0 CHECK (resolved IN (0, 1)),
  updated_at              TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS integration_deliveries (
  id              TEXT PRIMARY KEY,
  finding_id      TEXT NOT NULL REFERENCES prioritized_findings(id),
  target_system   TEXT NOT NULL CHECK (target_system IN ('jira', 'servicenow', 'slack', 'defectdojo_sarif', 'siem_cef')),
  external_ref_id TEXT,                                        -- e.g. SEC-1042
  delivery_status TEXT NOT NULL CHECK (delivery_status IN ('sent', 'simulated_readonly', 'failed', 'closed')),
  payload_hash    TEXT NOT NULL,                               -- prevents duplicate ticket spam across scans
  delivered_at    TEXT NOT NULL
);

-- =====================================================================
-- PHASE 6 — Validate & Demonstrate
-- =====================================================================

CREATE TABLE IF NOT EXISTS eval_runs (
  id                TEXT PRIMARY KEY,
  eval_mode         TEXT NOT NULL CHECK (eval_mode IN ('benchmark_sandbox', 'au_bank_passive_audit', 'usability_trial')),
  dataset_version   TEXT NOT NULL,
  model_config_json JSON NOT NULL CHECK (json_valid(model_config_json)),  -- SecureBERT2.0 + Qwen3-4B-Instruct-2507 params
  wall_clock_sec    REAL NOT NULL,
  peak_ram_mb       REAL NOT NULL,
  executed_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS eval_metrics (
  id             TEXT PRIMARY KEY,
  eval_run_id    TEXT NOT NULL REFERENCES eval_runs(id),
  module         TEXT NOT NULL CHECK (module IN
                   ('phase1_discovery', 'phase2_cve', 'phase3_graph', 'phase4_cti', 'phase5_ssvc')),
  metric_name    TEXT NOT NULL,        -- precision | recall | f1 | fpr | fnr | brier_score | freshness_p50_hrs | coverage_ratio
  metric_value   REAL NOT NULL,
  baseline_value REAL,                 -- comparison vs. naive scanner without Belief Engine
  notes          TEXT
);

-- =====================================================================
-- INDEXES
-- =====================================================================

CREATE INDEX IF NOT EXISTS idx_assets_apex_status   ON assets(apex_domain, ownership_status);
CREATE INDEX IF NOT EXISTS idx_assets_scope_type    ON assets(scope_id, entity_type);
CREATE INDEX IF NOT EXISTS idx_evidence_scan        ON evidence(scan_id);
CREATE INDEX IF NOT EXISTS idx_evidence_asset       ON evidence(asset_id);
CREATE INDEX IF NOT EXISTS idx_evidence_group       ON evidence(source_group, source_observed_at);
CREATE INDEX IF NOT EXISTS idx_evidence_payload     ON evidence(raw_payload_sha256);
CREATE INDEX IF NOT EXISTS idx_audit_scan           ON policy_audit_log(scan_id);
CREATE INDEX IF NOT EXISTS idx_audit_decision       ON policy_audit_log(decision, action_type);
CREATE INDEX IF NOT EXISTS idx_apis_scan_asset      ON apis(scan_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_visual_scan_asset    ON visual_fingerprints(scan_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_drift_scan           ON drift_events(scan_id, event_type);
CREATE INDEX IF NOT EXISTS idx_tech_scan_asset      ON technologies(scan_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_vuln_scan_verdict    ON vulnerabilities(scan_id, verdict);
CREATE INDEX IF NOT EXISTS idx_vuln_tech            ON vulnerabilities(tech_id);
CREATE INDEX IF NOT EXISTS idx_misconf_scan_cat     ON misconfigurations(scan_id, category);
CREATE INDEX IF NOT EXISTS idx_vendors_scan_tier    ON vendors(scan_id, tier);
CREATE INDEX IF NOT EXISTS idx_scripts_scan_asset   ON script_inventory(scan_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_nodes_scan_type      ON graph_nodes(scan_id, node_type);
CREATE INDEX IF NOT EXISTS idx_edges_scan           ON graph_edges(scan_id);
CREATE INDEX IF NOT EXISTS idx_edges_src            ON graph_edges(src_node_id);
CREATE INDEX IF NOT EXISTS idx_edges_dst            ON graph_edges(dst_node_id);
CREATE INDEX IF NOT EXISTS idx_choke_scan_leverage  ON chokepoint_rankings(scan_id, leverage_delta DESC);
CREATE INDEX IF NOT EXISTS idx_ioc_scan_target      ON ioc_enrichments(scan_id, target_type, target_id);
CREATE INDEX IF NOT EXISTS idx_darkweb_scan_status  ON darkweb_mentions(scan_id, claim_status);
CREATE INDEX IF NOT EXISTS idx_stealer_domain_scan  ON infostealer_telemetry(domain, scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan_ssvc   ON prioritized_findings(scan_id, ssvc_decision, status);
CREATE INDEX IF NOT EXISTS idx_findings_source      ON prioritized_findings(source_finding_id);
CREATE INDEX IF NOT EXISTS idx_owner_q_finding      ON owner_questions(finding_id, resolved);
CREATE INDEX IF NOT EXISTS idx_deliveries_dedupe    ON integration_deliveries(finding_id, target_system, payload_hash);
CREATE INDEX IF NOT EXISTS idx_eval_metrics_run     ON eval_metrics(eval_run_id, module);

-- =====================================================================
-- IMMUTABILITY & SCOPE-LOCK TRIGGERS
-- =====================================================================

CREATE TRIGGER IF NOT EXISTS trg_evidence_no_update
BEFORE UPDATE ON evidence
BEGIN
  SELECT RAISE(ABORT, 'evidence is append-only: UPDATE is not permitted');
END;

CREATE TRIGGER IF NOT EXISTS trg_evidence_no_delete
BEFORE DELETE ON evidence
BEGIN
  SELECT RAISE(ABORT, 'evidence is append-only: DELETE is not permitted');
END;

CREATE TRIGGER IF NOT EXISTS trg_policy_audit_no_update
BEFORE UPDATE ON policy_audit_log
BEGIN
  SELECT RAISE(ABORT, 'policy_audit_log is append-only: UPDATE is not permitted');
END;

CREATE TRIGGER IF NOT EXISTS trg_policy_audit_no_delete
BEFORE DELETE ON policy_audit_log
BEGIN
  SELECT RAISE(ABORT, 'policy_audit_log is append-only: DELETE is not permitted');
END;

-- Hard Dual-Scope Separation: nothing live may be dispatched for a passive_readonly (real AU Bank) finding.
CREATE TRIGGER IF NOT EXISTS trg_delivery_blocks_real_bank
BEFORE INSERT ON integration_deliveries
WHEN NEW.delivery_status IN ('sent', 'closed')
 AND EXISTS (SELECT 1 FROM prioritized_findings f
              WHERE f.id = NEW.finding_id AND f.scope_mode = 'passive_readonly')
BEGIN
  SELECT RAISE(ABORT, 'live delivery is blocked for passive_readonly (real AU Bank) findings; use simulated_readonly');
END;

-- =====================================================================
-- VIEWS (dashboard counters and Phase 6 grounding audit)
-- =====================================================================

-- Dashboard "0 Active Probes Sent" counter: ALLOWED active actions recorded for real-bank scans.
CREATE VIEW IF NOT EXISTS v_au_bank_active_probes_sent AS
SELECT COUNT(*) AS active_probes_sent
  FROM policy_audit_log l
  JOIN scans s ON s.scan_id = l.scan_id
 WHERE s.scope_id = 'au_bank_real'
   AND l.action_type IN ('active_probe', 'ticket_push')
   AND l.decision = 'ALLOWED';

CREATE VIEW IF NOT EXISTS v_policy_audit_summary AS
SELECT s.scope_id, l.action_type, l.decision, COUNT(*) AS n
  FROM policy_audit_log l
  LEFT JOIN scans s ON s.scan_id = l.scan_id
 GROUP BY s.scope_id, l.action_type, l.decision;

-- Phase 6 grounding audit: every row below is a citation pointing at an evidence_id that does not exist.
CREATE VIEW IF NOT EXISTS v_ungrounded_citations AS
SELECT 'asset_aliases' AS source_table, a.src_asset_id || '>' || a.dst_asset_id AS row_id, a.evidence_id AS evidence_id
  FROM asset_aliases a
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = a.evidence_id)
UNION ALL SELECT 'apis', t.id, j.value FROM apis t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'visual_fingerprints', t.id, j.value FROM visual_fingerprints t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'drift_events', t.id, j.value FROM drift_events t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'technologies', t.id, j.value FROM technologies t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'vulnerabilities', t.id, j.value FROM vulnerabilities t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'misconfigurations', t.id, j.value FROM misconfigurations t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'vendors', t.id, j.value FROM vendors t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'script_inventory', t.id, j.value FROM script_inventory t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'graph_edges', t.id, j.value FROM graph_edges t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'ioc_enrichments', t.id, j.value FROM ioc_enrichments t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'darkweb_mentions', t.id, j.value FROM darkweb_mentions t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'infostealer_telemetry', t.id, j.value FROM infostealer_telemetry t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'prioritized_findings', t.id, j.value FROM prioritized_findings t, json_each(t.evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'owner_questions.supporting', t.id, j.value FROM owner_questions t, json_each(t.supporting_evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value)
UNION ALL SELECT 'owner_questions.opposing', t.id, j.value FROM owner_questions t, json_each(t.opposing_evidence_ids) j
 WHERE NOT EXISTS (SELECT 1 FROM evidence e WHERE e.evidence_id = j.value);

PRAGMA user_version = 1;
