export type UserRole = "CISO_READONLY" | "SOC_ANALYST" | "ADMIN";

export interface PolicyProof {
  total_audit_entries: number;
  active_actions_allowed: number;
  blocked_attempts: number;
  zero_active_packets: boolean;
}

export interface ScanMeta {
  scan_id: string;
  scope_id: string;
  scope_mode: string;
  target_label: string;
  policy_hash: string;
  replay_mode: boolean;
  started_at: string;
  completed_at: string | null;
  policy_proof: PolicyProof;
}

export interface ScanSummaryItem {
  scan_id: string;
  scope_id: string;
  scope_mode: string;
  target_label: string;
  replay_mode: boolean;
  started_at: string;
  completed_at: string | null;
  counts: {
    assets: number;
    vulnerabilities: number;
    misconfigurations: number;
    vendors: number;
    darkweb_mentions: number;
    prioritized_findings: number;
    evidence: number;
  };
}

export interface NameValue {
  name: string;
  value: number;
  key?: string;
}

export interface EvidenceDetail {
  evidence_id: string;
  scan_id: string;
  asset_id: string | null;
  asset_key: string | null;
  source_name: string;
  source_group: string;
  source_url: string | null;
  source_observed_at: string | null;
  collected_at: string;
  raw_payload_sha256: string;
  excerpt: Record<string, unknown>;
}

export interface AIRuntimeStatus {
  ai_status: {
    mode?: string;
    ner?: string;
    biencoder?: string;
    llm?: string;
    is_mock?: boolean;
    degraded_components?: string[];
  };
  llama_url: string;
  llm_reachable: boolean;
  llm_health_ms: number | null;
  llm_error: string | null;
  checked_at: string;
}

export interface AIProbeResult {
  sample_text: string;
  securebert: {
    ok: boolean;
    backend?: string;
    biencoder?: string;
    latency_ms?: number;
    entities_sample?: unknown;
    error?: string;
  };
  qwen3_llm: {
    ok: boolean;
    endpoint: string;
    latency_ms?: number;
    tokens_per_sec?: number;
    response?: string;
    error?: string;
  };
  probed_at: string;
}

export interface JobLogEntry {
  ts: string;
  phase: number;
  actor?: string;
  tool: string;
  status: "ok" | "warn" | "info" | "ai";
  detail: string;
  latency_ms: number | null;
}

export interface ToolActivityItem {
  id: string;
  name: string;
  phase: number;
  category: "osint" | "auth_feed" | "ai_model" | "engine";
  env_key: string | null;
  configured: boolean;
  status: "idle" | "running" | "ok" | "warn" | "skipped";
  calls: number;
  hits: number;
  last_ms: number | null;
  detail: string;
}

export interface ConnectorsStatus {
  auth_keys: Record<string, { configured: boolean; key_length: number }>;
  configured_auth_count: number;
  total_primary_auth_keys: number;
  policy_hmac_configured: boolean;
  authorized_domains: string[];
  tools: Array<{
    id: string;
    name: string;
    phase: number;
    category: "osint" | "auth_feed" | "ai_model" | "engine";
    env_key: string | null;
    configured: boolean;
    desc: string;
  }>;
  checked_at: string;
}

export interface ChatResponse {
  scan_id: string;
  question: string;
  answer: string;
  intents: string[];
  models_used: {
    securebert_ner: string;
    securebert_biencoder: string;
    securebert_ms: number;
    llm: string;
    llm_live: boolean;
    llm_ms: number;
    llm_tps: number | null;
  };
  entities_extracted: Array<{ text: string; label: string; score: number }>;
  tool_calls: Array<{
    tool: string;
    phase: number;
    args: Record<string, unknown>;
    rows_returned: number;
    latency_ms: number;
  }>;
  cited_evidence_ids: string[];
  answered_at: string;
}

export interface ScanJob {
  job_id: string;
  scan_id: string;
  target_domain: string;
  pipeline_mode: "any_domain" | "native_au";
  phases: number[];
  ai_mode: string;
  replay_mode: boolean;
  run_track_a: boolean;
  authorized_by_role?: string;
  status: "queued" | "running" | "completed" | "failed";
  current_phase: number;
  progress_pct: number;
  started_at: string;
  completed_at: string | null;
  error: string | null;
  logs: JobLogEntry[];
  tool_activity?: ToolActivityItem[];
  summary: Record<string, unknown>;
}

export interface Phase1Data {
  scan: ScanMeta;
  kpis: {
    total_assets: number;
    bank_fqdns: number;
    confirmed_owned: number;
    shadow_candidates: number;
    lookalikes: number;
    third_party_assets: number;
    corroboration_ratio: number;
    bank_corroborated_count: number;
    dedup_rate_pct: number;
    raw_observations: number;
    aliases_count: number;
    visual_fingerprints_count: number;
    apis_count: number;
    total_evidence: number;
  };
  charts: {
    dual_apex: NameValue[];
    ownership: NameValue[];
    entity_types: NameValue[];
    environments: NameValue[];
    evidence_groups: NameValue[];
    evidence_sources: NameValue[];
    alias_relations: NameValue[];
  };
  assets: Array<{
    asset_id: string;
    entity_type: string;
    canonical_key: string;
    apex_domain: string | null;
    ownership_status: string;
    environment: string;
    source_groups: string[];
    corroborated: boolean;
    evidence_ids: string[];
    evidence_count: number;
    first_seen_at: string;
    last_seen_at: string;
  }>;
  aliases: Array<{
    src_key: string;
    dst_key: string;
    relation_type: string;
    evidence_id: string;
  }>;
  visual_fingerprints: Array<{
    id: string;
    asset_key: string;
    page_title: string | null;
    phash: string | null;
    dhash: string | null;
    baseline_hamming_distance: number | null;
    similarity_score: number | null;
    captured_at: string | null;
    evidence_ids: string[];
  }>;
  apis: Array<{
    id: string;
    asset_key: string;
    route: string;
    api_style: string;
    http_methods: string[];
    api_version: string;
    is_docs: boolean;
    auth_indicator: string;
    discovery_source: string;
    confidence: number;
    evidence_ids: string[];
  }>;
  drift_events: Array<{
    id: string;
    asset_key: string | null;
    event_type: string;
    detected_at: string;
    evidence_ids: string[];
  }>;
  policy_audit_breakdown: Array<{
    phase: number;
    action_type: string;
    decision: string;
    count: number;
  }>;
}

export interface OwnerQuestionItem {
  id: string;
  finding_id: string;
  question_text: string;
  supporting_evidence_ids: string[];
  opposing_evidence_ids: string[];
  owner_response: string | null;
  resolved: boolean;
  updated_at: string;
}

export interface Phase2Data {
  scan: ScanMeta;
  kpis: {
    technologies_detected: number;
    unique_products: number;
    cves_total: number;
    kev_cves: number;
    high_epss_cves: number;
    conflict_unresolved_cves: number;
    misconfigurations_total: number;
    verified_misconfigurations: number;
    owner_questions_count: number;
  };
  charts: {
    cve_verdicts: NameValue[];
    misconfig_categories: NameValue[];
    misconfig_severities: NameValue[];
    misconfig_triage: NameValue[];
    top_products: NameValue[];
    detection_sources: NameValue[];
    cve_belief_series: Array<{
      label: string;
      cve_id: string;
      p_belief: number;
      epss_pct: number;
      cvss_pct: number;
      kev: boolean;
    }>;
  };
  technologies: Array<{
    id: string;
    asset_key: string;
    product: string;
    version: string | null;
    distro_tag: string | null;
    detection_source: string;
    confidence: number;
    evidence_ids: string[];
  }>;
  vulnerabilities: Array<{
    id: string;
    asset_key: string;
    product: string;
    version: string | null;
    distro_tag: string | null;
    cve_id: string;
    cvss_base: number | null;
    epss: number;
    kev: boolean;
    verdict: string;
    p_belief: number;
    p_lo: number;
    p_hi: number;
    conflict: number;
    prerequisites: Record<string, unknown>;
    evidence_ids: string[];
  }>;
  misconfigurations: Array<{
    id: string;
    asset_key: string;
    category: string;
    scanner_source: string;
    rule_id: string;
    severity: string;
    ai_triage_verdict: string;
    summary: string;
    evidence_ids: string[];
    observed_at: string;
  }>;
  owner_questions: OwnerQuestionItem[];
}

export interface Phase3GraphNode {
  id: string;
  type: string;
  position: { x: number; y: number };
  data: {
    label: string;
    nodeType: string;
    journeyWeight: number;
    metadata: Record<string, unknown>;
    chokepoint?: {
      intervention_type: string;
      propagation_mode: string;
      leverage_delta: number;
    } | null;
  };
}

export interface VendorScorecardItem {
  vendor_id: string;
  vendor_domain: string;
  vendor_name: string;
  tier: number;
  category: string;
  anchor_type: string;
  business_criticality: string;
  vendor_cve_count: number;
  vendor_cves: string[];
  vendor_ioc_count: number;
  vendor_breach_claims: number;
  vendor_stealer_exposure: number;
  risk_score: number;
  remediation_status: string;
  remediation_notes: string | null;
  updated_by_role: string | null;
  evidence_ids: string[];
}

export interface OSSDependencyItem {
  id: string;
  asset_key: string;
  ecosystem: string;
  package_name: string;
  detected_version: string | null;
  latest_version: string | null;
  is_outdated: boolean;
  is_deprecated: boolean;
  spdx_license: string;
  license_risk: string;
  transitive_count: number;
  transitive_sample: string[];
  osv_vuln_ids: string[];
  malicious_ids: string[];
  detection_source: string;
  evidence_ids: string[];
}

export interface Phase3Data {
  scan: ScanMeta;
  kpis: {
    total_vendors: number;
    tier3_vendors: number;
    tier4_providers: number;
    graph_nodes: number;
    graph_edges: number;
    banking_journeys: number;
    chokepoints_count: number;
    max_leverage_delta: number;
    scripts_count: number;
    oss_packages_count: number;
    oss_malicious_count: number;
    oss_high_license_risk: number;
    high_risk_vendors: number;
  };
  charts: {
    vendor_categories: NameValue[];
    chokepoint_leverage: Array<{
      name: string;
      baseline_loss: number;
      mitigated_loss: number;
      leverage_pct: number;
    }>;
  };
  graph: {
    nodes: Phase3GraphNode[];
    edges: Array<{
      id: string;
      source: string;
      target: string;
      label: string;
      animated: boolean;
      data: {
        edgeKind: string;
        propagationMode: string;
        probability: number;
        evidenceIds: string[];
      };
    }>;
  };
  chokepoints: Array<{
    id: string;
    target_label: string;
    intervention_type: string;
    propagation_mode: string;
    baseline_loss: number;
    mitigated_loss: number;
    leverage_delta: number;
    affected_journeys: string[];
  }>;
  vendors: Array<{
    id: string;
    vendor_domain: string;
    vendor_name: string;
    tier: number;
    category: string;
    origin_asset_key: string;
    anchor_type: string;
    hop_chain: string[];
    confidence: number;
    evidence_ids: string[];
  }>;
  vendor_scorecard: VendorScorecardItem[];
  oss_dependencies: OSSDependencyItem[];
  scripts: Array<{
    id: string;
    asset_key: string;
    script_url: string;
    sha256_hash: string | null;
    has_sri: boolean;
    csp_covered: boolean;
    behavior_risk_signal: string;
    h_script_verdict: string;
    evidence_ids: string[];
  }>;
  brief_markdown: string | null;
}

export interface Phase4Data {
  scan: ScanMeta;
  kpis: {
    active_threat_iocs: number;
    riot_suppressed_ips: number;
    darkweb_mentions_total: number;
    corroborated_signals: number;
    unverified_claims: number;
    filtered_false_positives: number;
    noise_reduction_pct: number;
    code_leak_mentions: number;
    infostealer_domains: number;
    total_stealer_employees: number;
    total_stealer_users: number;
    cert_in_6h_alerts: number;
  };
  charts: {
    darkweb_triage: NameValue[];
    infostealer_exposure: Array<{
      domain: string;
      employees: number;
      users: number;
      third_party: number;
    }>;
  };
  iocs: Array<{
    id: string;
    feed_source: string;
    ioc_value: string;
    threat_category: string;
    malware_family: string | null;
    confidence: number;
    evidence_ids: string[];
  }>;
  darkweb_mentions: Array<{
    id: string;
    source: string;
    selector_matched: string;
    threat_actor: string;
    mention_type: string;
    claim_status: string;
    ai_triage: Record<string, unknown> | null;
    p_belief: number;
    discovered_at: string;
    evidence_ids: string[];
  }>;
  infostealers: Array<{
    id: string;
    domain: string;
    compromised_employees: number;
    compromised_users: number;
    third_party_domains_count: number;
    evidence_ids: string[];
  }>;
  cert_in_drift_alerts: Array<{
    id: string;
    event_type: string;
    detected_at: string;
    evidence_ids: string[];
  }>;
  brief_markdown: string | null;
}

export interface Phase5Data {
  scan: ScanMeta;
  kpis: {
    total_prioritized: number;
    raw_signals_ingested: number;
    dedup_reduction_pct: number;
    ssvc_act: number;
    ssvc_attend: number;
    ssvc_track_star: number;
    ssvc_track: number;
    owner_questions_open: number;
    owner_questions_total: number;
    deliveries_count: number;
    max_composite_score: number;
  };
  charts: {
    ssvc_distribution: NameValue[];
    finding_types: NameValue[];
    delivery_systems: NameValue[];
    top_scores: Array<{ label: string; score: number; ssvc: string }>;
  };
  findings: Array<{
    id: string;
    finding_type: string;
    asset_key: string;
    composite_score: number;
    ssvc_decision: string;
    status: string;
    score_breakdown: Record<string, number | boolean>;
    remediation_playbook: {
      summary?: string;
      steps?: string[];
      tailored_by_llm?: boolean;
      evidence_ids?: string[];
    } | null;
    evidence_ids: string[];
  }>;
  owner_questions: OwnerQuestionItem[];
  deliveries: Array<{
    id: string;
    finding_id: string;
    target_system: string;
    external_ref_id: string | null;
    delivery_status: string;
    delivered_at: string;
  }>;
  sandbox_summary: {
    before_findings: number;
    after_findings: number;
    before_act: number;
    after_act: number;
    before_blast_radius: number;
    after_blast_radius: number;
    blast_radius_reduction_pct: number;
    tickets_verified_closed: number;
  } | null;
  brief_markdown: string | null;
}

export interface Phase6Data {
  scan: ScanMeta;
  kpis: {
    grounding_rate: number;
    grounding_valid: number;
    grounding_total: number;
    grounding_passed: boolean;
    coverage_pct: number;
    capture_p50_hrs: number;
    zero_active_packets: boolean;
    brier_score: number | null;
    mttt_reduction_pct: number | null;
    sus_score: number | null;
    eval_runs_count: number;
    rbac_denials_logged: number;
    scope_authorizations_logged: number;
  };
  charts: {
    module_precision_recall: Array<{ module: string; precision: number; recall: number }>;
    fp_comparison: Array<{ category: string; mirage_fpr: number; naive_fpr: number }>;
    freshness_by_group: Array<{ group: string; p50_hours: number; count: number }>;
    grounding_by_table: Array<{ table: string; rows: number; citations: number; valid: number }>;
  };
  grounding: {
    violation_count: number;
    llm_json_outputs_checked: number;
    llm_json_schema_valid: number;
    fabricated_cves_detected: Array<{ finding_id: string; cve_id: string }>;
    passed_100pct_grounding: boolean;
  };
  eval_runs: Array<{
    id: string;
    eval_mode: string;
    dataset_version: string;
    wall_clock_sec: number;
    peak_ram_mb: number;
    executed_at: string;
    metrics: Array<{
      module: string;
      metric_name: string;
      metric_value: number;
      baseline_value: number | null;
      notes: string | null;
    }>;
  }>;
  replay_status: {
    bundle_exists: boolean;
    bundle_path: string;
    runbook_exists: boolean;
    runbook_markdown: string | null;
  };
}
