import type {
  AIProbeResult,
  AIRuntimeStatus,
  ChatResponse,
  ConnectorsStatus,
  EvidenceDetail,
  Phase1Data,
  Phase2Data,
  Phase3Data,
  Phase4Data,
  Phase5Data,
  Phase6Data,
  ScanJob,
  ScanSummaryItem,
  UserRole,
} from "./types";

let _activeRole: UserRole = "SOC_ANALYST";

export function setApiRole(role: UserRole) {
  _activeRole = role;
}

async function reqJson<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers || {});
  headers.set("X-Mirage-Role", _activeRole);
  const res = await fetch(path, { ...init, headers });
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    let detail = body.slice(0, 260);
    try {
      const parsed = JSON.parse(body);
      if (parsed.detail) detail = String(parsed.detail);
    } catch {
      // keep raw text
    }
    throw new Error(`HTTP ${res.status}: ${detail}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  listScans: () => reqJson<{ count: number; scans: ScanSummaryItem[] }>("/api/v1/scans"),
  getPhase1: (scanId: string) => reqJson<Phase1Data>(`/api/v1/scans/${encodeURIComponent(scanId)}/phase1`),
  getPhase2: (scanId: string) => reqJson<Phase2Data>(`/api/v1/scans/${encodeURIComponent(scanId)}/phase2`),
  getPhase3: (scanId: string) => reqJson<Phase3Data>(`/api/v1/scans/${encodeURIComponent(scanId)}/phase3`),
  getPhase4: (scanId: string) => reqJson<Phase4Data>(`/api/v1/scans/${encodeURIComponent(scanId)}/phase4`),
  getPhase5: (scanId: string) => reqJson<Phase5Data>(`/api/v1/scans/${encodeURIComponent(scanId)}/phase5`),
  getPhase6: (scanId: string) => reqJson<Phase6Data>(`/api/v1/scans/${encodeURIComponent(scanId)}/phase6`),
  getEvidence: (evidenceId: string) => reqJson<EvidenceDetail>(`/api/v1/evidence/${encodeURIComponent(evidenceId)}`),

  updateVendorStatus: (scanId: string, vendorId: string, remediationStatus: string, notes?: string) =>
    reqJson<Record<string, unknown>>(
      `/api/v1/scans/${encodeURIComponent(scanId)}/vendors/${encodeURIComponent(vendorId)}/status`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ remediation_status: remediationStatus, remediation_notes: notes }),
      }
    ),

  getConnectors: () => reqJson<ConnectorsStatus>("/api/v1/connectors"),
  getAIStatus: (llamaUrl?: string) =>
    reqJson<AIRuntimeStatus>(llamaUrl ? `/api/v1/ai/status?llama_url=${encodeURIComponent(llamaUrl)}` : "/api/v1/ai/status"),
  probeAI: (sampleText: string, llamaUrl?: string) =>
    reqJson<AIProbeResult>("/api/v1/ai/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sample_text: sampleText, llama_url: llamaUrl || undefined }),
    }),
  askChat: (payload: {
    scan_id: string;
    question: string;
    history: Array<{ role: string; content: string }>;
    llama_url?: string;
  }) =>
    reqJson<ChatResponse>("/api/v1/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  listJobs: () => reqJson<{ count: number; jobs: ScanJob[] }>("/api/v1/jobs"),
  getJob: (jobId: string) => reqJson<ScanJob>(`/api/v1/jobs/${encodeURIComponent(jobId)}`),
  startLiveScan: (payload: {
    target_domain: string;
    pipeline_mode: "any_domain" | "native_au";
    phases: number[];
    ai_mode: string;
    replay_mode?: boolean;
    run_track_a?: boolean;
    authorized_attestation: boolean;
    allow_custom_authorized?: boolean;
    llama_url?: string;
  }) =>
    reqJson<ScanJob>("/api/v1/jobs/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  resolveOwnerQuestion: (scanId: string, questionId: string, response: string) =>
    reqJson<Record<string, unknown>>(
      `/api/v1/scans/${encodeURIComponent(scanId)}/owner-questions/${encodeURIComponent(questionId)}/resolve`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ response }),
      }
    ),
  runSandboxDemo: () => reqJson<Record<string, unknown>>("/api/v1/sandbox/closed-loop-demo", { method: "POST" }),
  testPolicyGuard403: async (scanId: string, target: string) => {
    const res = await fetch(`/api/v1/scans/${encodeURIComponent(scanId)}/active-validate`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Mirage-Role": _activeRole },
      body: JSON.stringify({ target }),
    });
    const text = await res.text();
    return { status: res.status, body: text };
  },
  runPhase6Benchmarks: () =>
    reqJson<Record<string, unknown>>("/api/v1/eval/run-benchmarks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ai_mode: "mock", run_sandbox_demo: true }),
    }),
};
