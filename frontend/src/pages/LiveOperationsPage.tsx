import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ArrowRight, CheckCircle2, Cpu, Globe, KeyRound, Layers, Lock, Play, RefreshCw, ShieldCheck, Terminal } from "lucide-react";
import { api } from "../api";
import type { AIProbeResult, AIRuntimeStatus, ConnectorsStatus, ScanJob, ToolActivityItem, UserRole } from "../types";
import { Tag, type TagTone } from "../components/Tag";

// Guardrail #1 Compliant Presets ONLY — zero competing banks!
const AUTHORIZED_PRESETS = ["au.bank.in", "aubank.in", "example.com", "kkbitehouse.in"];

const STAGE_LABELS = [
  { p: 1, title: "01 Discovery", sub: "CT · DoH · API/SOAP · pHash" },
  { p: 2, title: "02 Vulns & Belief", sub: "KEV · CVE.org · EPSS · LLR" },
  { p: 3, title: "03 Supply Chain", sub: "OSV MAL-* · Vendors · NetworkX" },
  { p: 4, title: "04 Threat Intel", sub: "AbuseIPDB · URLQuery · abuse.ch · GitHub" },
  { p: 5, title: "05 SSVC & Pack", sub: "Score · Playbooks · SARIF" },
  { p: 6, title: "06 Audit & Replay", sub: "Grounding · RBAC · Replay" },
];

function logTone(status: string): TagTone {
  if (status === "ok") return "success";
  if (status === "ai") return "purple";
  if (status === "warn") return "warn";
  return "neutral";
}

function actorTone(actor?: string): TagTone {
  if (!actor) return "neutral";
  if (actor.startsWith("AI:")) return "purple";
  if (actor === "AUTH_FEED") return "info";
  if (actor === "ENGINE") return "success";
  return "neutral";
}

function toolStatusBadge(t: ToolActivityItem): { tone: TagTone; label: string } {
  if (t.status === "running") return { tone: "info", label: "CALLING…" };
  if (t.status === "ok") return { tone: "success", label: t.last_ms !== null ? `DONE · ${t.last_ms}ms` : "DONE" };
  if (t.status === "warn") return { tone: "warn", label: "WARN" };
  if (t.status === "skipped") return { tone: "neutral", label: t.configured ? "SKIPPED" : "NO KEY" };
  return { tone: "neutral", label: "READY" };
}

export function LiveOperationsPage({
  userRole,
  aiRuntime,
  onRefreshAI,
  onScanComplete,
  onJobStateChange,
}: {
  userRole: UserRole;
  aiRuntime: AIRuntimeStatus | null;
  onRefreshAI: (llamaUrl?: string) => void;
  onScanComplete: (newScanId: string) => void;
  onJobStateChange: (running: boolean) => void;
}) {
  const navigate = useNavigate();
  const [pipelineMode, setPipelineMode] = useState<"any_domain" | "native_au">("any_domain");
  const [targetDomain, setTargetDomain] = useState("au.bank.in");
  const [phases, setPhases] = useState<number[]>([1, 2, 3, 4, 5, 6]);
  const [replayMode, setReplayMode] = useState(false);
  const [runTrackA, setRunTrackA] = useState(false);
  const [attested, setAttested] = useState(true);
  const [customAuthOverride, setCustomAuthOverride] = useState(false);
  const [llamaUrl, setLlamaUrl] = useState(aiRuntime?.llama_url || "http://127.0.0.1:8080");
  const [connectors, setConnectors] = useState<ConnectorsStatus | null>(null);
  const [activeJob, setActiveJob] = useState<ScanJob | null>(null);
  const [jobsHistory, setJobsHistory] = useState<ScanJob[]>([]);
  const [launching, setLaunching] = useState(false);
  const [launchError, setLaunchError] = useState<string | null>(null);

  const [probeText, setProbeText] = useState(
    "Exposed Apache httpd 2.4.52 on netbanking.au.bank.in with CVE-2023-25690 and unverified Scarlettgroup leak claim"
  );
  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState<AIProbeResult | null>(null);

  useEffect(() => {
    api.getConnectors().then(setConnectors).catch(() => {});
    api.listJobs().then((res) => {
      setJobsHistory(res.jobs);
      if (res.jobs.length > 0 && !activeJob) setActiveJob(res.jobs[0]);
    }).catch(() => {});
  }, []);

  useEffect(() => {
    if (!activeJob || (activeJob.status !== "running" && activeJob.status !== "queued")) {
      onJobStateChange(false);
      return;
    }
    onJobStateChange(true);
    const id = window.setInterval(async () => {
      try {
        const updated = await api.getJob(activeJob.job_id);
        setActiveJob(updated);
        if (updated.status === "completed") {
          onJobStateChange(false);
          onScanComplete(updated.scan_id);
          api.listJobs().then((r) => setJobsHistory(r.jobs)).catch(() => {});
        } else if (updated.status === "failed") {
          onJobStateChange(false);
        }
      } catch {
        // ignore transient poll error
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, [activeJob?.job_id, activeJob?.status]);

  function togglePhase(p: number) {
    setPhases((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p].sort()));
  }

  async function handleLaunchScan(e: React.FormEvent) {
    e.preventDefault();
    setLaunching(true);
    setLaunchError(null);
    try {
      const job = await api.startLiveScan({
        target_domain: pipelineMode === "native_au" ? "au.bank.in" : targetDomain,
        pipeline_mode: pipelineMode,
        phases: phases.length ? phases : [1, 2, 3, 4, 5, 6],
        ai_mode: aiRuntime?.llm_reachable ? "live" : "auto",
        replay_mode: replayMode,
        run_track_a: runTrackA,
        authorized_attestation: attested,
        allow_custom_authorized: customAuthOverride,
        llama_url: llamaUrl.trim() || undefined,
      });
      setActiveJob(job);
      setJobsHistory((prev) => [job, ...prev]);
    } catch (err) {
      setLaunchError(err instanceof Error ? err.message : String(err));
    } finally {
      setLaunching(false);
    }
  }

  async function handleProbeAI() {
    setProbing(true);
    try {
      const res = await api.probeAI(probeText, llamaUrl.trim() || undefined);
      setProbeResult(res);
      onRefreshAI(llamaUrl.trim() || undefined);
    } finally {
      setProbing(false);
    }
  }

  const matrixItems: ToolActivityItem[] =
    activeJob?.tool_activity ||
    (connectors?.tools || []).map((t) => ({
      id: t.id, name: t.name, phase: t.phase, category: t.category, env_key: t.env_key,
      configured: t.configured, status: t.configured ? "idle" : "skipped", calls: 0, hits: 0, last_ms: null, detail: t.desc,
    }));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-slate-200 pb-3.5">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Full End-to-End Pipeline Orchestrator (Phases 01–06 · Guardrail #1 &amp; RBAC Enforced)
          </div>
          <h1 className="mt-0.5 text-lg font-bold tracking-tight text-slate-900">
            Live Passive EASM Pipeline, Authenticated CTI Feeds &amp; AI Telemetry
          </h1>
        </div>
        {connectors ? (
          <div className="flex flex-wrap items-center gap-1.5">
            <Tag tone={connectors.policy_hmac_configured ? "success" : "warn"}>
              <Lock className="h-3 w-3" /> Policy HMAC: {connectors.policy_hmac_configured ? "SIGNED" : "UNSIGNED"}
            </Tag>
            <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-slate-500">
              <KeyRound className="h-3.5 w-3.5" /> Auth Feeds:
            </span>
            {(["MIRAGE_URL_SCANNER", "MIRAGE_RADAR", "URLQUERY_API_KEY", "ABUSEIPDB_API_KEY", "ABUSECH_AUTH_KEY", "OTX_API_KEY"] as const).map((k) => {
              const ok = Boolean(connectors.auth_keys[k]?.configured);
              const label =
                k === "MIRAGE_URL_SCANNER" ? "CF_SCANNER" :
                k === "MIRAGE_RADAR" ? "CF_RADAR" :
                k.replace("_API_KEY", "").replace("_AUTH_KEY", "");
              return (
                <Tag key={k} tone={ok ? "success" : "warn"}>
                  {label}: {ok ? "ACTIVE" : "MISSING"}
                </Tag>
              );
            })}
          </div>
        ) : null}
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <form onSubmit={handleLaunchScan} className="rounded-lg border border-slate-200 bg-white p-5 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
              <Layers className="h-4 w-4 text-blue-700" />
              <span>Select Full Pipeline Mode</span>
            </div>
            <Tag tone="success">Guardrail #1 Allowlist · Role: {userRole}</Tag>
          </div>

          <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
            <button
              type="button"
              onClick={() => setPipelineMode("any_domain")}
              className={`rounded-md border p-3 text-left transition ${
                pipelineMode === "any_domain" ? "border-slate-900 bg-slate-900 text-white" : "border-slate-200 bg-slate-50 text-slate-800 hover:bg-slate-100"
              }`}
            >
              <div className="flex items-center gap-1.5 text-xs font-semibold">
                <Globe className="h-3.5 w-3.5" />
                <span>Authorized Domain Pipeline (P1–P6)</span>
              </div>
              <div className={`mt-1 text-[11px] ${pipelineMode === "any_domain" ? "text-slate-300" : "text-slate-500"}`}>
                CT, DoH, API/SOAP, pHash, KEV/EPSS, OSV MAL-*, deps.dev Licenses, Vendor Scorecard, Auth CTI &amp; GitHub Leak Check.
              </div>
            </button>

            <button
              type="button"
              onClick={() => setPipelineMode("native_au")}
              className={`rounded-md border p-3 text-left transition ${
                pipelineMode === "native_au" ? "border-slate-900 bg-slate-900 text-white" : "border-slate-200 bg-slate-50 text-slate-800 hover:bg-slate-100"
              }`}
            >
              <div className="flex items-center gap-1.5 text-xs font-semibold">
                <Terminal className="h-3.5 w-3.5" />
                <span>Native AU Bank Engine (phase1–phase6)</span>
              </div>
              <div className={`mt-1 text-[11px] ${pipelineMode === "native_au" ? "text-slate-300" : "text-slate-500"}`}>
                Directly executes repo modules <span className="font-mono">python -m phase1..phase6</span> on <span className="font-mono">au.bank.in</span> &amp; <span className="font-mono">aubank.in</span>.
              </div>
            </button>
          </div>

          {pipelineMode === "any_domain" ? (
            <div className="mt-4">
              <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Authorized Target Domain (Competition Allowlist Enforced)
              </label>
              <div className="mt-1.5 flex gap-2">
                <input
                  type="text"
                  value={targetDomain}
                  onChange={(e) => setTargetDomain(e.target.value)}
                  placeholder="au.bank.in, aubank.in, example.com"
                  className="flex-1 rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-blue-600 focus:outline-none"
                  required
                />
                <button
                  type="submit"
                  disabled={launching || activeJob?.status === "running"}
                  className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  <Play className="h-3.5 w-3.5 fill-current" />
                  {activeJob?.status === "running" ? "Running…" : "Run Full Pipeline"}
                </button>
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-slate-500">Authorized Scope Presets:</span>
                {AUTHORIZED_PRESETS.map((d) => (
                  <button key={d} type="button" onClick={() => setTargetDomain(d)} className="rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[11px] text-emerald-800 hover:bg-emerald-100">
                    {d}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-md border border-slate-200 bg-slate-50 p-3">
              <div className="text-xs text-slate-700">
                Target: <strong className="font-mono text-slate-900">au_bank_real (au.bank.in + aubank.in)</strong>
                <div className="mt-1">
                  <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600">
                    <input type="checkbox" checked={replayMode} onChange={(e) => setReplayMode(e.target.checked)} />
                    Use cached passive captures (<span className="font-mono">--replay</span>)
                  </label>
                </div>
              </div>
              <button type="submit" disabled={launching || activeJob?.status === "running"} className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50">
                <Play className="h-3.5 w-3.5 fill-current" />
                {activeJob?.status === "running" ? "Running…" : "Run Native AU Pipeline"}
              </button>
            </div>
          )}

          {/* Guardrail #1 Scope Authorization Attestation Box */}
          <div className="mt-3.5 space-y-1.5 rounded-md border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-700">
            <label className="flex items-start gap-2">
              <input type="checkbox" checked={attested} onChange={(e) => setAttested(e.target.checked)} className="mt-0.5" />
              <span>
                <strong className="text-slate-900"><ShieldCheck className="mr-1 inline h-3.5 w-3.5 text-emerald-600" />Guardrail #1 Scope Attestation:</strong> I confirm this target is explicitly authorized for passive-only assessment (0 active packets; logged to SQLite <span className="font-mono">policy_audit_log</span>).
              </span>
            </label>
            <label className="flex items-start gap-2 text-slate-600">
              <input type="checkbox" checked={customAuthOverride} onChange={(e) => setCustomAuthOverride(e.target.checked)} className="mt-0.5" />
              <span>
                <strong>ADMIN Custom-Scope Override:</strong> Allow scanning a judge-specified domain outside the default competition allowlist (requires <span className="font-mono">RBAC: ADMIN</span>; blocked with HTTP 403 otherwise).
              </span>
            </label>
          </div>

          <div className="mt-3.5 grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Phases to Execute</div>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {[1, 2, 3, 4, 5, 6].map((p) => (
                  <button key={p} type="button" onClick={() => togglePhase(p)} className={`rounded border px-2.5 py-1 font-mono text-xs font-medium ${phases.includes(p) ? "border-slate-900 bg-slate-900 text-white" : "border-slate-200 bg-white text-slate-600"}`}>
                    P{p}
                  </button>
                ))}
              </div>
              {pipelineMode === "any_domain" ? (
                <label className="mt-2 inline-flex items-center gap-1.5 text-[11px] text-slate-600">
                  <input type="checkbox" checked={runTrackA} onChange={(e) => setRunTrackA(e.target.checked)} />
                  Also run Phase 6 Track A sandbox benchmarks (+20s)
                </label>
              ) : null}
            </div>
            <div>
              <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-500">Local Qwen3-4B Endpoint</label>
              <input type="text" value={llamaUrl} onChange={(e) => setLlamaUrl(e.target.value)} className="mt-1.5 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none" />
            </div>
          </div>

          {launchError ? (
            <div className="mt-3 rounded border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">{launchError}</div>
          ) : null}
        </form>

        {/* Right: Live Local AI Probe */}
        <div className="rounded-lg border border-slate-200 bg-white p-5 lg:col-span-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
              <Cpu className="h-4 w-4 text-slate-700" />
              <span>Live Local AI Probe (SecureBERT 2.0 + Qwen3-4B)</span>
            </div>
            <button type="button" onClick={() => { onRefreshAI(llamaUrl); api.getConnectors().then(setConnectors).catch(() => {}); }} className="inline-flex items-center gap-1 rounded border border-slate-200 px-2 py-1 text-[11px] text-slate-600 hover:bg-slate-50">
              <RefreshCw className="h-3 w-3" /> Refresh
            </button>
          </div>

          <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
            <div className="rounded border border-slate-200 bg-slate-50 p-2.5">
              <div className="text-[10px] font-semibold uppercase text-slate-500">SecureBERT 2.0 (ONNX)</div>
              <div className="mt-0.5 font-mono text-[11px] font-semibold text-slate-900">{aiRuntime?.ai_status?.ner || "checking…"}</div>
            </div>
            <div className="rounded border border-slate-200 bg-slate-50 p-2.5">
              <div className="text-[10px] font-semibold uppercase text-slate-500">Qwen3-4B (llama-server)</div>
              <div className="mt-0.5 font-mono text-[11px] font-semibold">
                {aiRuntime?.llm_reachable ? <span className="text-emerald-700">ONLINE ({aiRuntime.llm_health_ms}ms)</span> : <span className="text-amber-700">OFFLINE (Fallback active)</span>}
              </div>
            </div>
          </div>

          <div className="mt-3">
            <label className="block text-[10px] font-semibold uppercase text-slate-500">Live Inference Input</label>
            <textarea rows={2} value={probeText} onChange={(e) => setProbeText(e.target.value)} className="mt-1 w-full rounded-md border border-slate-300 bg-white p-2 font-mono text-[11px] text-slate-800 focus:border-blue-600 focus:outline-none" />
            <button type="button" onClick={handleProbeAI} disabled={probing} className="mt-2 inline-flex items-center gap-1.5 rounded-md border border-slate-900 bg-white px-3 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 disabled:opacity-50">
              <Cpu className="h-3.5 w-3.5" />
              {probing ? "Running Inference…" : "Run Live AI Inference Test"}
            </button>
          </div>

          {probeResult ? (
            <div className="mt-3 space-y-2 rounded border border-slate-200 bg-slate-50 p-2.5 font-mono text-[11px]">
              <div><strong>SecureBERT:</strong> {probeResult.securebert.ok ? `${probeResult.securebert.backend} (${probeResult.securebert.latency_ms}ms)` : probeResult.securebert.error}</div>
              <div>
                <strong>Qwen3-4B:</strong>{" "}
                {probeResult.qwen3_llm.ok ? (
                  <span className="text-emerald-800">{probeResult.qwen3_llm.latency_ms}ms · {probeResult.qwen3_llm.tokens_per_sec} tok/s — &ldquo;{probeResult.qwen3_llm.response}&rdquo;</span>
                ) : (
                  <span className="text-amber-800">Unreachable ({probeResult.qwen3_llm.error})</span>
                )}
              </div>
            </div>
          ) : null}
        </div>
      </div>

      {/* 24-Connector Live Tool, Auth Feed & AI Model Call Matrix */}
      <div className="rounded-lg border border-slate-200 bg-white p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-3">
          <div>
            <div className="text-xs font-semibold text-slate-900">
              Live Tool, Authenticated CTI Feed &amp; AI Model Call Matrix ({matrixItems.length} Connectors)
            </div>
            <div className="text-[11px] text-slate-500">
              Lights up in real time as Mirage invokes passive collectors, OSV/deps.dev, API-keyed CTI feeds, and local AI models
            </div>
          </div>
          <div className="flex flex-wrap gap-1.5">
            <Tag tone="info">AUTH FEED (API Key)</Tag>
            <Tag tone="purple">LOCAL AI MODEL</Tag>
            <Tag tone="success">ENGINE / OSINT</Tag>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {matrixItems.map((t) => {
            const badge = toolStatusBadge(t);
            const isCalling = t.status === "running";
            return (
              <div key={t.id} className={`rounded-md border px-3 py-2 text-xs transition ${isCalling ? "border-blue-400 bg-blue-50/70" : t.status === "ok" ? "border-emerald-200 bg-emerald-50/30" : "border-slate-200 bg-slate-50/60"}`}>
                <div className="flex items-center justify-between gap-1.5">
                  <span className="truncate font-semibold text-slate-900" title={t.name}>
                    <span className="mr-1 font-mono text-[10px] text-slate-400">P{t.phase}</span>
                    {t.name}
                  </span>
                  <Tag tone={badge.tone}>
                    {isCalling ? <span className="h-1.5 w-1.5 rounded-full bg-blue-600 animate-pulse" /> : null}
                    {badge.label}
                  </Tag>
                </div>
                <div className="mt-1 flex items-center justify-between gap-2 text-[10px] text-slate-500">
                  <span className="truncate" title={t.detail}>{t.detail || "Idle"}</span>
                  <span className="shrink-0 font-mono text-slate-600">{t.category === "auth_feed" ? "KEY" : t.category === "ai_model" ? "AI" : `calls:${t.calls}`}</span>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Live 6-Phase Stepper + Log Stream */}
      {activeJob ? (
        <div className="rounded-lg border border-slate-200 bg-white">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
            <div className="flex items-center gap-2.5">
              <Terminal className="h-4 w-4 text-slate-700" />
              <div>
                <div className="text-xs font-semibold text-slate-900">
                  Live Execution Stream — <span className="font-mono text-blue-700">{activeJob.target_domain}</span> ({activeJob.scan_id})
                </div>
                <div className="text-[11px] text-slate-500">
                  Mode: <span className="font-mono">{activeJob.pipeline_mode}</span> · Role: <span className="font-mono">{activeJob.authorized_by_role || userRole}</span> · {activeJob.progress_pct}% complete · {activeJob.logs.length} events
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Tag tone={activeJob.status === "completed" ? "success" : activeJob.status === "failed" ? "danger" : "info"}>{activeJob.status.toUpperCase()}</Tag>
              {activeJob.status === "completed" ? (
                <button type="button" onClick={() => { onScanComplete(activeJob.scan_id); navigate("/phase1"); }} className="inline-flex items-center gap-1 rounded-md bg-blue-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-800">
                  Inspect All 6 Dashboards <ArrowRight className="h-3.5 w-3.5" />
                </button>
              ) : null}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 border-b border-slate-200 bg-slate-50 p-3 sm:grid-cols-3 lg:grid-cols-6">
            {STAGE_LABELS.map((st) => {
              const done = activeJob.status === "completed" || activeJob.current_phase > st.p;
              const running = activeJob.status === "running" && activeJob.current_phase === st.p;
              return (
                <div key={st.p} className={`rounded border px-2.5 py-2 text-[11px] ${done ? "border-emerald-200 bg-emerald-50 text-emerald-900" : running ? "border-blue-400 bg-blue-50 text-blue-900" : "border-slate-200 bg-white text-slate-500"}`}>
                  <div className="flex items-center justify-between font-semibold">
                    <span>{st.title}</span>
                    {done ? <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" /> : running ? <span className="h-2 w-2 rounded-full bg-blue-600 animate-pulse" /> : null}
                  </div>
                  <div className="mt-0.5 truncate text-[10px] opacity-80">{st.sub}</div>
                </div>
              );
            })}
          </div>

          <div className="h-1.5 w-full bg-slate-100">
            <div className={`h-1.5 transition-all duration-300 ${activeJob.status === "failed" ? "bg-rose-600" : "bg-blue-700"}`} style={{ width: `${activeJob.progress_pct}%` }} />
          </div>

          <div className="max-h-80 overflow-y-auto bg-slate-950 p-3.5 font-mono text-[11px] text-slate-200">
            {activeJob.logs.length === 0 ? (
              <div className="text-slate-400">Starting worker thread…</div>
            ) : (
              activeJob.logs.map((entry, i) => (
                <div key={i} className="flex items-start gap-2 border-b border-slate-800/60 py-1.5">
                  <span className="shrink-0 text-slate-500">{entry.ts.slice(11, 19)}</span>
                  <span className="shrink-0 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">P{entry.phase}</span>
                  <Tag tone={actorTone(entry.actor)}>{entry.actor || "TOOL"}</Tag>
                  <span className="w-36 shrink-0 truncate font-semibold text-blue-300">{entry.tool}</span>
                  <Tag tone={logTone(entry.status)}>{entry.status.toUpperCase()}</Tag>
                  <span className="flex-1 text-slate-100">{entry.detail}</span>
                  {entry.latency_ms !== null ? <span className="shrink-0 text-slate-400">{entry.latency_ms}ms</span> : null}
                </div>
              ))
            )}
          </div>
        </div>
      ) : null}

      {jobsHistory.length > 0 ? (
        <div className="rounded-lg border border-slate-200 bg-white">
          <div className="border-b border-slate-200 px-4 py-3 text-xs font-semibold text-slate-900">Recent Full-Pipeline Runs ({jobsHistory.length})</div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[10px] uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-2">Scan ID</th>
                  <th className="px-3 py-2">Mode</th>
                  <th className="px-3 py-2">Target</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-4 py-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {jobsHistory.map((j) => (
                  <tr key={j.job_id} className="hover:bg-slate-50">
                    <td className="px-4 py-2 font-mono font-medium text-slate-900">{j.scan_id}</td>
                    <td className="px-3 py-2"><Tag>{j.pipeline_mode}</Tag></td>
                    <td className="px-3 py-2 font-mono text-blue-700">{j.target_domain}</td>
                    <td className="px-3 py-2"><Tag tone={j.status === "completed" ? "success" : j.status === "failed" ? "danger" : "info"}>{j.status}</Tag></td>
                    <td className="px-4 py-2">
                      <button type="button" onClick={() => { setActiveJob(j); if (j.status === "completed") onScanComplete(j.scan_id); }} className="text-xs font-medium text-blue-700 hover:underline">
                        Inspect / Load
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}
    </div>
  );
}
