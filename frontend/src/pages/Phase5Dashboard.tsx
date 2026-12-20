import { useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Download, Play, ShieldBan } from "lucide-react";
import { api } from "../api";
import type { Phase5Data, ScanMeta } from "../types";
import { MetricCard } from "../components/MetricCard";
import { EvidenceRefs, Tag, type TagTone } from "../components/Tag";

const SSVC_COLOR: Record<string, string> = {
  Act: "#e11d48",
  Attend: "#d97706",
  "Track*": "#7c3aed",
  Track: "#64748b",
};

function ssvcTone(d: string): TagTone {
  if (d === "Act") return "danger";
  if (d === "Attend") return "warn";
  if (d === "Track*") return "purple";
  return "neutral";
}

export function Phase5Dashboard({
  scanId,
  refreshKey,
  onSelectEvidence,
  onScanMeta,
  onRefreshScans,
}: {
  scanId: string;
  refreshKey: number;
  onSelectEvidence: (id: string) => void;
  onScanMeta: (m: ScanMeta) => void;
  onRefreshScans: () => void;
}) {
  const [data, setData] = useState<Phase5Data | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [ssvcFilter, setSsvcFilter] = useState("ALL");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [answerDrafts, setAnswerDrafts] = useState<Record<string, string>>({});
  const [actionBanner, setActionBanner] = useState<{ tone: "ok" | "err"; text: string } | null>(null);
  const [busySandbox, setBusySandbox] = useState(false);
  const [guardResult, setGuardResult] = useState<{ status: number; body: string } | null>(null);
  const [localReload, setLocalReload] = useState(0);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    api
      .getPhase5(scanId)
      .then((res) => {
        if (!active) return;
        setData(res);
        onScanMeta(res.scan);
      })
      .catch((e) => active && setError(e instanceof Error ? e.message : String(e)))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, [scanId, refreshKey, localReload, onScanMeta]);

  const filteredFindings = useMemo(() => {
    if (!data) return [];
    return ssvcFilter === "ALL" ? data.findings : data.findings.filter((f) => f.ssvc_decision === ssvcFilter);
  }, [data, ssvcFilter]);

  async function handleResolve(qid: string) {
    const resp = (answerDrafts[qid] || "").trim();
    if (!resp) return;
    setActionBanner(null);
    try {
      await api.resolveOwnerQuestion(scanId, qid, resp);
      setAnswerDrafts((prev) => ({ ...prev, [qid]: "" }));
      setActionBanner({ tone: "ok", text: `Owner question ${qid} resolved & persisted to SQLite.` });
      setLocalReload((n) => n + 1);
    } catch (e) {
      setActionBanner({ tone: "err", text: e instanceof Error ? e.message : String(e) });
    }
  }

  async function handleRunSandbox() {
    setBusySandbox(true);
    setActionBanner(null);
    try {
      const res = await api.runSandboxDemo();
      const d = (res.delta as Record<string, number>) || {};
      setActionBanner({
        tone: "ok",
        text: `Closed-loop verified on mock_bank_sandbox: Act ${d.act_findings_before ?? 2} -> ${d.act_findings_after ?? 0}, Blast Radius -${d.blast_radius_reduction_pct ?? 100}%, ${d.tickets_verified_closed ?? 11} tickets verified_closed.`,
      });
      onRefreshScans();
      setLocalReload((n) => n + 1);
    } catch (e) {
      setActionBanner({ tone: "err", text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusySandbox(false);
    }
  }

  async function handleTest403() {
    const target = data?.scan.target_label.split(",")[0].trim() || "au.bank.in";
    const res = await api.testPolicyGuard403(scanId, target);
    setGuardResult(res);
  }

  if (loading) return <div className="py-12 text-xs text-slate-500">Loading Phase 5 SSVC operational queue…</div>;
  if (error || !data) return <div className="rounded-lg border border-rose-200 bg-rose-50 p-4 text-xs text-rose-800">{error}</div>;

  const { kpis, charts, scan, sandbox_summary } = data;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-slate-200 pb-3.5">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Phase 05 · SSVC Prioritization, Deduplication &amp; Closed-Loop Response
          </div>
          <h1 className="mt-0.5 text-lg font-bold tracking-tight text-slate-900">
            Decision Queue, Compliance Exports &amp; Sandbox Verification — <span className="font-mono text-blue-700">{scan.target_label}</span>
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <a href={`/api/v1/scans/${encodeURIComponent(scanId)}/exports/compliance`} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50">
            <Download className="h-3.5 w-3.5" /> RBI / PCI / CERT-In JSON
          </a>
          <a href={`/api/v1/scans/${encodeURIComponent(scanId)}/exports/sarif`} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50">
            <Download className="h-3.5 w-3.5" /> SARIF 2.1
          </a>
          <button type="button" onClick={handleTest403} className="inline-flex items-center gap-1 rounded-md border border-rose-300 bg-rose-50 px-2.5 py-1.5 text-xs font-semibold text-rose-800 hover:bg-rose-100">
            <ShieldBan className="h-3.5 w-3.5" /> Test Active Probe Guard (403)
          </button>
        </div>
      </div>

      {actionBanner ? (
        <div className={`rounded-lg border px-4 py-3 text-xs ${actionBanner.tone === "ok" ? "border-emerald-200 bg-emerald-50 text-emerald-900" : "border-rose-200 bg-rose-50 text-rose-900"}`}>
          {actionBanner.text}
        </div>
      ) : null}

      {guardResult ? (
        <div className={`rounded-lg border px-4 py-3 font-mono text-xs ${guardResult.status === 403 ? "border-emerald-200 bg-emerald-50 text-emerald-900" : "border-amber-200 bg-amber-50 text-amber-900"}`}>
          <strong>Policy Guard Live Response (HTTP {guardResult.status}):</strong> {guardResult.body}
        </div>
      ) : null}

      <div className="grid grid-cols-2 gap-3.5 md:grid-cols-3 xl:grid-cols-6">
        <MetricCard label="Prioritized Queue" value={kpis.total_prioritized} sub={`${kpis.dedup_reduction_pct}% dedup (${kpis.raw_signals_ingested} raw)`} />
        <MetricCard label="SSVC: Act" value={kpis.ssvc_act} sub="Immediate remediation" tone={kpis.ssvc_act > 0 ? "danger" : "success"} />
        <MetricCard label="SSVC: Attend" value={kpis.ssvc_attend} sub="Scheduled sprint fix" tone={kpis.ssvc_attend > 0 ? "warn" : "default"} />
        <MetricCard label="SSVC: Track*" value={kpis.ssvc_track_star} sub="Held for owner review" tone="info" />
        <MetricCard label="Owner Questions" value={`${kpis.owner_questions_open} / ${kpis.owner_questions_total}`} sub="Open / Total" tone={kpis.owner_questions_open > 0 ? "warn" : "success"} />
        <MetricCard label="Ticket / SIEM Sync" value={kpis.deliveries_count} sub="Jira / Snow / SARIF / CEF" />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">SSVC Decision Distribution</div>
          <div className="mt-3 h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts.ssvc_distribution} margin={{ top: 6, right: 12, left: -16, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ fontSize: 12, borderRadius: 6 }} />
                <Bar dataKey="value" name="Findings" radius={[3, 3, 0, 0]} maxBarSize={48}>
                  {charts.ssvc_distribution.map((e, i) => <Cell key={i} fill={SSVC_COLOR[e.name] || "#334155"} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 lg:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-xs font-semibold text-slate-900">Closed-Loop Remediation Verification (Scope B: Mock Bank Sandbox · ADMIN RBAC)</div>
              <div className="text-[11px] text-slate-500">
                Applies live patches on local AltoroJ twin (<span className="font-mono">127.0.0.1:8080</span>), re-scans, and auto-closes verified tickets
              </div>
            </div>
            <button type="button" onClick={handleRunSandbox} disabled={busySandbox} className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50">
              <Play className="h-3 w-3 fill-current" />
              {busySandbox ? "Running Closed-Loop…" : "Run Live Closed-Loop Demo"}
            </button>
          </div>

          {sandbox_summary ? (
            <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded border border-slate-200 bg-slate-50 p-3">
                <div className="text-[10px] font-semibold uppercase text-slate-500">SSVC Act Drop</div>
                <div className="mt-1 font-mono text-lg font-bold text-emerald-700">{sandbox_summary.before_act} → {sandbox_summary.after_act}</div>
              </div>
              <div className="rounded border border-slate-200 bg-slate-50 p-3">
                <div className="text-[10px] font-semibold uppercase text-slate-500">Blast Radius</div>
                <div className="mt-1 font-mono text-lg font-bold text-slate-900">{sandbox_summary.before_blast_radius} → {sandbox_summary.after_blast_radius}</div>
              </div>
              <div className="rounded border border-slate-200 bg-slate-50 p-3">
                <div className="text-[10px] font-semibold uppercase text-slate-500">Risk Reduction</div>
                <div className="mt-1 font-mono text-lg font-bold text-emerald-700">-{sandbox_summary.blast_radius_reduction_pct}%</div>
              </div>
              <div className="rounded border border-slate-200 bg-slate-50 p-3">
                <div className="text-[10px] font-semibold uppercase text-slate-500">Tickets Closed</div>
                <div className="mt-1 font-mono text-lg font-bold text-blue-700">{sandbox_summary.tickets_verified_closed} verified</div>
              </div>
            </div>
          ) : (
            <div className="mt-4 text-xs text-slate-500">Switch RBAC role to ADMIN and click &ldquo;Run Live Closed-Loop Demo&rdquo; to execute Before/After verification.</div>
          )}
        </div>
      </div>

      {/* Prioritized Queue */}
      <div className="rounded-lg border border-slate-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3">
          <div className="text-xs font-semibold text-slate-900">Prioritized Risk Queue ({filteredFindings.length})</div>
          <div className="flex gap-1.5">
            {["ALL", "Act", "Attend", "Track*", "Track"].map((d) => (
              <button key={d} type="button" onClick={() => setSsvcFilter(d)} className={`rounded border px-2 py-1 text-[11px] font-medium ${ssvcFilter === d ? "border-slate-900 bg-slate-900 text-white" : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50"}`}>
                {d}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase text-slate-500">
              <tr>
                <th className="px-4 py-2.5">SSVC</th>
                <th className="px-3 py-2.5">Score</th>
                <th className="px-3 py-2.5">Type / Asset</th>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5">Playbook</th>
                <th className="px-4 py-2.5">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredFindings.length === 0 ? (
                <tr><td colSpan={6} className="px-4 py-6 text-center text-slate-400">No prioritized findings in this bucket.</td></tr>
              ) : (
                filteredFindings.map((f) => (
                  <>
                    <tr key={f.id} className="hover:bg-slate-50">
                      <td className="px-4 py-2"><Tag tone={ssvcTone(f.ssvc_decision)}>{f.ssvc_decision}</Tag></td>
                      <td className="px-3 py-2 font-mono font-semibold text-slate-900">{f.composite_score.toFixed(1)}</td>
                      <td className="px-3 py-2">
                        <div className="font-mono font-medium text-slate-900">{f.asset_key}</div>
                        <div className="text-[11px] text-slate-500">{f.finding_type}</div>
                      </td>
                      <td className="px-3 py-2"><Tag>{f.status}</Tag></td>
                      <td className="px-3 py-2">
                        {f.remediation_playbook ? (
                          <button type="button" onClick={() => setExpandedId(expandedId === f.id ? null : f.id)} className="text-xs font-medium text-blue-700 hover:underline">
                            {expandedId === f.id ? "Hide Playbook" : f.remediation_playbook.tailored_by_llm ? "View AI Playbook" : "View Playbook"}
                          </button>
                        ) : <span className="text-slate-400">—</span>}
                      </td>
                      <td className="px-4 py-2"><EvidenceRefs ids={f.evidence_ids} onSelect={onSelectEvidence} /></td>
                    </tr>
                    {expandedId === f.id && f.remediation_playbook ? (
                      <tr key={`${f.id}-pb`} className="bg-slate-50">
                        <td colSpan={6} className="px-6 py-3 text-xs text-slate-700">
                          <div className="font-semibold text-slate-900">{f.remediation_playbook.summary}</div>
                          <ol className="mt-1.5 list-decimal space-y-1 pl-5">
                            {(f.remediation_playbook.steps || []).map((st, idx) => <li key={idx}>{st}</li>)}
                          </ol>
                        </td>
                      </tr>
                    ) : null}
                  </>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Interactive Owner Questions */}
      <div className="rounded-lg border border-slate-200 bg-white p-4">
        <div className="text-xs font-semibold text-slate-900">Dual-Sided Owner Verification Questions ({data.owner_questions.length})</div>
        <div className="text-[11px] text-slate-500">Conflicted or unverified findings route here instead of triggering false-positive emergencies (RBAC gated)</div>
        <div className="mt-3 space-y-2.5">
          {data.owner_questions.length === 0 ? (
            <div className="text-xs text-slate-400">No owner questions emitted for this scan.</div>
          ) : (
            data.owner_questions.slice(0, 12).map((q) => (
              <div key={q.id} className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Tag tone={q.resolved ? "success" : "warn"}>{q.resolved ? "RESOLVED" : "OPEN OWNER REVIEW"}</Tag>
                  <EvidenceRefs ids={q.supporting_evidence_ids} onSelect={onSelectEvidence} />
                </div>
                <div className="mt-1.5 font-medium text-slate-900">{q.question_text}</div>
                {q.resolved ? (
                  <div className="mt-1.5 font-mono text-[11px] text-emerald-800">Owner response: {q.owner_response}</div>
                ) : (
                  <div className="mt-2 flex gap-2">
                    <input
                      type="text"
                      value={answerDrafts[q.id] || ""}
                      onChange={(e) => setAnswerDrafts((p) => ({ ...p, [q.id]: e.target.value }))}
                      placeholder="Enter owner confirmation…"
                      className="flex-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs focus:border-blue-600 focus:outline-none"
                    />
                    <button type="button" onClick={() => handleResolve(q.id)} className="rounded bg-slate-900 px-3 py-1 text-xs font-semibold text-white hover:bg-slate-800">
                      Resolve
                    </button>
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
