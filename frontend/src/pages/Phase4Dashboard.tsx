import { useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api";
import type { Phase4Data, ScanMeta } from "../types";
import { MetricCard } from "../components/MetricCard";
import { EvidenceRefs, Tag, type TagTone } from "../components/Tag";

const TRIAGE_COLOR: Record<string, string> = {
  CORROBORATED_SIGNAL: "#e11d48",
  UNVERIFIED_CLAIM: "#d97706",
  FALSE_POSITIVE: "#059669",
};

function claimTone(s: string): TagTone {
  if (s === "CORROBORATED_SIGNAL") return "danger";
  if (s === "UNVERIFIED_CLAIM") return "warn";
  if (s === "FALSE_POSITIVE") return "success";
  return "neutral";
}

export function Phase4Dashboard({
  scanId,
  refreshKey,
  onSelectEvidence,
  onScanMeta,
}: {
  scanId: string;
  refreshKey: number;
  onSelectEvidence: (id: string) => void;
  onScanMeta: (m: ScanMeta) => void;
}) {
  const [data, setData] = useState<Phase4Data | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [claimFilter, setClaimFilter] = useState("ALL");

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    api
      .getPhase4(scanId)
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
  }, [scanId, refreshKey, onScanMeta]);

  const filteredMentions = useMemo(() => {
    if (!data) return [];
    if (claimFilter === "ALL") return data.darkweb_mentions;
    if (claimFilter === "RELEVANT") return data.darkweb_mentions.filter((m) => m.claim_status !== "FALSE_POSITIVE");
    return data.darkweb_mentions.filter((m) => m.claim_status === claimFilter);
  }, [data, claimFilter]);

  if (loading) return <div className="py-12 text-xs text-slate-500">Loading Phase 4 threat intelligence…</div>;
  if (error || !data) return <div className="rounded-lg border border-rose-200 bg-rose-50 p-4 text-xs text-rose-800">{error}</div>;

  const { kpis, charts, scan } = data;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-slate-200 pb-3.5">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Phase 04 · Lawful Passive Threat Intelligence
          </div>
          <h1 className="mt-0.5 text-lg font-bold tracking-tight text-slate-900">
            IOCs, Dark-Web AI Triage &amp; Infostealers — <span className="font-mono text-blue-700">{scan.target_label}</span>
          </h1>
        </div>
        <div className="flex gap-2">
          <Tag tone="success">{kpis.noise_reduction_pct}% AI Noise Filtered</Tag>
          <Tag tone="info">Zero PII Stored</Tag>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3.5 md:grid-cols-3 xl:grid-cols-6">
        <MetricCard label="Active IOCs" value={kpis.active_threat_iocs} sub={`${kpis.riot_suppressed_ips} RIOT suppressed`} tone={kpis.active_threat_iocs > 0 ? "danger" : "default"} />
        <MetricCard label="Corroborated" value={kpis.corroborated_signals} sub="Cross-verified signals" tone={kpis.corroborated_signals > 0 ? "danger" : "default"} />
        <MetricCard label="Unverified Claims" value={kpis.unverified_claims} sub="Held for SOC review" tone={kpis.unverified_claims > 0 ? "warn" : "default"} />
        <MetricCard label="Filtered Noise" value={kpis.filtered_false_positives} sub={`${kpis.noise_reduction_pct}% dropped by AI`} tone="success" />
        <MetricCard label="Infostealers" value={`${kpis.total_stealer_employees} / ${kpis.total_stealer_users.toLocaleString()}`} sub="Employees / Users (agg)" tone="info" />
        <MetricCard label="CERT-In 6h Alerts" value={kpis.cert_in_6h_alerts} sub="New CTI drift triggers" tone={kpis.cert_in_6h_alerts > 0 ? "warn" : "default"} />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">Dark-Web &amp; Leak-Site AI Noise Triage</div>
          <div className="mt-3 h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts.darkweb_triage} margin={{ top: 8, right: 16, left: -12, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ fontSize: 12, borderRadius: 6 }} />
                <Bar dataKey="value" name="Mentions" radius={[3, 3, 0, 0]} maxBarSize={64}>
                  {charts.darkweb_triage.map((entry, idx) => (
                    <Cell key={idx} fill={TRIAGE_COLOR[entry.key || ""] || "#334155"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">Infostealer Aggregate Counts (Zero PII)</div>
          <div className="mt-3 h-56">
            {charts.infostealer_exposure.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-400">No infostealer aggregates reported.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.infostealer_exposure} margin={{ top: 8, right: 16, left: -8, bottom: 20 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="domain" stroke="#64748b" fontSize={10} angle={-12} textAnchor="end" />
                  <YAxis stroke="#64748b" fontSize={11} />
                  <Tooltip contentStyle={{ fontSize: 12, borderRadius: 6 }} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Bar dataKey="users" name="Users" fill="#2563eb" radius={[2, 2, 0, 0]} />
                  <Bar dataKey="employees" name="Employees" fill="#e11d48" radius={[2, 2, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Dark-Web Queue */}
      <div className="rounded-lg border border-slate-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3">
          <div className="text-xs font-semibold text-slate-900">Dark-Web &amp; Pulse Mentions ({filteredMentions.length} shown)</div>
          <div className="flex flex-wrap gap-1.5">
            {[
              ["ALL", `All (${kpis.darkweb_mentions_total})`],
              ["RELEVANT", `Relevant (${kpis.corroborated_signals + kpis.unverified_claims})`],
              ["CORROBORATED_SIGNAL", `Corroborated (${kpis.corroborated_signals})`],
              ["UNVERIFIED_CLAIM", `Unverified (${kpis.unverified_claims})`],
              ["FALSE_POSITIVE", `Filtered FP (${kpis.filtered_false_positives})`],
            ].map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setClaimFilter(id)}
                className={`rounded border px-2 py-1 text-[11px] font-medium ${
                  claimFilter === id ? "border-slate-900 bg-slate-900 text-white" : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-3 py-2.5">Selector / Actor</th>
                <th className="px-3 py-2.5">Source</th>
                <th className="px-3 py-2.5">p_belief</th>
                <th className="px-3 py-2.5">AI Triage Rationale</th>
                <th className="px-4 py-2.5">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredMentions.length === 0 ? (
                <tr><td colSpan={6} className="px-4 py-6 text-center text-slate-400">No dark-web mentions match this filter.</td></tr>
              ) : (
                filteredMentions.map((m) => {
                  const rationale =
                    (m.ai_triage && typeof m.ai_triage.rationale === "string" && m.ai_triage.rationale) ||
                    (m.ai_triage && typeof m.ai_triage.reason === "string" && m.ai_triage.reason) ||
                    "—";
                  return (
                    <tr key={m.id} className="hover:bg-slate-50">
                      <td className="px-4 py-2"><Tag tone={claimTone(m.claim_status)}>{m.claim_status}</Tag></td>
                      <td className="px-3 py-2">
                        <div className="font-mono font-semibold text-slate-900">{m.selector_matched}</div>
                        <div className="text-[11px] text-slate-500">{m.threat_actor}</div>
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-600">{m.source}</td>
                      <td className="px-3 py-2 font-mono font-semibold text-slate-900">{m.p_belief.toFixed(2)}</td>
                      <td className="max-w-md px-3 py-2 text-[11px] text-slate-600">{rationale}</td>
                      <td className="px-4 py-2"><EvidenceRefs ids={m.evidence_ids} onSelect={onSelectEvidence} /></td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* IOCs + Infostealers + CERT-In 6h Drift Alerts */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white">
          <div className="border-b border-slate-200 px-4 py-3 text-xs font-semibold text-slate-900">IOC Enrichments &amp; RIOT Suppressions ({data.iocs.length})</div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[10px] uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-2">IOC</th>
                  <th className="px-3 py-2">Category</th>
                  <th className="px-3 py-2">Feed</th>
                  <th className="px-4 py-2">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {data.iocs.length === 0 ? (
                  <tr><td colSpan={4} className="px-4 py-5 text-center text-slate-400">No IOCs matched.</td></tr>
                ) : (
                  data.iocs.map((ioc) => (
                    <tr key={ioc.id}>
                      <td className="px-4 py-2 font-mono font-medium text-slate-900">{ioc.ioc_value}</td>
                      <td className="px-3 py-2"><Tag tone={ioc.threat_category === "benign_riot" ? "success" : "danger"}>{ioc.threat_category.toUpperCase()}</Tag></td>
                      <td className="px-3 py-2 font-mono text-slate-600">{ioc.feed_source}</td>
                      <td className="px-4 py-2"><EvidenceRefs ids={ioc.evidence_ids} onSelect={onSelectEvidence} max={1} /></td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="space-y-4">
          <div className="rounded-lg border border-slate-200 bg-white">
            <div className="border-b border-slate-200 px-4 py-3 text-xs font-semibold text-slate-900">Infostealer Telemetry ({data.infostealers.length})</div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[10px] uppercase text-slate-500">
                  <tr>
                    <th className="px-4 py-2">Domain</th>
                    <th className="px-3 py-2">Employees</th>
                    <th className="px-3 py-2">Users</th>
                    <th className="px-4 py-2">Evidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {data.infostealers.map((s) => (
                    <tr key={s.id}>
                      <td className="px-4 py-2 font-mono font-medium text-slate-900">{s.domain}</td>
                      <td className="px-3 py-2 font-mono text-rose-700">{s.compromised_employees}</td>
                      <td className="px-3 py-2 font-mono text-blue-700">{s.compromised_users.toLocaleString()}</td>
                      <td className="px-4 py-2"><EvidenceRefs ids={s.evidence_ids} onSelect={onSelectEvidence} max={1} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {data.cert_in_drift_alerts.length > 0 ? (
            <div className="rounded-lg border border-amber-200 bg-amber-50/50 p-4">
              <div className="text-xs font-semibold text-amber-900">CERT-In 6-Hour SLA CTI Drift Alerts ({data.cert_in_drift_alerts.length})</div>
              <div className="mt-2 max-h-40 space-y-1.5 overflow-y-auto">
                {data.cert_in_drift_alerts.map((al) => (
                  <div key={al.id} className="flex items-center justify-between gap-2 rounded border border-amber-200 bg-white px-2.5 py-1.5 text-xs">
                    <span className="font-mono text-amber-900">{al.event_type}</span>
                    <EvidenceRefs ids={al.evidence_ids} onSelect={onSelectEvidence} max={1} />
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </div>
      </div>

      {data.brief_markdown ? (
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">Phase 4 Grounded Threat Intelligence Brief</div>
          <pre className="mt-2.5 max-h-64 overflow-auto whitespace-pre-wrap rounded border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-800">
            {data.brief_markdown}
          </pre>
        </div>
      ) : null}
    </div>
  );
}
