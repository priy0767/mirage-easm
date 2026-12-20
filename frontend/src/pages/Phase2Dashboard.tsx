import { useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api";
import type { Phase2Data, ScanMeta } from "../types";
import { MetricCard } from "../components/MetricCard";
import { EvidenceRefs, Tag, type TagTone } from "../components/Tag";

function verdictTone(v: string): TagTone {
  if (v === "CONFIRMED_AFFECTED") return "danger";
  if (v === "POSSIBLE") return "warn";
  if (v === "CONFLICT_UNRESOLVED") return "purple";
  return "success";
}

function sevTone(s: string): TagTone {
  const l = s.toLowerCase();
  if (l === "critical" || l === "high") return "danger";
  if (l === "medium") return "warn";
  if (l === "low") return "info";
  return "neutral";
}

export function Phase2Dashboard({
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
  const [data, setData] = useState<Phase2Data | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [catFilter, setCatFilter] = useState("ALL");

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    api
      .getPhase2(scanId)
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

  const filteredMis = useMemo(() => {
    if (!data) return [];
    return catFilter === "ALL" ? data.misconfigurations : data.misconfigurations.filter((m) => m.category === catFilter);
  }, [data, catFilter]);

  if (loading) return <div className="py-12 text-xs text-slate-500">Loading Phase 2 vulnerability telemetry…</div>;
  if (error || !data) return <div className="rounded-lg border border-rose-200 bg-rose-50 p-4 text-xs text-rose-800">{error}</div>;

  const { kpis, charts, scan } = data;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-slate-200 pb-3.5">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Phase 02 · Exposure &amp; Belief Verification
          </div>
          <h1 className="mt-0.5 text-lg font-bold tracking-tight text-slate-900">
            Tech Stack, CVE Belief Engine &amp; Misconfigurations — <span className="font-mono text-blue-700">{scan.target_label}</span>
          </h1>
        </div>
        <div className="flex flex-wrap gap-2">
          {kpis.kev_cves > 0 ? <Tag tone="danger">{kpis.kev_cves} CISA KEV</Tag> : null}
          <Tag tone="info">{kpis.technologies_detected} Tech Detections</Tag>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3.5 md:grid-cols-3 xl:grid-cols-6">
        <MetricCard label="Technologies" value={kpis.technologies_detected} sub={`${kpis.unique_products} unique products`} />
        <MetricCard label="Matched CVEs" value={kpis.cves_total} sub="Passive SBOM / InternetDB" tone={kpis.cves_total > 0 ? "warn" : "default"} />
        <MetricCard label="CISA KEV" value={kpis.kev_cves} sub={`${kpis.high_epss_cves} EPSS >= 50%`} tone={kpis.kev_cves > 0 ? "danger" : "default"} />
        <MetricCard label="Conflicts Held" value={kpis.conflict_unresolved_cves} sub="Distro backport FP guard" tone="info" />
        <MetricCard label="Misconfigs" value={kpis.misconfigurations_total} sub={`${kpis.verified_misconfigurations} AI-verified risks`} tone={kpis.verified_misconfigurations > 0 ? "warn" : "default"} />
        <MetricCard label="Owner Questions" value={kpis.owner_questions_count} sub="Dual-sided verification" />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">CVE Belief Probability vs. EPSS v4 &amp; CVSS</div>
          <div className="text-[11px] text-slate-500">Normalized 0–100% scale across detected vulnerabilities</div>
          <div className="mt-3 h-60">
            {charts.cve_belief_series.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-400">No CVEs detected in this scan.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.cve_belief_series} margin={{ top: 8, right: 12, left: -12, bottom: 20 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="cve_id" stroke="#64748b" fontSize={10} angle={-12} textAnchor="end" />
                  <YAxis stroke="#64748b" fontSize={11} domain={[0, 100]} unit="%" />
                  <Tooltip contentStyle={{ fontSize: 12, borderRadius: 6, borderColor: "#cbd5e1" }} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Bar dataKey="p_belief" name="p_belief (%)" fill="#0f172a" radius={[2, 2, 0, 0]} />
                  <Bar dataKey="epss_pct" name="EPSS (%)" fill="#e11d48" radius={[2, 2, 0, 0]} />
                  <Bar dataKey="cvss_pct" name="CVSS (%)" fill="#d97706" radius={[2, 2, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="rounded-lg border border-slate-200 bg-white p-4">
            <div className="text-xs font-semibold text-slate-900">Misconfigs by Category</div>
            <div className="mt-3 h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.misconfig_categories} margin={{ top: 6, right: 10, left: -16, bottom: 6 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="name" stroke="#64748b" fontSize={10} />
                  <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={{ fontSize: 12, borderRadius: 6 }} />
                  <Bar dataKey="value" name="Findings" fill="#d97706" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
          <div className="rounded-lg border border-slate-200 bg-white p-4">
            <div className="text-xs font-semibold text-slate-900">Top Detected Stack</div>
            <div className="mt-3 h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.top_products} layout="vertical" margin={{ top: 4, right: 12, left: 6, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <YAxis type="category" dataKey="name" stroke="#334155" fontSize={10} width={78} />
                  <Tooltip contentStyle={{ fontSize: 12, borderRadius: 6 }} />
                  <Bar dataKey="value" name="Instances" fill="#2563eb" radius={[0, 3, 3, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      </div>

      {/* CVE Table */}
      <div className="rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-4 py-3">
          <div className="text-xs font-semibold text-slate-900">CVE Conflict-Aware Belief Table ({data.vulnerabilities.length})</div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-4 py-2.5">CVE / Component</th>
                <th className="px-3 py-2.5">Asset</th>
                <th className="px-3 py-2.5">Verdict</th>
                <th className="px-3 py-2.5">CVSS / EPSS / KEV</th>
                <th className="px-3 py-2.5">Belief Interval [p_lo – p_hi]</th>
                <th className="px-3 py-2.5">Conflict</th>
                <th className="px-4 py-2.5">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {data.vulnerabilities.length === 0 ? (
                <tr><td colSpan={7} className="px-4 py-6 text-center text-slate-400">No CVEs matched for this scan.</td></tr>
              ) : (
                data.vulnerabilities.map((v) => (
                  <tr key={v.id} className="hover:bg-slate-50">
                    <td className="px-4 py-2">
                      <div className="font-mono font-semibold text-slate-900">{v.cve_id}</div>
                      <div className="text-[11px] text-slate-500">{v.product} {v.version ? `v${v.version}` : ""}</div>
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-700">{v.asset_key}</td>
                    <td className="px-3 py-2"><Tag tone={verdictTone(v.verdict)}>{v.verdict}</Tag></td>
                    <td className="px-3 py-2">
                      <div className="flex flex-wrap gap-1">
                        <Tag tone="warn">CVSS {v.cvss_base?.toFixed(1) ?? "—"}</Tag>
                        <Tag tone={v.epss >= 0.5 ? "danger" : "neutral"}>EPSS {(v.epss * 100).toFixed(1)}%</Tag>
                        {v.kev ? <Tag tone="danger">KEV</Tag> : null}
                      </div>
                    </td>
                    <td className="px-3 py-2">
                      <div className="w-32">
                        <div className="flex justify-between font-mono text-[10px] text-slate-500">
                          <span>{v.p_lo.toFixed(2)}</span>
                          <span className="font-semibold text-slate-900">{v.p_belief.toFixed(2)}</span>
                          <span>{v.p_hi.toFixed(2)}</span>
                        </div>
                        <div className="relative mt-1 h-1.5 rounded bg-slate-200">
                          <div className="absolute top-0 h-1.5 rounded bg-blue-300" style={{ left: `${v.p_lo * 100}%`, width: `${Math.max(4, (v.p_hi - v.p_lo) * 100)}%` }} />
                          <div className="absolute top-0 h-1.5 w-1 rounded bg-slate-900" style={{ left: `${Math.min(97, v.p_belief * 100)}%` }} />
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-600">{v.conflict.toFixed(2)}</td>
                    <td className="px-4 py-2"><EvidenceRefs ids={v.evidence_ids} onSelect={onSelectEvidence} /></td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Misconfigs & Tech Inventory */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="rounded-lg border border-slate-200 bg-white lg:col-span-2">
          <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
            <div className="text-xs font-semibold text-slate-900">Passive Misconfigurations ({filteredMis.length})</div>
            <select
              value={catFilter}
              onChange={(e) => setCatFilter(e.target.value)}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-700"
            >
              <option value="ALL">All Categories</option>
              {charts.misconfig_categories.map((c) => <option key={c.name} value={c.name}>{c.name} ({c.value})</option>)}
            </select>
          </div>
          <div className="max-h-72 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 border-b border-slate-200 bg-slate-50 text-[10px] uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-2">Rule / Detail</th>
                  <th className="px-3 py-2">Asset</th>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">AI Triage</th>
                  <th className="px-4 py-2">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredMis.map((m) => (
                  <tr key={m.id} className="hover:bg-slate-50">
                    <td className="px-4 py-2">
                      <div className="font-mono font-semibold text-slate-900">{m.rule_id}</div>
                      <div className="text-[11px] text-slate-500">{m.summary}</div>
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-700">{m.asset_key}</td>
                    <td className="px-3 py-2"><Tag tone={sevTone(m.severity)}>{m.severity.toUpperCase()}</Tag></td>
                    <td className="px-3 py-2"><Tag tone={m.ai_triage_verdict === "verified_risk" ? "danger" : "warn"}>{m.ai_triage_verdict}</Tag></td>
                    <td className="px-4 py-2"><EvidenceRefs ids={m.evidence_ids} onSelect={onSelectEvidence} max={1} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">Technology Inventory ({data.technologies.length})</div>
          <div className="mt-3 max-h-72 space-y-2 overflow-y-auto">
            {data.technologies.map((t) => (
              <div key={t.id} className="rounded border border-slate-200 bg-slate-50 p-2.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-900">{t.product} {t.version ? <span className="font-mono text-blue-700">v{t.version}</span> : ""}</span>
                  <Tag>{t.detection_source}</Tag>
                </div>
                <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500">
                  <span className="font-mono">{t.asset_key}</span>
                  <EvidenceRefs ids={t.evidence_ids} onSelect={onSelectEvidence} max={1} />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
