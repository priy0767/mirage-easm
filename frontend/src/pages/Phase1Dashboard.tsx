import { useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Search } from "lucide-react";
import { api } from "../api";
import type { Phase1Data, ScanMeta } from "../types";
import { MetricCard } from "../components/MetricCard";
import { EvidenceRefs, Tag, type TagTone } from "../components/Tag";

const PIE_COLORS = ["#0f172a", "#2563eb", "#d97706", "#e11d48", "#94a3b8"];

function ownTone(s: string): TagTone {
  if (s === "CONFIRMED_OWNED") return "success";
  if (s === "SHADOW_CANDIDATE") return "warn";
  if (s === "LOOKALIKE") return "danger";
  if (s === "THIRD_PARTY") return "info";
  return "neutral";
}

function authTone(a: string): TagTone {
  const l = a.toLowerCase();
  if (l.includes("unauthenticated") || l.includes("public")) return "warn";
  if (l.includes("oauth") || l.includes("bearer") || l.includes("api-key")) return "success";
  return "neutral";
}

export function Phase1Dashboard({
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
  const [data, setData] = useState<Phase1Data | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [ownFilter, setOwnFilter] = useState("ALL");
  const [typeFilter, setTypeFilter] = useState("ALL");

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    api
      .getPhase1(scanId)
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

  const filtered = useMemo(() => {
    if (!data) return [];
    const q = search.trim().toLowerCase();
    return data.assets.filter((a) => {
      if (ownFilter !== "ALL" && a.ownership_status !== ownFilter) return false;
      if (typeFilter !== "ALL" && a.entity_type !== typeFilter) return false;
      if (q && !a.canonical_key.toLowerCase().includes(q) && !(a.apex_domain || "").toLowerCase().includes(q)) return false;
      return true;
    });
  }, [data, search, ownFilter, typeFilter]);

  if (loading) return <div className="py-12 text-xs text-slate-500">Loading Phase 1 inventory for {scanId}…</div>;
  if (error || !data) return <div className="rounded-lg border border-rose-200 bg-rose-50 p-4 text-xs text-rose-800">{error}</div>;

  const { kpis, charts, scan } = data;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-slate-200 pb-3.5">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Phase 01 · External Attack Surface &amp; Web/API Intelligence
          </div>
          <h1 className="mt-0.5 text-lg font-bold tracking-tight text-slate-900">
            Passive Discovery &amp; Asset Inventory — <span className="font-mono text-blue-700">{scan.target_label}</span>
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <Tag tone="success">{scan.policy_proof.total_audit_entries} Audit Rows · 0 Active Probes</Tag>
          <Tag tone="info">{kpis.total_evidence} Grounded Evidence Rows</Tag>
          <Tag tone="purple">{kpis.dedup_rate_pct}% Deduplicated ({kpis.raw_observations} → {kpis.total_assets})</Tag>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3.5 md:grid-cols-3 xl:grid-cols-6">
        <MetricCard label="Canonical Assets" value={kpis.total_assets} sub={`${kpis.bank_fqdns} FQDNs · ${kpis.dedup_rate_pct}% dedup`} />
        <MetricCard label="Confirmed Owned" value={kpis.confirmed_owned} sub="Verified ownership" tone="success" />
        <MetricCard label="Shadow Candidates" value={kpis.shadow_candidates} sub="Uncatalogued / migration" tone={kpis.shadow_candidates > 0 ? "warn" : "default"} />
        <MetricCard label="Corroboration" value={`${Math.round(kpis.corroboration_ratio * 100)}%`} sub={`${kpis.bank_corroborated_count}/${kpis.bank_fqdns} FQDNs >= 2 sources`} tone="info" />
        <MetricCard label="Web & API Routes" value={kpis.apis_count} sub="REST / SOAP / GraphQL / Docs" />
        <MetricCard label="Visual pHashes" value={kpis.visual_fingerprints_count} sub="Real URLScan DCT pHash" />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">Ownership Classification</div>
          <div className="text-[11px] text-slate-500">Asset distribution by belief ownership label</div>
          <div className="mt-2 h-52">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={charts.ownership} dataKey="value" nameKey="name" innerRadius={46} outerRadius={74} paddingAngle={2}>
                  {charts.ownership.map((_, i) => <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />)}
                </Pie>
                <Tooltip contentStyle={{ fontSize: 12, borderRadius: 6, borderColor: "#cbd5e1" }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-slate-600">
            {charts.ownership.map((item, i) => (
              <span key={item.name} className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full" style={{ backgroundColor: PIE_COLORS[i % PIE_COLORS.length] }} />
                {item.name} <strong className="font-mono text-slate-900">{item.value}</strong>
              </span>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">Apex Domain Yield</div>
          <div className="text-[11px] text-slate-500">Discovered FQDNs grouped by apex domain</div>
          <div className="mt-3 h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts.dual_apex} margin={{ top: 6, right: 12, left: -12, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ fontSize: 12, borderRadius: 6, borderColor: "#cbd5e1" }} />
                <Bar dataKey="value" name="FQDNs" fill="#0f172a" radius={[3, 3, 0, 0]} maxBarSize={56} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">Passive Telemetry Sources</div>
          <div className="text-[11px] text-slate-500">Independent evidence groups backing this scan</div>
          <div className="mt-3 h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts.evidence_groups} layout="vertical" margin={{ top: 4, right: 16, left: 16, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                <YAxis type="category" dataKey="name" stroke="#334155" fontSize={11} width={96} />
                <Tooltip contentStyle={{ fontSize: 12, borderRadius: 6, borderColor: "#cbd5e1" }} />
                <Bar dataKey="value" name="Evidence Rows" fill="#2563eb" radius={[0, 3, 3, 0]} maxBarSize={18} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Workstream B: Structured Web & API Intelligence Table */}
      <div className="rounded-lg border border-slate-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3">
          <div>
            <div className="text-xs font-semibold text-slate-900">
              Web &amp; API Intelligence Register — REST / SOAP / GraphQL / Docs ({data.apis.length})
            </div>
            <div className="text-[11px] text-slate-500">
              Passively discovered via Wayback CDX &amp; URLScan XHR telemetry with API version &amp; authentication indicators
            </div>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-4 py-2">Route</th>
                <th className="px-3 py-2">Asset</th>
                <th className="px-3 py-2">Style</th>
                <th className="px-3 py-2">Version</th>
                <th className="px-3 py-2">Auth Indicator</th>
                <th className="px-3 py-2">Source</th>
                <th className="px-4 py-2">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {data.apis.length === 0 ? (
                <tr><td colSpan={7} className="px-4 py-5 text-center text-slate-400">No passive API routes captured in this scan.</td></tr>
              ) : (
                data.apis.map((ep) => (
                  <tr key={ep.id} className="hover:bg-slate-50">
                    <td className="max-w-xs truncate px-4 py-2 font-mono font-medium text-slate-900" title={ep.route}>
                      {ep.route} {ep.is_docs ? <Tag tone="purple">DOCS</Tag> : null}
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-600">{ep.asset_key}</td>
                    <td className="px-3 py-2"><Tag tone="info">{ep.api_style.toUpperCase()}</Tag></td>
                    <td className="px-3 py-2 font-mono text-slate-700">{ep.api_version}</td>
                    <td className="px-3 py-2"><Tag tone={authTone(ep.auth_indicator)}>{ep.auth_indicator}</Tag></td>
                    <td className="px-3 py-2 font-mono text-slate-500">{ep.discovery_source}</td>
                    <td className="px-4 py-2"><EvidenceRefs ids={ep.evidence_ids} onSelect={onSelectEvidence} max={1} /></td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Asset Inventory Table */}
      <div className="rounded-lg border border-slate-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
          <div>
            <div className="text-xs font-semibold text-slate-900">Asset Inventory ({filtered.length} of {data.assets.length})</div>
            <div className="text-[11px] text-slate-500">Click any evidence ID to inspect raw immutable SHA-256 JSON</div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search hostname or IP…"
                className="rounded-md border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
              />
            </div>
            <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700">
              <option value="ALL">All Types</option>
              <option value="fqdn">FQDNs</option>
              <option value="ip">IPs</option>
              <option value="cert">Certs</option>
              <option value="vendor">Vendors</option>
            </select>
            <select value={ownFilter} onChange={(e) => setOwnFilter(e.target.value)} className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700">
              <option value="ALL">All Ownership</option>
              <option value="CONFIRMED_OWNED">CONFIRMED_OWNED</option>
              <option value="SHADOW_CANDIDATE">SHADOW_CANDIDATE</option>
              <option value="THIRD_PARTY">THIRD_PARTY</option>
              <option value="LOOKALIKE">LOOKALIKE</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Asset Key</th>
                <th className="px-3 py-2.5">Type</th>
                <th className="px-3 py-2.5">Ownership</th>
                <th className="px-3 py-2.5">Env</th>
                <th className="px-3 py-2.5">Source Groups</th>
                <th className="px-4 py-2.5">Evidence Proof</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filtered.slice(0, 80).map((a) => (
                <tr key={a.asset_id} className="hover:bg-slate-50">
                  <td className="px-4 py-2 font-mono font-medium text-slate-900">
                    {a.canonical_key}
                    {a.apex_domain ? <span className="ml-2 text-[10px] text-slate-400">{a.apex_domain}</span> : null}
                  </td>
                  <td className="px-3 py-2"><Tag>{a.entity_type}</Tag></td>
                  <td className="px-3 py-2"><Tag tone={ownTone(a.ownership_status)}>{a.ownership_status}</Tag></td>
                  <td className="px-3 py-2 font-mono text-slate-600">{a.environment}</td>
                  <td className="px-3 py-2">
                    <div className="flex flex-wrap gap-1">
                      {a.source_groups.length > 0 ? a.source_groups.map((g) => <Tag key={g} tone={a.corroborated ? "info" : "neutral"}>{g}</Tag>) : <span className="text-slate-400">alias</span>}
                    </div>
                  </td>
                  <td className="px-4 py-2"><EvidenceRefs ids={a.evidence_ids} onSelect={onSelectEvidence} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Visual Fingerprints & Policy Audit */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">URLScan Visual Fingerprints ({data.visual_fingerprints.length})</div>
          <div className="mt-3 max-h-56 space-y-2.5 overflow-y-auto">
            {data.visual_fingerprints.length === 0 ? (
              <div className="text-xs text-slate-400">No archived URLScan visual fingerprints in this scan.</div>
            ) : (
              data.visual_fingerprints.map((vf) => (
                <div key={vf.id} className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-slate-900">{vf.asset_key}</span>
                    {vf.similarity_score !== null ? <Tag tone="success">{Math.round(vf.similarity_score * 100)}%</Tag> : null}
                  </div>
                  {vf.page_title ? <div className="mt-1 truncate text-slate-600">{vf.page_title}</div> : null}
                  <div className="mt-1.5 font-mono text-[10px] text-slate-500">
                    pHash: <span className="text-slate-800">{vf.phash || "—"}</span> · dHash: <span className="text-slate-800">{vf.dhash || "—"}</span>
                  </div>
                  <div className="mt-1.5"><EvidenceRefs ids={vf.evidence_ids} onSelect={onSelectEvidence} max={1} /></div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">Asset Aliases ({data.aliases.length}) &amp; Policy Audit Proof</div>
          <div className="mt-3 max-h-36 overflow-y-auto rounded border border-slate-200">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-slate-50 text-[10px] uppercase text-slate-500">
                <tr>
                  <th className="px-2.5 py-1.5">Source</th>
                  <th className="px-2 py-1.5">Relation</th>
                  <th className="px-2.5 py-1.5">Target</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {data.aliases.slice(0, 20).map((al, i) => (
                  <tr key={i}>
                    <td className="px-2.5 py-1 font-mono text-[11px] text-slate-800">{al.src_key}</td>
                    <td className="px-2 py-1"><Tag>{al.relation_type}</Tag></td>
                    <td className="px-2.5 py-1 font-mono text-[11px] text-blue-700">{al.dst_key}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="mt-3 flex flex-wrap gap-1.5">
            {data.policy_audit_breakdown.map((row, i) => (
              <Tag key={i} tone={row.decision === "BLOCKED_BY_POLICY" ? "danger" : "success"}>
                P{row.phase} · {row.action_type} · {row.decision}: {row.count}
              </Tag>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
