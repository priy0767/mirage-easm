import { useEffect, useMemo, useState } from "react";
import ReactFlow, {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  type Edge,
  type Node,
  type NodeProps,
} from "reactflow";
import "reactflow/dist/style.css";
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
import type { Phase3Data, Phase3GraphNode, ScanMeta } from "../types";
import { MetricCard } from "../components/MetricCard";
import { EvidenceRefs, Tag, type TagTone } from "../components/Tag";

const NODE_STYLE: Record<string, { border: string; accent: string; bg: string }> = {
  BankingJourney: { border: "border-emerald-600", accent: "text-emerald-700", bg: "bg-emerald-50" },
  BankAsset: { border: "border-slate-900", accent: "text-slate-800", bg: "bg-white" },
  ThirdPartyVendor: { border: "border-blue-600", accent: "text-blue-700", bg: "bg-blue-50/70" },
  FourthPartyProvider: { border: "border-violet-600", accent: "text-violet-700", bg: "bg-violet-50/70" },
  ExternalScript: { border: "border-amber-600", accent: "text-amber-700", bg: "bg-amber-50" },
  Vulnerability: { border: "border-rose-600", accent: "text-rose-700", bg: "bg-rose-50" },
};

function critTone(c: string): TagTone {
  if (c === "CRITICAL") return "danger";
  if (c === "HIGH") return "warn";
  return "info";
}

function licTone(r: string): TagTone {
  if (r === "HIGH_COPYLEFT") return "danger";
  if (r === "MEDIUM") return "warn";
  if (r === "LOW") return "success";
  return "neutral";
}

function SupplyChainNode({ data }: NodeProps<Phase3GraphNode["data"]>) {
  const st = NODE_STYLE[data.nodeType] || NODE_STYLE.ThirdPartyVendor;
  return (
    <div className={`min-w-[200px] max-w-[235px] rounded-md border-l-4 border border-slate-300 px-3 py-2 shadow-sm ${st.bg} ${st.border}`}>
      <Handle type="target" position={Position.Left} className="!h-2 !w-2 !bg-slate-500" />
      <div className="flex items-center justify-between gap-2">
        <span className={`text-[9px] font-bold uppercase tracking-wider ${st.accent}`}>{data.nodeType}</span>
        {data.chokepoint ? (
          <span className="rounded bg-rose-100 px-1 py-0.5 font-mono text-[9px] font-semibold text-rose-800">
            Δ {(data.chokepoint.leverage_delta * 100).toFixed(1)}%
          </span>
        ) : null}
      </div>
      <div className="mt-0.5 truncate font-mono text-xs font-semibold text-slate-900" title={data.label}>
        {data.label}
      </div>
      {data.journeyWeight > 0 ? <div className="text-[10px] text-slate-500">Weight {data.journeyWeight.toFixed(2)}</div> : null}
      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !bg-slate-500" />
    </div>
  );
}

const nodeTypes = { mirageNode: SupplyChainNode };

export function Phase3Dashboard({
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
  const [data, setData] = useState<Phase3Data | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<Phase3GraphNode | null>(null);
  const [vendorMsg, setVendorMsg] = useState<{ tone: "ok" | "err"; text: string } | null>(null);
  const [localReload, setLocalReload] = useState(0);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    api
      .getPhase3(scanId)
      .then((res) => {
        if (!active) return;
        setData(res);
        setSelectedNode(res.graph.nodes[0] || null);
        onScanMeta(res.scan);
      })
      .catch((e) => active && setError(e instanceof Error ? e.message : String(e)))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, [scanId, refreshKey, localReload, onScanMeta]);

  async function handleVendorStatusChange(vendorId: string, vendorDomain: string, nextStatus: string) {
    setVendorMsg(null);
    try {
      await api.updateVendorStatus(scanId, vendorId, nextStatus);
      setVendorMsg({ tone: "ok", text: `Updated ${vendorDomain} remediation status to '${nextStatus}' (audited in policy_audit_log).` });
      setLocalReload((n) => n + 1);
    } catch (e) {
      setVendorMsg({ tone: "err", text: e instanceof Error ? e.message : String(e) });
    }
  }

  const rfNodes: Node[] = useMemo(
    () => (data ? data.graph.nodes.map((n) => ({ id: n.id, type: "mirageNode", position: n.position, data: n.data })) : []),
    [data]
  );

  const rfEdges: Edge[] = useMemo(
    () =>
      data
        ? data.graph.edges.map((e) => ({
            id: e.id,
            source: e.source,
            target: e.target,
            label: e.label,
            animated: e.animated,
            style: { stroke: e.animated ? "#e11d48" : "#64748b", strokeWidth: 1.75 },
            labelStyle: { fill: "#334155", fontSize: 10, fontWeight: 600 },
            labelBgStyle: { fill: "#ffffff", fillOpacity: 0.92 },
          }))
        : [],
    [data]
  );

  if (loading) return <div className="py-12 text-xs text-slate-500">Loading Phase 3 supply-chain, OSS &amp; vendor scorecard…</div>;
  if (error || !data) return <div className="rounded-lg border border-rose-200 bg-rose-50 p-4 text-xs text-rose-800">{error}</div>;

  const { kpis, charts, scan } = data;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-slate-200 pb-3.5">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Phase 03 · Supply Chain, Open-Source (OSV/deps.dev) &amp; Vendor Security Intelligence
          </div>
          <h1 className="mt-0.5 text-lg font-bold tracking-tight text-slate-900">
            Vendor Scorecard, OSS Risk &amp; Chokepoint Graph — <span className="font-mono text-blue-700">{scan.target_label}</span>
          </h1>
        </div>
        <div className="flex flex-wrap gap-2">
          <Tag tone="info">{kpis.total_vendors} Vendors</Tag>
          <Tag tone={kpis.oss_malicious_count > 0 ? "danger" : "success"}>{kpis.oss_packages_count} OSS Libs · {kpis.oss_malicious_count} MAL-*</Tag>
          <Tag tone="danger">{kpis.chokepoints_count} Chokepoints</Tag>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3.5 md:grid-cols-3 xl:grid-cols-6">
        <MetricCard label="Vendors (T3 / T4)" value={`${kpis.tier3_vendors} / ${kpis.tier4_providers}`} sub={`${kpis.high_risk_vendors} high-risk scorecards`} />
        <MetricCard label="OSS Dependencies" value={kpis.oss_packages_count} sub={`${kpis.oss_high_license_risk} copyleft licenses`} tone={kpis.oss_high_license_risk > 0 ? "warn" : "info"} />
        <MetricCard label="Malicious (MAL-*)" value={kpis.oss_malicious_count} sub="OpenSSF OSV.dev check" tone={kpis.oss_malicious_count > 0 ? "danger" : "success"} />
        <MetricCard label="Graph Topology" value={`${kpis.graph_nodes} / ${kpis.graph_edges}`} sub="Nodes / Directed edges" />
        <MetricCard label="Chokepoints" value={kpis.chokepoints_count} sub={`Max Δ ${(kpis.max_leverage_delta * 100).toFixed(1)}%`} tone={kpis.chokepoints_count > 0 ? "danger" : "default"} />
        <MetricCard label="External Scripts" value={kpis.scripts_count} sub="PCI DSS 6.4.3 / 11.6.1" tone={kpis.scripts_count > 0 ? "warn" : "default"} />
      </div>

      {/* Workstream E: Third-Party Vendor Security Scorecard (Interactive RBAC-Gated Remediation Tracking) */}
      <div className="rounded-lg border border-slate-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3">
          <div>
            <div className="text-xs font-semibold text-slate-900">
              Third-Party Vendor Security Scorecard ({data.vendor_scorecard.length} Unique Vendors)
            </div>
            <div className="text-[11px] text-slate-500">
              Correlates vendor business criticality, active IOCs, breach claims, infostealer exposure &amp; RBAC-audited remediation tracking
            </div>
          </div>
        </div>
        {vendorMsg ? (
          <div className={`border-b px-4 py-2 text-xs ${vendorMsg.tone === "ok" ? "border-emerald-200 bg-emerald-50 text-emerald-900" : "border-rose-200 bg-rose-50 text-rose-900"}`}>
            {vendorMsg.text}
          </div>
        ) : null}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase text-slate-500">
              <tr>
                <th className="px-4 py-2">Vendor / Tier</th>
                <th className="px-3 py-2">Criticality</th>
                <th className="px-3 py-2">Risk Score</th>
                <th className="px-3 py-2">IOCs / Breaches / Stealers</th>
                <th className="px-3 py-2">Remediation Tracking</th>
                <th className="px-4 py-2">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {data.vendor_scorecard.length === 0 ? (
                <tr><td colSpan={6} className="px-4 py-5 text-center text-slate-400">No third-party vendors recorded in this scan.</td></tr>
              ) : (
                data.vendor_scorecard.map((vs) => (
                  <tr key={vs.vendor_id} className="hover:bg-slate-50">
                    <td className="px-4 py-2">
                      <div className="font-mono font-semibold text-slate-900">{vs.vendor_domain}</div>
                      <div className="text-[11px] text-slate-500">{vs.vendor_name} · Tier {vs.tier} · {vs.category}</div>
                    </td>
                    <td className="px-3 py-2"><Tag tone={critTone(vs.business_criticality)}>{vs.business_criticality}</Tag></td>
                    <td className="px-3 py-2 font-mono font-semibold text-slate-900">
                      <span className={vs.risk_score >= 60 ? "text-rose-700" : vs.risk_score >= 40 ? "text-amber-700" : "text-slate-800"}>
                        {vs.risk_score.toFixed(1)}/100
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <div className="flex flex-wrap gap-1">
                        <Tag tone={vs.vendor_ioc_count > 0 ? "danger" : "neutral"}>IOCs {vs.vendor_ioc_count}</Tag>
                        <Tag tone={vs.vendor_breach_claims > 0 ? "warn" : "neutral"}>Claims {vs.vendor_breach_claims}</Tag>
                        <Tag tone={vs.vendor_stealer_exposure > 0 ? "info" : "neutral"}>Stealers {vs.vendor_stealer_exposure}</Tag>
                      </div>
                    </td>
                    <td className="px-3 py-2">
                      <select
                        value={vs.remediation_status}
                        onChange={(e) => handleVendorStatusChange(vs.vendor_id, vs.vendor_domain, e.target.value)}
                        className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] text-slate-800"
                      >
                        <option value="monitoring">monitoring</option>
                        <option value="review_required">review_required</option>
                        <option value="remediation_requested">remediation_requested</option>
                        <option value="mitigated">mitigated</option>
                      </select>
                    </td>
                    <td className="px-4 py-2"><EvidenceRefs ids={vs.evidence_ids} onSelect={onSelectEvidence} max={1} /></td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Workstream D: Open-Source Supply Chain, Malicious Packages (MAL-*) & License Risk */}
      <div className="rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-4 py-3">
          <div className="text-xs font-semibold text-slate-900">
            Open-Source Supply Chain, Malicious Packages (MAL-*) &amp; SPDX License Risk ({data.oss_dependencies.length})
          </div>
          <div className="text-[11px] text-slate-500">
            Queried passively via OSV.dev Batch API (CVEs + OpenSSF MAL-* advisories) &amp; Google deps.dev v3 (transitive tree &amp; SPDX licenses)
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase text-slate-500">
              <tr>
                <th className="px-4 py-2">Package / Ecosystem</th>
                <th className="px-3 py-2">Detected → Latest</th>
                <th className="px-3 py-2">Transitive Deps</th>
                <th className="px-3 py-2">SPDX License Risk</th>
                <th className="px-3 py-2">OSV Vulns / MAL-*</th>
                <th className="px-4 py-2">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {data.oss_dependencies.length === 0 ? (
                <tr><td colSpan={6} className="px-4 py-5 text-center text-slate-400">Run a live v5 scan to populate OSV.dev + deps.dev OSS library intelligence.</td></tr>
              ) : (
                data.oss_dependencies.map((d) => (
                  <tr key={d.id} className="hover:bg-slate-50">
                    <td className="px-4 py-2">
                      <div className="font-mono font-semibold text-slate-900">{d.package_name}</div>
                      <div className="text-[11px] text-slate-500">{d.ecosystem} · {d.detection_source}</div>
                    </td>
                    <td className="px-3 py-2 font-mono">
                      <span>{d.detected_version || "unversioned"}</span>
                      {d.latest_version ? <span className="text-slate-400"> → {d.latest_version}</span> : null}
                      <div className="mt-0.5 flex gap-1">
                        {d.is_outdated ? <Tag tone="warn">OUTDATED</Tag> : <Tag tone="success">CURRENT</Tag>}
                        {d.is_deprecated ? <Tag tone="danger">DEPRECATED</Tag> : null}
                      </div>
                    </td>
                    <td className="px-3 py-2">
                      <span className="font-mono font-semibold text-slate-900">{d.transitive_count}</span>
                      {d.transitive_sample.length > 0 ? (
                        <div className="max-w-[180px] truncate font-mono text-[10px] text-slate-500" title={d.transitive_sample.join(", ")}>
                          {d.transitive_sample.slice(0, 2).join(", ")}
                        </div>
                      ) : null}
                    </td>
                    <td className="px-3 py-2">
                      <Tag tone={licTone(d.license_risk)}>{d.spdx_license} ({d.license_risk})</Tag>
                    </td>
                    <td className="px-3 py-2">
                      <div className="flex flex-wrap gap-1">
                        {d.malicious_ids.length > 0 ? (
                          <Tag tone="danger">MALICIOUS: {d.malicious_ids.join(", ")}</Tag>
                        ) : (
                          <Tag tone="success">0 MAL-*</Tag>
                        )}
                        <Tag tone={d.osv_vuln_ids.length > 0 ? "warn" : "neutral"}>{d.osv_vuln_ids.length} Advisories</Tag>
                      </div>
                    </td>
                    <td className="px-4 py-2"><EvidenceRefs ids={d.evidence_ids} onSelect={onSelectEvidence} max={1} /></td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Interactive Supply-Chain Canvas */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4 lg:col-span-3">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-semibold text-slate-900">Dependency &amp; Blast-Radius Topology (React Flow + NetworkX)</div>
            <div className="flex flex-wrap gap-1.5">
              <Tag tone="success">Journey</Tag>
              <Tag tone="neutral">Asset</Tag>
              <Tag tone="info">Tier-3</Tag>
              <Tag tone="purple">Tier-4</Tag>
              <Tag tone="warn">Script</Tag>
              <Tag tone="danger">CVE</Tag>
            </div>
          </div>
          <div className="h-[400px] w-full overflow-hidden rounded-md border border-slate-200 bg-[#F8FAFC]">
            {rfNodes.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-400">No graph nodes persisted for this scan.</div>
            ) : (
              <ReactFlow
                nodes={rfNodes}
                edges={rfEdges}
                nodeTypes={nodeTypes}
                fitView
                onNodeClick={(_, node) => setSelectedNode(data.graph.nodes.find((n) => n.id === node.id) || null)}
              >
                <Background color="#cbd5e1" gap={18} />
                <Controls />
                <MiniMap
                  nodeColor={(n) => {
                    const t = (n.data as Phase3GraphNode["data"])?.nodeType;
                    if (t === "BankingJourney") return "#059669";
                    if (t === "Vulnerability") return "#e11d48";
                    if (t === "ExternalScript") return "#d97706";
                    if (t === "ThirdPartyVendor") return "#2563eb";
                    return "#334155";
                  }}
                />
              </ReactFlow>
            )}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 text-xs">
          <div className="font-semibold text-slate-900">Node Inspector</div>
          {selectedNode ? (
            <div className="mt-3 space-y-3">
              <div>
                <div className="text-[10px] font-semibold uppercase text-slate-500">Type</div>
                <div className="mt-0.5"><Tag tone="info">{selectedNode.data.nodeType}</Tag></div>
              </div>
              <div>
                <div className="text-[10px] font-semibold uppercase text-slate-500">Label</div>
                <div className="mt-0.5 break-all font-mono font-semibold text-slate-900">{selectedNode.data.label}</div>
              </div>
              {selectedNode.data.chokepoint ? (
                <div className="rounded border border-rose-200 bg-rose-50 p-2.5 text-rose-900">
                  <div className="font-semibold">Chokepoint Intervention</div>
                  <div className="mt-0.5 font-mono text-[11px]">{selectedNode.data.chokepoint.intervention_type}</div>
                  <div>Expected Loss Drop: <strong>{(selectedNode.data.chokepoint.leverage_delta * 100).toFixed(2)}%</strong></div>
                </div>
              ) : null}
              <div>
                <div className="text-[10px] font-semibold uppercase text-slate-500">Linked Edges</div>
                <div className="mt-1.5 space-y-1.5">
                  {data.graph.edges
                    .filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
                    .map((e) => (
                      <div key={e.id} className="rounded border border-slate-200 bg-slate-50 p-2">
                        <div className="font-mono text-[11px] text-slate-800">{e.label}</div>
                        <div className="mt-1"><EvidenceRefs ids={e.data.evidenceIds} onSelect={onSelectEvidence} /></div>
                      </div>
                    ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="mt-3 text-slate-400">Select a node on the canvas.</div>
          )}
        </div>
      </div>

      {/* Chokepoint Chart & Vendor Categories */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">NetworkX Chokepoint Leverage (Expected Loss %)</div>
          <div className="mt-3 h-52">
            {charts.chokepoint_leverage.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-400">No chokepoint deltas recorded.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.chokepoint_leverage} margin={{ top: 6, right: 12, left: -12, bottom: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="name" stroke="#64748b" fontSize={10} />
                  <YAxis stroke="#64748b" fontSize={11} unit="%" />
                  <Tooltip contentStyle={{ fontSize: 12, borderRadius: 6 }} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Bar dataKey="baseline_loss" name="Baseline Loss (%)" fill="#e11d48" radius={[2, 2, 0, 0]} />
                  <Bar dataKey="mitigated_loss" name="Post-Mitigation (%)" fill="#059669" radius={[2, 2, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">External JS Supply Chain — PCI DSS 6.4.3 ({data.scripts.length})</div>
          <div className="mt-3 max-h-52 overflow-y-auto">
            {data.scripts.length === 0 ? (
              <div className="py-12 text-center text-xs text-slate-400">No external scripts captured.</div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-slate-50 text-[10px] uppercase text-slate-500">
                  <tr>
                    <th className="px-2 py-1.5">Script</th>
                    <th className="px-2 py-1.5">SRI / CSP</th>
                    <th className="px-2 py-1.5">Verdict</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {data.scripts.map((sc) => (
                    <tr key={sc.id}>
                      <td className="max-w-[200px] truncate px-2 py-1.5 font-mono text-[11px]" title={sc.script_url}>{sc.script_url}</td>
                      <td className="px-2 py-1.5">
                        <Tag tone={sc.has_sri ? "success" : "danger"}>{sc.has_sri ? "SRI" : "NO SRI"}</Tag>{" "}
                        <Tag tone={sc.csp_covered ? "success" : "warn"}>{sc.csp_covered ? "CSP" : "NO CSP"}</Tag>
                      </td>
                      <td className="px-2 py-1.5"><Tag tone={sc.h_script_verdict === "ESCALATE" ? "danger" : "warn"}>{sc.h_script_verdict}</Tag></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>

      {data.brief_markdown ? (
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">Phase 3 Grounded Executive Brief</div>
          <pre className="mt-2.5 max-h-60 overflow-auto whitespace-pre-wrap rounded border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-800">
            {data.brief_markdown}
          </pre>
        </div>
      ) : null}
    </div>
  );
}
