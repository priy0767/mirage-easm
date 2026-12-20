import { useEffect, useState } from "react";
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
import { Download, Play } from "lucide-react";
import { api } from "../api";
import type { Phase6Data, ScanMeta } from "../types";
import { MetricCard } from "../components/MetricCard";
import { Tag } from "../components/Tag";

export function Phase6Dashboard({
  scanId,
  refreshKey,
  onScanMeta,
}: {
  scanId: string;
  refreshKey: number;
  onScanMeta: (m: ScanMeta) => void;
}) {
  const [data, setData] = useState<Phase6Data | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [benchMsg, setBenchMsg] = useState<string | null>(null);
  const [runningBench, setRunningBench] = useState(false);
  const [localReload, setLocalReload] = useState(0);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    api
      .getPhase6(scanId)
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

  async function handleRunBenchmarks() {
    setRunningBench(true);
    setBenchMsg(null);
    try {
      await api.runPhase6Benchmarks();
      setLocalReload((n) => n + 1);
    } catch (e) {
      setBenchMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setRunningBench(false);
    }
  }

  if (loading) return <div className="py-12 text-xs text-slate-500">Running Phase 6 grounding &amp; benchmark audit…</div>;
  if (error || !data) return <div className="rounded-lg border border-rose-200 bg-rose-50 p-4 text-xs text-rose-800">{error}</div>;

  const { kpis, charts, grounding, eval_runs, replay_status, scan } = data;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-slate-200 pb-3.5">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Phase 06 · Validation, Calibration, RBAC Governance &amp; Auditability
          </div>
          <h1 className="mt-0.5 text-lg font-bold tracking-tight text-slate-900">
            Ground-Truth Benchmarks &amp; Evidence Grounding — <span className="font-mono text-blue-700">{scan.target_label}</span>
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Tag tone="success">Scope Auths Audited: {kpis.scope_authorizations_logged}</Tag>
          <Tag tone="info">RBAC 403s Logged: {kpis.rbac_denials_logged}</Tag>
          <a href={`/api/v1/scans/${encodeURIComponent(scanId)}/replay-bundle`} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50">
            <Download className="h-3.5 w-3.5" /> Offline Replay Bundle
          </a>
          <button type="button" onClick={handleRunBenchmarks} disabled={runningBench} className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50">
            <Play className="h-3 w-3 fill-current" />
            {runningBench ? "Running Benchmarks…" : "Re-Run Track A Benchmarks"}
          </button>
        </div>
      </div>

      {benchMsg ? (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-900">{benchMsg}</div>
      ) : null}

      <div className="grid grid-cols-2 gap-3.5 md:grid-cols-3 xl:grid-cols-6">
        <MetricCard label="Evidence Grounding" value={`${kpis.grounding_rate}%`} sub={`${kpis.grounding_valid}/${kpis.grounding_total} SQLite FK valid`} tone={kpis.grounding_passed ? "success" : "danger"} />
        <MetricCard label="Brier Calibration" value={kpis.brier_score !== null ? kpis.brier_score.toFixed(4) : "N/A"} sub="Target <= 0.12 (sklearn)" tone="success" />
        <MetricCard label="Surface Coverage" value={`${kpis.coverage_pct}%`} sub="Multi-source >= 2 groups" tone={kpis.coverage_pct >= 80 ? "success" : "warn"} />
        <MetricCard label="Capture Age (p50)" value={`${kpis.capture_p50_hrs}h`} sub="SLA <= 168h (7 days)" tone={kpis.capture_p50_hrs <= 168 ? "success" : "warn"} />
        <MetricCard label="Triage Speedup" value={kpis.mttt_reduction_pct !== null ? `-${kpis.mttt_reduction_pct}%` : "N/A"} sub="Rubric simulation vs raw" tone="info" />
        <MetricCard label="Analyst SUS" value={kpis.sus_score !== null ? `${kpis.sus_score}/100` : "N/A"} sub="Structured rubric sim" tone="success" />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">False-Positive Rate: Naive Scanner vs. Mirage Belief Engine (%)</div>
          <div className="text-[11px] text-slate-500">Lower is better — demonstrates distro-backport &amp; &ldquo;AU&rdquo; dark-web FP elimination on Track A corpus</div>
          <div className="mt-3 h-56">
            {charts.fp_comparison.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-400">Click &ldquo;Re-Run Track A Benchmarks&rdquo; to populate.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.fp_comparison} margin={{ top: 8, right: 16, left: -12, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="category" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} domain={[0, 100]} unit="%" />
                  <Tooltip contentStyle={{ fontSize: 12, borderRadius: 6 }} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Bar dataKey="naive_fpr" name="Naive Matcher FPR (%)" fill="#e11d48" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="mirage_fpr" name="Mirage Belief Engine FPR (%)" fill="#059669" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">Module Precision &amp; Recall Across Ground-Truth Corpus (%)</div>
          <div className="text-[11px] text-slate-500">Controlled Track A corpus (zero active packets sent to real bank)</div>
          <div className="mt-3 h-56">
            {charts.module_precision_recall.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-400">No benchmark run recorded yet.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.module_precision_recall} margin={{ top: 8, right: 16, left: -12, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="module" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} domain={[0, 100]} unit="%" />
                  <Tooltip contentStyle={{ fontSize: 12, borderRadius: 6 }} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Bar dataKey="precision" name="Precision (%)" fill="#0f172a" radius={[2, 2, 0, 0]} />
                  <Bar dataKey="recall" name="Recall (%)" fill="#2563eb" radius={[2, 2, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white">
          <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
            <div className="text-xs font-semibold text-slate-900">Live SQLite Evidence Grounding Audit ({scanId})</div>
            <Tag tone={grounding.passed_100pct_grounding ? "success" : "danger"}>
              {grounding.passed_100pct_grounding ? "100% GROUNDED" : `${grounding.violation_count} VIOLATIONS`}
            </Tag>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[10px] uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-2">SQLite Table</th>
                  <th className="px-3 py-2">Rows</th>
                  <th className="px-3 py-2">Citations Valid</th>
                  <th className="px-4 py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {charts.grounding_by_table.map((row) => (
                  <tr key={row.table}>
                    <td className="px-4 py-2 font-mono text-slate-800">{row.table}</td>
                    <td className="px-3 py-2 font-mono">{row.rows}</td>
                    <td className="px-3 py-2 font-mono">{row.valid} / {row.citations}</td>
                    <td className="px-4 py-2"><Tag tone={row.valid === row.citations ? "success" : "danger"}>{row.valid === row.citations ? "PASS" : "FAIL"}</Tag></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="border-t border-slate-200 bg-slate-50 px-4 py-2.5 text-[11px] text-slate-600">
            LLM JSON Outputs Checked: <strong className="font-mono text-slate-900">{grounding.llm_json_schema_valid}/{grounding.llm_json_outputs_checked}</strong> · Fabricated CVEs Detected: <strong className="font-mono text-emerald-700">{grounding.fabricated_cves_detected.length}</strong>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white">
          <div className="border-b border-slate-200 px-4 py-3 text-xs font-semibold text-slate-900">Persisted Evaluation Runs (`eval_runs`)</div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[10px] uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-2">Mode</th>
                  <th className="px-3 py-2">Dataset</th>
                  <th className="px-3 py-2">Time</th>
                  <th className="px-4 py-2">Peak RAM</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {eval_runs.map((r) => (
                  <tr key={r.id}>
                    <td className="px-4 py-2"><Tag tone="info">{r.eval_mode}</Tag></td>
                    <td className="px-3 py-2 font-mono text-slate-700">{r.dataset_version}</td>
                    <td className="px-3 py-2 font-mono text-slate-600">{r.wall_clock_sec}s</td>
                    <td className="px-4 py-2 font-mono text-slate-600">{r.peak_ram_mb} MB</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {replay_status.runbook_markdown ? (
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-semibold text-slate-900">Pre-Populated 5-Minute Live Judge Demo Runbook</div>
          <pre className="mt-2.5 max-h-72 overflow-auto whitespace-pre-wrap rounded border border-slate-200 bg-slate-50 p-3.5 font-mono text-[11px] text-slate-800">
            {replay_status.runbook_markdown}
          </pre>
        </div>
      ) : null}
    </div>
  );
}
