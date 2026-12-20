import { useEffect, useState } from "react";
import { X } from "lucide-react";
import { api } from "../api";
import type { EvidenceDetail } from "../types";
import { Tag } from "./Tag";

export function EvidenceDrawer({ evidenceId, onClose }: { evidenceId: string | null; onClose: () => void }) {
  const [detail, setDetail] = useState<EvidenceDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!evidenceId) {
      setDetail(null);
      return;
    }
    let active = true;
    setLoading(true);
    setError(null);
    api
      .getEvidence(evidenceId)
      .then((d) => active && setDetail(d))
      .catch((e) => active && setError(e instanceof Error ? e.message : String(e)))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, [evidenceId]);

  if (!evidenceId) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-900/35">
      <div className="flex h-full w-full max-w-xl flex-col border-l border-slate-200 bg-white shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
          <div>
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">SQLite Evidence Record</div>
            <div className="font-mono text-sm font-semibold text-slate-900">{evidenceId}</div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-5 text-xs">
          {loading ? (
            <div className="text-slate-500">Querying immutable evidence store…</div>
          ) : error ? (
            <div className="rounded border border-rose-200 bg-rose-50 p-3 text-rose-800">{error}</div>
          ) : detail ? (
            <>
              <div className="grid grid-cols-2 gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3.5">
                <div>
                  <div className="text-[10px] font-semibold uppercase text-slate-500">Collector</div>
                  <div className="mt-0.5 font-mono font-semibold text-slate-900">{detail.source_name}</div>
                </div>
                <div>
                  <div className="text-[10px] font-semibold uppercase text-slate-500">Evidence Group</div>
                  <div className="mt-0.5"><Tag tone="info">{detail.source_group}</Tag></div>
                </div>
                <div>
                  <div className="text-[10px] font-semibold uppercase text-slate-500">Asset Key</div>
                  <div className="mt-0.5 font-mono text-slate-800">{detail.asset_key || detail.asset_id || "—"}</div>
                </div>
                <div>
                  <div className="text-[10px] font-semibold uppercase text-slate-500">Scan ID</div>
                  <div className="mt-0.5 font-mono text-slate-800">{detail.scan_id}</div>
                </div>
              </div>

              <div className="space-y-1.5 rounded-lg border border-slate-200 bg-white p-3.5">
                <div><span className="font-medium text-slate-500">Observed:</span> <span className="font-mono text-slate-800">{detail.source_observed_at || "N/A"}</span></div>
                <div><span className="font-medium text-slate-500">Collected:</span> <span className="font-mono text-slate-800">{detail.collected_at}</span></div>
                <div className="break-all"><span className="font-medium text-slate-500">Payload SHA-256:</span> <span className="font-mono text-slate-700">{detail.raw_payload_sha256}</span></div>
                {detail.source_url ? (
                  <div className="truncate"><span className="font-medium text-slate-500">Source URL:</span> <span className="font-mono text-blue-700">{detail.source_url}</span></div>
                ) : null}
              </div>

              <div>
                <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">Raw Grounded Excerpt</div>
                <pre className="max-h-96 overflow-auto rounded-lg border border-slate-200 bg-slate-900 p-3.5 font-mono text-[11px] text-slate-100">
                  {JSON.stringify(detail.excerpt, null, 2)}
                </pre>
              </div>
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}
