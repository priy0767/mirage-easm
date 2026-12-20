import { useState } from "react";
import { Bot, Cpu, Database, Send, X } from "lucide-react";
import { api } from "../api";
import type { ChatResponse } from "../types";
import { EvidenceRefs, Tag } from "./Tag";

interface ChatTurn {
  role: "user" | "assistant";
  content: string;
  meta?: ChatResponse;
}

const SUGGESTIONS = [
  "Summarize the attack surface and shadow candidate domains in this scan.",
  "Which CVEs are in CISA KEV or have the highest EPSS and belief score?",
  "What are our top supply-chain chokepoints and Tier-3/Tier-4 vendors?",
  "Show active threat IOCs, AbuseIPDB/OTX findings, and dark-web claims.",
  "What are the top SSVC Act priorities and open owner questions?",
  "Prove our 100% SQLite evidence grounding and zero-active-packet audit.",
];

export function ChatbotPanel({
  scanId,
  onSelectEvidence,
  compact = false,
  onClose,
}: {
  scanId: string;
  onSelectEvidence: (id: string) => void;
  compact?: boolean;
  onClose?: () => void;
}) {
  const [turns, setTurns] = useState<ChatTurn[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function ask(questionText: string) {
    const q = questionText.trim();
    if (!q || busy) return;
    setError(null);
    const nextTurns: ChatTurn[] = [...turns, { role: "user", content: q }];
    setTurns(nextTurns);
    setInput("");
    setBusy(true);
    try {
      const res = await api.askChat({
        scan_id: scanId,
        question: q,
        history: turns.slice(-6).map((t) => ({ role: t.role, content: t.content })),
      });
      setTurns([...nextTurns, { role: "assistant", content: res.answer, meta: res }]);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className={`flex flex-col bg-white ${compact ? "h-full" : "h-[calc(100vh-10rem)] rounded-lg border border-slate-200"}`}>
      {/* Header */}
      <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-7 w-7 items-center justify-center rounded bg-slate-900 text-white">
            <Bot className="h-4 w-4" />
          </div>
          <div>
            <div className="text-xs font-semibold text-slate-900">Mirage Grounded AI Analyst</div>
            <div className="text-[11px] text-slate-500">
              SecureBERT 2.0 NER · SQLite Tools · Qwen3-4B · Scoped to <span className="font-mono text-blue-700">{scanId}</span>
            </div>
          </div>
        </div>
        {onClose ? (
          <button type="button" onClick={onClose} className="rounded p-1 text-slate-500 hover:bg-slate-100 hover:text-slate-900">
            <X className="h-4 w-4" />
          </button>
        ) : null}
      </div>

      {/* Message Stream */}
      <div className="flex-1 space-y-4 overflow-y-auto bg-[#F8FAFC] p-4">
        {turns.length === 0 ? (
          <div className="space-y-3">
            <div className="rounded-lg border border-slate-200 bg-white p-3.5 text-xs text-slate-700">
              <div className="font-semibold text-slate-900">Ask anything about assets, CVEs, supply chain, CTI, or SSVC priorities</div>
              <p className="mt-1 text-slate-500">
                Every query runs <strong>SecureBERT 2.0 ONNX</strong> to extract cyber entities, invokes read-only <strong>SQLite tools</strong> on{" "}
                <span className="font-mono">{scanId}</span>, and uses local <strong>Qwen3-4B</strong> to answer with clickable{" "}
                <span className="font-mono">[ev_...]</span> evidence citations.
              </p>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {SUGGESTIONS.map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => ask(s)}
                  className="rounded-md border border-slate-200 bg-white px-3 py-2 text-left text-xs text-slate-700 transition hover:border-blue-300 hover:bg-blue-50/40"
                >
                  {s}
                </button>
              ))}
            </div>
          </div>
        ) : (
          turns.map((turn, idx) => (
            <div key={idx} className={`flex flex-col ${turn.role === "user" ? "items-end" : "items-start"}`}>
              <div
                className={`max-w-[92%] rounded-lg px-3.5 py-2.5 text-xs leading-relaxed ${
                  turn.role === "user"
                    ? "bg-slate-900 text-white"
                    : "border border-slate-200 bg-white text-slate-800 shadow-[0_1px_2px_rgba(15,23,42,0.04)]"
                }`}
              >
                <div className="whitespace-pre-wrap">{turn.content}</div>

                {/* Auditable AI + SQLite Tool Execution Trace */}
                {turn.meta ? (
                  <div className="mt-3 space-y-2 border-t border-slate-200 pt-2.5 text-[11px]">
                    {/* Models Used */}
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="inline-flex items-center gap-1 font-semibold text-slate-600">
                        <Cpu className="h-3 w-3" /> Models:
                      </span>
                      <Tag tone="purple">
                        SecureBERT: {turn.meta.models_used.securebert_ner} ({turn.meta.models_used.securebert_ms}ms)
                      </Tag>
                      <Tag tone={turn.meta.models_used.llm_live ? "success" : "warn"}>
                        LLM: {turn.meta.models_used.llm} ({turn.meta.models_used.llm_ms}ms
                        {turn.meta.models_used.llm_tps ? ` · ${turn.meta.models_used.llm_tps} tok/s` : ""})
                      </Tag>
                    </div>

                    {/* Extracted Entities */}
                    {turn.meta.entities_extracted.length > 0 ? (
                      <div className="flex flex-wrap items-center gap-1">
                        <span className="font-semibold text-slate-500">SecureBERT Entities:</span>
                        {turn.meta.entities_extracted.slice(0, 6).map((ent, i) => (
                          <Tag key={i} tone="neutral">
                            <span className="font-mono">{ent.text}</span>
                            <span className="opacity-60">:{ent.label}</span>
                          </Tag>
                        ))}
                      </div>
                    ) : null}

                    {/* SQLite Tool Calls */}
                    <div className="flex flex-wrap items-center gap-1">
                      <span className="inline-flex items-center gap-1 font-semibold text-slate-600">
                        <Database className="h-3 w-3" /> Tools Called:
                      </span>
                      {turn.meta.tool_calls.map((tc, i) => (
                        <Tag key={i} tone="info">
                          <span className="font-mono">
                            {tc.tool} ({tc.rows_returned} rows · {tc.latency_ms}ms)
                          </span>
                        </Tag>
                      ))}
                    </div>

                    {/* Grounded Clickable SQLite Evidence */}
                    {turn.meta.cited_evidence_ids.length > 0 ? (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-slate-500">Verified Proof:</span>
                        <EvidenceRefs ids={turn.meta.cited_evidence_ids} onSelect={onSelectEvidence} max={5} />
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </div>
            </div>
          ))
        )}

        {busy ? (
          <div className="inline-flex items-center gap-2 rounded-md border border-blue-200 bg-blue-50 px-3 py-2 text-xs text-blue-800">
            <span className="h-2 w-2 rounded-full bg-blue-600 animate-pulse" />
            Running SecureBERT 2.0 NER → querying SQLite telemetry → synthesizing with Qwen3-4B…
          </div>
        ) : null}

        {error ? (
          <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">{error}</div>
        ) : null}
      </div>

      {/* Input Bar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          ask(input);
        }}
        className="flex items-center gap-2 border-t border-slate-200 bg-white p-3"
      >
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder={`Ask about ${scanId} (assets, CVEs, KEV, vendors, chokepoints, CTI)…`}
          className="flex-1 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
        />
        <button
          type="submit"
          disabled={busy || !input.trim()}
          className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
        >
          <Send className="h-3.5 w-3.5" />
          <span>Ask</span>
        </button>
      </form>
    </div>
  );
}
