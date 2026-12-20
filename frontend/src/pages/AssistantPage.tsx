import { ChatbotPanel } from "../components/ChatbotPanel";

export function AssistantPage({
  scanId,
  onSelectEvidence,
}: {
  scanId: string;
  onSelectEvidence: (id: string) => void;
}) {
  return (
    <div className="space-y-4">
      <div className="border-b border-slate-200 pb-3">
        <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
          Grounded Conversational Investigation
        </div>
        <h1 className="mt-0.5 text-lg font-bold tracking-tight text-slate-900">
          Mirage AI Analyst — SecureBERT 2.0 + SQLite Tools + Qwen3-4B
        </h1>
      </div>
      <ChatbotPanel scanId={scanId} onSelectEvidence={onSelectEvidence} />
    </div>
  );
}
