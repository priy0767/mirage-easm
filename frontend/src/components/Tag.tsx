import React from "react";

export type TagTone = "neutral" | "success" | "warn" | "danger" | "info" | "purple";

const STYLES: Record<TagTone, string> = {
  neutral: "bg-slate-100 text-slate-700 border-slate-200",
  success: "bg-emerald-50 text-emerald-800 border-emerald-200",
  warn: "bg-amber-50 text-amber-800 border-amber-200",
  danger: "bg-rose-50 text-rose-800 border-rose-200",
  info: "bg-blue-50 text-blue-800 border-blue-200",
  purple: "bg-violet-50 text-violet-800 border-violet-200",
};

export function Tag({
  children,
  tone = "neutral",
  onClick,
  title,
}: {
  children: React.ReactNode;
  tone?: TagTone;
  onClick?: () => void;
  title?: string;
}) {
  const cls = `inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium leading-tight ${STYLES[tone]}`;
  if (onClick) {
    return (
      <button type="button" onClick={onClick} title={title} className={`${cls} cursor-pointer hover:bg-blue-100`}>
        {children}
      </button>
    );
  }
  return <span className={cls} title={title}>{children}</span>;
}

export function EvidenceRefs({
  ids,
  onSelect,
  max = 2,
}: {
  ids: string[];
  onSelect: (id: string) => void;
  max?: number;
}) {
  if (!ids || ids.length === 0) return <span className="text-xs text-slate-400">—</span>;
  const shown = ids.slice(0, max);
  const rest = ids.length - shown.length;
  return (
    <div className="flex flex-wrap gap-1">
      {shown.map((eid) => (
        <Tag key={eid} tone="info" onClick={() => onSelect(eid)} title={`Inspect SQLite evidence ${eid}`}>
          <span className="font-mono text-[10px]">{eid.slice(0, 12)}</span>
        </Tag>
      ))}
      {rest > 0 ? <Tag tone="neutral">+{rest}</Tag> : null}
    </div>
  );
}
