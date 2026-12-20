import React from "react";

interface BadgeProps {
  children: React.ReactNode;
  tone?: "emerald" | "amber" | "rose" | "cyan" | "indigo" | "slate" | "purple";
  onClick?: () => void;
  title?: string;
}

const TONES: Record<NonNullable<BadgeProps["tone"]>, string> = {
  emerald: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  amber: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  rose: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  cyan: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
  indigo: "bg-indigo-500/15 text-indigo-300 border-indigo-500/30",
  purple: "bg-purple-500/15 text-purple-300 border-purple-500/30",
  slate: "bg-slate-800 text-slate-300 border-slate-700",
};

export function Badge({ children, tone = "slate", onClick, title }: BadgeProps) {
  const base = `inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium ${TONES[tone]}`;
  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        title={title}
        className={`${base} cursor-pointer transition hover:brightness-125`}
      >
        {children}
      </button>
    );
  }
  return (
    <span className={base} title={title}>
      {children}
    </span>
  );
}

export function EvidencePills({
  ids,
  onSelect,
  max = 3,
}: {
  ids: string[];
  onSelect: (id: string) => void;
  max?: number;
}) {
  if (!ids || ids.length === 0) {
    return <span className="text-xs text-slate-500">—</span>;
  }
  const shown = ids.slice(0, max);
  const rest = ids.length - shown.length;
  return (
    <div className="flex flex-wrap gap-1">
      {shown.map((eid) => (
        <Badge
          key={eid}
          tone="cyan"
          onClick={() => onSelect(eid)}
          title={`Inspect SQLite evidence ${eid}`}
        >
          <span className="font-mono text-[11px]">{eid.slice(0, 14)}…</span>
        </Badge>
      ))}
      {rest > 0 ? <Badge tone="slate">+{rest}</Badge> : null}
    </div>
  );
}
