import React from "react";

interface StatCardProps {
  label: string;
  value: string | number;
  sublabel?: string;
  accent?: "cyan" | "emerald" | "amber" | "rose" | "indigo" | "slate";
  icon?: React.ReactNode;
}

const ACCENT_MAP: Record<NonNullable<StatCardProps["accent"]>, string> = {
  cyan: "border-cyan-500/30 bg-cyan-500/5 text-cyan-300",
  emerald: "border-emerald-500/30 bg-emerald-500/5 text-emerald-300",
  amber: "border-amber-500/30 bg-amber-500/5 text-amber-300",
  rose: "border-rose-500/30 bg-rose-500/5 text-rose-300",
  indigo: "border-indigo-500/30 bg-indigo-500/5 text-indigo-300",
  slate: "border-slate-700/70 bg-slate-900/80 text-slate-200",
};

export function StatCard({ label, value, sublabel, accent = "slate", icon }: StatCardProps) {
  return (
    <div className={`rounded-xl border p-4 shadow-sm backdrop-blur ${ACCENT_MAP[accent]}`}>
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</span>
        {icon ? <span className="opacity-80">{icon}</span> : null}
      </div>
      <div className="mt-2 text-2xl font-bold tracking-tight text-slate-50">{value}</div>
      {sublabel ? <div className="mt-1 text-xs text-slate-400">{sublabel}</div> : null}
    </div>
  );
}
