interface MetricCardProps {
  label: string;
  value: string | number;
  sub?: string;
  tone?: "default" | "danger" | "warn" | "success" | "info";
}

const VALUE_TONE = {
  default: "text-slate-900",
  danger: "text-rose-700",
  warn: "text-amber-700",
  success: "text-emerald-700",
  info: "text-blue-700",
};

export function MetricCard({ label, value, sub, tone = "default" }: MetricCardProps) {
  return (
    <div className="rounded-lg border border-slate-200 bg-white px-4 py-3.5 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">{label}</div>
      <div className={`mt-1.5 font-mono text-2xl font-semibold tracking-tight tabular-nums ${VALUE_TONE[tone]}`}>
        {value}
      </div>
      {sub ? <div className="mt-1 truncate text-xs text-slate-500" title={sub}>{sub}</div> : null}
    </div>
  );
}
