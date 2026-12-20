import React from "react";
import { NavLink, useNavigate } from "react-router-dom";
import {
  Activity,
  Bot,
  CheckCircle2,
  ClipboardCheck,
  Cpu,
  Globe,
  Network,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  Terminal,
  UserCheck,
} from "lucide-react";
import type { AIRuntimeStatus, ScanMeta, ScanSummaryItem, UserRole } from "../types";

interface LayoutProps {
  scans: ScanSummaryItem[];
  selectedScanId: string;
  onSelectScan: (scanId: string) => void;
  userRole: UserRole;
  onChangeRole: (role: UserRole) => void;
  activeScanMeta?: ScanMeta | null;
  aiRuntime?: AIRuntimeStatus | null;
  activeJobRunning?: boolean;
  onRefresh: () => void;
  onOpenChatDrawer: () => void;
  children: React.ReactNode;
}

const PHASE_LINKS = [
  { to: "/phase1", num: "01", label: "Attack Surface & APIs", icon: Globe },
  { to: "/phase2", num: "02", label: "Vulnerabilities", icon: ShieldAlert },
  { to: "/phase3", num: "03", label: "Supply Chain & OSS", icon: Network },
  { to: "/phase4", num: "04", label: "Threat Intel", icon: Activity },
  { to: "/phase5", num: "05", label: "SSVC & Response", icon: Shield },
  { to: "/phase6", num: "06", label: "Audit & Benchmarks", icon: ClipboardCheck },
];

export function Layout({
  scans,
  selectedScanId,
  onSelectScan,
  userRole,
  onChangeRole,
  activeScanMeta,
  aiRuntime,
  activeJobRunning,
  onRefresh,
  onOpenChatDrawer,
  children,
}: LayoutProps) {
  const navigate = useNavigate();
  const isReadonly = (activeScanMeta?.scope_mode || "passive_readonly") === "passive_readonly";
  const llmLive = Boolean(aiRuntime?.llm_reachable);
  const nerBackend = aiRuntime?.ai_status?.ner || "checking";

  return (
    <div className="flex min-h-screen bg-[#F4F5F7] text-slate-900">
      <aside className="sticky top-0 flex h-screen w-60 shrink-0 flex-col border-r border-slate-200 bg-white">
        <div className="flex h-14 items-center gap-2.5 border-b border-slate-200 px-4">
          <div className="flex h-7 w-7 items-center justify-center rounded bg-slate-900 font-mono text-xs font-bold text-white">
            M
          </div>
          <div className="leading-tight">
            <div className="text-sm font-bold tracking-tight text-slate-900">MIRAGE</div>
            <div className="text-[10px] font-medium text-slate-500">Banking EASM Console</div>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto px-3 py-4">
          <div className="px-2 pb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            Pipeline Dashboards
          </div>
          <nav className="space-y-0.5">
            {PHASE_LINKS.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) =>
                    `flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition ${
                      isActive ? "bg-slate-900 text-white" : "text-slate-700 hover:bg-slate-100 hover:text-slate-950"
                    }`
                  }
                >
                  <span className="font-mono text-[10px] opacity-60">{item.num}</span>
                  <Icon className="h-3.5 w-3.5 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </NavLink>
              );
            })}
          </nav>

          <div className="mt-6 px-2 pb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            Live Execution &amp; AI
          </div>
          <div className="space-y-0.5">
            <NavLink
              to="/operations"
              className={({ isActive }) =>
                `flex items-center justify-between rounded-md px-2.5 py-2 text-xs font-medium transition ${
                  isActive ? "bg-blue-700 text-white" : "text-slate-700 hover:bg-slate-100 hover:text-slate-950"
                }`
              }
            >
              <span className="flex items-center gap-2">
                <Terminal className="h-3.5 w-3.5" />
                <span>Live Scan &amp; Tool Matrix</span>
              </span>
              {activeJobRunning ? <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" /> : null}
            </NavLink>

            <NavLink
              to="/assistant"
              className={({ isActive }) =>
                `flex items-center gap-2 rounded-md px-2.5 py-2 text-xs font-medium transition ${
                  isActive ? "bg-blue-700 text-white" : "text-slate-700 hover:bg-slate-100 hover:text-slate-950"
                }`
              }
            >
              <Bot className="h-3.5 w-3.5" />
              <span>Mirage AI Analyst</span>
            </NavLink>
          </div>
        </div>

        <div className="border-t border-slate-200 p-3">
          <button
            type="button"
            onClick={() => navigate("/operations")}
            className="w-full rounded-md border border-slate-200 bg-slate-50 p-2.5 text-left transition hover:border-slate-300 hover:bg-slate-100"
          >
            <div className="flex items-center justify-between text-[11px] font-semibold text-slate-800">
              <span className="flex items-center gap-1.5">
                <Cpu className="h-3.5 w-3.5 text-slate-600" />
                AI Inference Engine
              </span>
              <span
                className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10px] ${
                  llmLive ? "bg-emerald-100 text-emerald-800" : "bg-amber-100 text-amber-800"
                }`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${llmLive ? "bg-emerald-600" : "bg-amber-500"}`} />
                {llmLive ? "LIVE" : "LOCAL"}
              </span>
            </div>
            <div className="mt-1 truncate font-mono text-[10px] text-slate-500">NER: {nerBackend}</div>
            <div className="truncate font-mono text-[10px] text-slate-500">
              LLM: {llmLive ? `Qwen3-4B (${aiRuntime?.llm_health_ms ?? 0}ms)` : "Deterministic fallback"}
            </div>
          </button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-slate-200 bg-white px-5">
          <div className="flex items-center gap-2.5 min-w-0">
            <label htmlFor="scan-picker" className="hidden text-xs font-medium text-slate-500 sm:inline">
              Dataset
            </label>
            <select
              id="scan-picker"
              value={selectedScanId}
              onChange={(e) => onSelectScan(e.target.value)}
              className="max-w-[260px] rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none"
            >
              {scans.map((s) => (
                <option key={s.scan_id} value={s.scan_id}>
                  {s.scan_id} — {s.target_label} ({s.counts.assets})
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={onRefresh}
              title="Refresh active view"
              className="rounded-md border border-slate-200 bg-white p-1.5 text-slate-600 hover:bg-slate-50 hover:text-slate-900"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="flex items-center gap-2">
            {/* Enterprise RBAC Role Switcher */}
            <div className="flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-50 px-2 py-1" title="Enterprise RBAC Role — test live 403 governance enforcement">
              <UserCheck className="h-3.5 w-3.5 text-slate-600" />
              <select
                aria-label="RBAC Role"
                value={userRole}
                onChange={(e) => onChangeRole(e.target.value as UserRole)}
                className="bg-transparent font-mono text-[11px] font-semibold text-slate-800 focus:outline-none"
              >
                <option value="CISO_READONLY">RBAC: CISO_READONLY</option>
                <option value="SOC_ANALYST">RBAC: SOC_ANALYST</option>
                <option value="ADMIN">RBAC: ADMIN</option>
              </select>
            </div>

            <div
              className={`hidden items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11px] font-medium 2xl:flex ${
                isReadonly ? "border-emerald-200 bg-emerald-50 text-emerald-800" : "border-amber-200 bg-amber-50 text-amber-800"
              }`}
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              <span>{isReadonly ? "PASSIVE · 0 Active" : "SANDBOX"}</span>
            </div>

            <button
              type="button"
              onClick={onOpenChatDrawer}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50"
            >
              <Bot className="h-3.5 w-3.5 text-blue-700" />
              <span>Ask Mirage AI</span>
            </button>

            <button
              type="button"
              onClick={() => navigate("/operations")}
              className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
            >
              <Play className="h-3 w-3 fill-current" />
              <span>Live Scan</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}
