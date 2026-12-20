import { useCallback, useEffect, useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { api, setApiRole } from "./api";
import type { AIRuntimeStatus, ScanMeta, ScanSummaryItem, UserRole } from "./types";
import { Layout } from "./components/Layout";
import { EvidenceDrawer } from "./components/EvidenceDrawer";
import { ChatbotPanel } from "./components/ChatbotPanel";
import { Phase1Dashboard } from "./pages/Phase1Dashboard";
import { Phase2Dashboard } from "./pages/Phase2Dashboard";
import { Phase3Dashboard } from "./pages/Phase3Dashboard";
import { Phase4Dashboard } from "./pages/Phase4Dashboard";
import { Phase5Dashboard } from "./pages/Phase5Dashboard";
import { Phase6Dashboard } from "./pages/Phase6Dashboard";
import { LiveOperationsPage } from "./pages/LiveOperationsPage";
import { AssistantPage } from "./pages/AssistantPage";

export function App() {
  const [scans, setScans] = useState<ScanSummaryItem[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string>("au-live-02");
  const [userRole, setUserRole] = useState<UserRole>(() => {
    const saved = window.localStorage.getItem("mirage_role");
    return saved === "CISO_READONLY" || saved === "ADMIN" ? saved : "SOC_ANALYST";
  });
  const [activeScanMeta, setActiveScanMeta] = useState<ScanMeta | null>(null);
  const [aiRuntime, setAiRuntime] = useState<AIRuntimeStatus | null>(null);
  const [evidenceId, setEvidenceId] = useState<string | null>(null);
  const [chatDrawerOpen, setChatDrawerOpen] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [jobRunning, setJobRunning] = useState(false);
  const [bootError, setBootError] = useState<string | null>(null);

  useEffect(() => {
    setApiRole(userRole);
    window.localStorage.setItem("mirage_role", userRole);
  }, [userRole]);

  const loadScans = useCallback((preferScanId?: string) => {
    api
      .listScans()
      .then((res) => {
        setScans(res.scans);
        setBootError(null);
        if (preferScanId) {
          setSelectedScanId(preferScanId);
          setRefreshKey((k) => k + 1);
          return;
        }
        if (res.scans.length > 0) {
          setSelectedScanId((curr) => {
            if (res.scans.some((s) => s.scan_id === curr)) return curr;
            const pref =
              res.scans.find((s) => s.scan_id === "au-live-02") ||
              res.scans.find((s) => s.scope_id === "au_bank_real") ||
              res.scans[0];
            return pref.scan_id;
          });
        }
      })
      .catch((err) => setBootError(err instanceof Error ? err.message : String(err)));
  }, []);

  const loadAIStatus = useCallback((llamaUrl?: string) => {
    api.getAIStatus(llamaUrl).then(setAiRuntime).catch(() => {});
  }, []);

  useEffect(() => {
    loadScans();
    loadAIStatus();
  }, [loadScans, loadAIStatus]);

  const handleScanMeta = useCallback((meta: ScanMeta) => setActiveScanMeta(meta), []);

  return (
    <BrowserRouter>
      <Layout
        scans={scans}
        selectedScanId={selectedScanId}
        onSelectScan={setSelectedScanId}
        userRole={userRole}
        onChangeRole={setUserRole}
        activeScanMeta={activeScanMeta}
        aiRuntime={aiRuntime}
        activeJobRunning={jobRunning}
        onOpenChatDrawer={() => setChatDrawerOpen(true)}
        onRefresh={() => {
          loadScans();
          loadAIStatus();
          setRefreshKey((k) => k + 1);
        }}
      >
        {bootError ? (
          <div className="mb-4 rounded-lg border border-rose-200 bg-rose-50 p-3.5 text-xs text-rose-800">
            Backend API unreachable ({bootError}). Start{" "}
            <code className="font-mono font-semibold">python -m dashboard --port 8000</code>.
          </div>
        ) : null}

        <Routes>
          <Route path="/" element={<Navigate to="/phase1" replace />} />
          <Route path="/phase1" element={<Phase1Dashboard scanId={selectedScanId} refreshKey={refreshKey} onSelectEvidence={setEvidenceId} onScanMeta={handleScanMeta} />} />
          <Route path="/phase2" element={<Phase2Dashboard scanId={selectedScanId} refreshKey={refreshKey} onSelectEvidence={setEvidenceId} onScanMeta={handleScanMeta} />} />
          <Route path="/phase3" element={<Phase3Dashboard scanId={selectedScanId} refreshKey={refreshKey} onSelectEvidence={setEvidenceId} onScanMeta={handleScanMeta} />} />
          <Route path="/phase4" element={<Phase4Dashboard scanId={selectedScanId} refreshKey={refreshKey} onSelectEvidence={setEvidenceId} onScanMeta={handleScanMeta} />} />
          <Route path="/phase5" element={<Phase5Dashboard scanId={selectedScanId} refreshKey={refreshKey} onSelectEvidence={setEvidenceId} onScanMeta={handleScanMeta} onRefreshScans={() => loadScans()} />} />
          <Route path="/phase6" element={<Phase6Dashboard scanId={selectedScanId} refreshKey={refreshKey} onScanMeta={handleScanMeta} />} />
          <Route path="/operations" element={<LiveOperationsPage userRole={userRole} aiRuntime={aiRuntime} onRefreshAI={loadAIStatus} onScanComplete={(newId) => loadScans(newId)} onJobStateChange={setJobRunning} />} />
          <Route path="/assistant" element={<AssistantPage scanId={selectedScanId} onSelectEvidence={setEvidenceId} />} />
          <Route path="*" element={<Navigate to="/phase1" replace />} />
        </Routes>
      </Layout>

      {chatDrawerOpen ? (
        <div className="fixed inset-0 z-40 flex justify-end bg-slate-900/30">
          <div className="h-full w-full max-w-xl border-l border-slate-200 bg-white shadow-2xl">
            <ChatbotPanel
              scanId={selectedScanId}
              onSelectEvidence={setEvidenceId}
              compact
              onClose={() => setChatDrawerOpen(false)}
            />
          </div>
        </div>
      ) : null}

      <EvidenceDrawer evidenceId={evidenceId} onClose={() => setEvidenceId(null)} />
    </BrowserRouter>
  );
}

export default App;
