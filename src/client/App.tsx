import { useCallback, useEffect, useRef, useState } from "react";
import {
  LayoutDashboard,
  Radar,
  Bot,
  Wrench,
  FileText,
  Settings,
  Plus,
  Menu,
  X,
  Loader2,
  ShieldCheck,
  AlertCircle,
  LogOut,
} from "lucide-react";
import type {
  AgentSnapshot,
  AppSettings,
  InvestigationDepth,
  InvestigationRecord,
  InvestigationTemplate,
  NvidiaStatus,
  ToolDefinition,
} from "../shared/types";
import {
  api,
  clearAuthToken,
  setUnauthorizedHandler,
  streamImageInvestigation,
  streamInvestigation,
  type DashboardMetrics,
  type InvestigationSummary,
} from "./api";
import { ApiSetupGate } from "./components/ApiSetupGate";
import { LoginGate } from "./components/LoginGate";
import { DashboardView } from "./views/DashboardView";
import { WorkspaceView } from "./views/WorkspaceView";
import { AgentCenterView } from "./views/AgentCenterView";
import { ToolsCenterView } from "./views/ToolsCenterView";
import { ReportsView } from "./views/ReportsView";
import { SettingsView } from "./views/SettingsView";

type ViewId = "dashboard" | "workspace" | "agents" | "tools" | "reports" | "settings";

const NAV_ITEMS: Array<{ id: ViewId; label: string; icon: typeof LayoutDashboard }> = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "workspace", label: "Investigations", icon: Radar },
  { id: "agents", label: "Agent Center", icon: Bot },
  { id: "tools", label: "Tools Center", icon: Wrench },
  { id: "reports", label: "Reports", icon: FileText },
  { id: "settings", label: "Settings", icon: Settings },
];

const VIEW_TITLES: Record<ViewId, string> = {
  dashboard: "Intelligence Dashboard",
  workspace: "Investigation Workspace",
  agents: "Agent Center",
  tools: "Tools Center",
  reports: "Intelligence Reports",
  settings: "Settings & Provider",
};

export default function App() {
  const [booting, setBooting] = useState(true);
  const [authRequired, setAuthRequired] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [view, setView] = useState<ViewId>("dashboard");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [nvidiaStatus, setNvidiaStatus] = useState<NvidiaStatus | null>(null);
  const [settings, setSettings] = useState<AppSettings>({
    defaultDepth: "standard",
    maxConcurrentTools: 6,
    autoVerify: true,
    includeWayback: true,
    saveReports: true,
  });
  const [agentDefs, setAgentDefs] = useState<
    Array<Omit<AgentSnapshot, "status" | "currentTask" | "tasksCompleted" | "findingsProduced" | "durationMs" | "errors" | "warnings">>
  >([]);
  const [templates, setTemplates] = useState<InvestigationTemplate[]>([]);
  const [tools, setTools] = useState<ToolDefinition[]>([]);
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [summaries, setSummaries] = useState<InvestigationSummary[]>([]);

  const [activeRecord, setActiveRecord] = useState<InvestigationRecord | null>(null);
  const [reportRecord, setReportRecord] = useState<InvestigationRecord | null>(null);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const streamAbortRef = useRef<AbortController | null>(null);
  const currentRunIdRef = useRef<string | null>(null);

  const loadWorkspaceData = useCallback(async () => {
    const [nv, st, ag, tpl, tls, m, list] = await Promise.all([
      api.getNvidiaStatus(),
      api.getSettings(),
      api.getAgents(),
      api.getTemplates(),
      api.getTools(),
      api.getDashboard(),
      api.listInvestigations(),
    ]);
    setNvidiaStatus(nv);
    setSettings(st);
    setAgentDefs(ag);
    setTemplates(tpl);
    setTools(tls.tools);
    setMetrics(m);
    setSummaries(list);
    if (list.length > 0) {
      const latest = await api.getInvestigation(list[0].runId).catch(() => null);
      if (latest) {
        setReportRecord(latest);
        setActiveRecord(latest);
      }
    }
  }, []);

  const refreshArchiveAndMetrics = useCallback(async () => {
    try {
      const [m, list] = await Promise.all([api.getDashboard(), api.listInvestigations()]);
      setMetrics(m);
      setSummaries(list);
      setNvidiaStatus(m.nvidia);
    } catch {
      // ignore transient error
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      clearAuthToken();
      setAuthRequired(true);
      setAuthenticated(false);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    (async () => {
      try {
        const auth = await api.getAuthStatus();
        setAuthRequired(auth.authRequired);
        if (auth.authRequired && !auth.authenticated) {
          setAuthenticated(false);
          return;
        }
        setAuthenticated(true);
        await loadWorkspaceData();
      } catch {
        // Keep booting false so user sees error/login cleanly
      } finally {
        setBooting(false);
      }
    })();
  }, [loadWorkspaceData]);

  const handleAuthenticated = useCallback(async () => {
    setAuthenticated(true);
    setBooting(true);
    try {
      await loadWorkspaceData();
    } finally {
      setBooting(false);
    }
  }, [loadWorkspaceData]);

  const handleSignOut = useCallback(async () => {
    await api.logout().catch(() => null);
    clearAuthToken();
    setActiveRecord(null);
    setReportRecord(null);
    setAuthenticated(false);
  }, []);

  const handleSseEvent = useCallback((event: string, data: any) => {
    if (event === "snapshot" && data?.runId) {
      currentRunIdRef.current = data.runId;
      setActiveRecord(data as InvestigationRecord);
    } else if (event === "agent" && data?.id) {
      setActiveRecord((prev) =>
        prev
          ? {
              ...prev,
              agents: prev.agents.map((ag) => (ag.id === data.id ? data : ag)),
            }
          : prev
      );
    } else if (event === "message" && data?.id) {
      setActiveRecord((prev) =>
        prev ? { ...prev, messages: [...prev.messages, data] } : prev
      );
    } else if (event === "timeline" && data?.id) {
      setActiveRecord((prev) =>
        prev ? { ...prev, timeline: [...prev.timeline, data] } : prev
      );
    } else if (event === "tool" && data?.toolId) {
      setActiveRecord((prev) =>
        prev ? { ...prev, toolResults: [...prev.toolResults, data] } : prev
      );
    } else if (event === "done" && data?.runId) {
      setActiveRecord(data as InvestigationRecord);
      setReportRecord(data as InvestigationRecord);
      setRunning(false);
      currentRunIdRef.current = null;
    } else if (event === "error") {
      if (data?.record) {
        setActiveRecord(data.record as InvestigationRecord);
        setReportRecord(data.record as InvestigationRecord);
      }
      setRunError(data?.message || "Investigation encountered an error.");
      setRunning(false);
      currentRunIdRef.current = null;
    }
  }, []);

  const startTextRun = useCallback(
    async (target: string, depth?: InvestigationDepth, templateId?: string) => {
      setView("workspace");
      setRunning(true);
      setRunError(null);
      const ctrl = new AbortController();
      streamAbortRef.current = ctrl;
      try {
        await streamInvestigation({
          target,
          depth: depth || settings.defaultDepth,
          templateId,
          signal: ctrl.signal,
          onEvent: handleSseEvent,
        });
      } catch (err) {
        if (!ctrl.signal.aborted) {
          setRunError(err instanceof Error ? err.message : "Failed to run investigation.");
        }
      } finally {
        setRunning(false);
        streamAbortRef.current = null;
        currentRunIdRef.current = null;
        refreshArchiveAndMetrics();
      }
    },
    [settings.defaultDepth, handleSseEvent, refreshArchiveAndMetrics]
  );

  const startImageRun = useCallback(
    async (file: File, depth: InvestigationDepth, templateId?: string) => {
      setView("workspace");
      setRunning(true);
      setRunError(null);
      const ctrl = new AbortController();
      streamAbortRef.current = ctrl;
      try {
        await streamImageInvestigation({
          file,
          depth,
          templateId,
          signal: ctrl.signal,
          onEvent: handleSseEvent,
        });
      } catch (err) {
        if (!ctrl.signal.aborted) {
          setRunError(err instanceof Error ? err.message : "Failed to run image investigation.");
        }
      } finally {
        setRunning(false);
        streamAbortRef.current = null;
        currentRunIdRef.current = null;
        refreshArchiveAndMetrics();
      }
    },
    [handleSseEvent, refreshArchiveAndMetrics]
  );

  const handleCancel = useCallback(async () => {
    const runId = currentRunIdRef.current;
    if (runId) {
      await api.cancelInvestigation(runId).catch(() => null);
    }
    streamAbortRef.current?.abort();
    setRunning(false);
  }, []);

  const handleOpenInvestigation = useCallback(async (runId: string, targetView: ViewId = "workspace") => {
    try {
      const rec = await api.getInvestigation(runId);
      setActiveRecord(rec);
      setReportRecord(rec);
      setView(targetView);
    } catch {
      // ignore
    }
  }, []);

  const handleToggleBookmark = useCallback(
    async (runId: string) => {
      try {
        const res = await api.toggleBookmark(runId);
        if (activeRecord?.runId === runId) {
          setActiveRecord({ ...activeRecord, bookmarked: res.bookmarked });
        }
        if (reportRecord?.runId === runId) {
          setReportRecord({ ...reportRecord, bookmarked: res.bookmarked });
        }
        refreshArchiveAndMetrics();
      } catch {
        // ignore
      }
    },
    [activeRecord, reportRecord, refreshArchiveAndMetrics]
  );

  const handleDelete = useCallback(
    async (runId: string) => {
      try {
        await api.deleteInvestigation(runId);
        if (activeRecord?.runId === runId) setActiveRecord(null);
        if (reportRecord?.runId === runId) setReportRecord(null);
        refreshArchiveAndMetrics();
      } catch {
        // ignore
      }
    },
    [activeRecord, reportRecord, refreshArchiveAndMetrics]
  );

  if (booting) {
    return (
      <div className="min-h-screen bg-[#090D16] flex items-center justify-center text-slate-400 gap-2.5 text-sm">
        <Loader2 className="w-4 h-4 animate-spin text-sky-400" />
        <span>Loading OSINT·AI platform...</span>
      </div>
    );
  }

  if (authRequired && !authenticated) {
    return <LoginGate onAuthenticated={handleAuthenticated} />;
  }

  // Mandatory first-launch gate until an NVIDIA API key is configured
  if (!nvidiaStatus?.configured) {
    return (
      <ApiSetupGate
        initialStatus={
          nvidiaStatus || {
            configured: false,
            keySource: "none",
            maskedKey: "",
            baseUrl: "https://integrate.api.nvidia.com/v1",
            model: "nvidia/nemotron-3.5-super-vl-120b-a12b",
            connectionStatus: "untested",
            lastTestedAt: null,
            latencyMs: null,
            modelAvailable: null,
            availableModels: [],
            lastError: null,
          }
        }
        onConfigured={(nextStatus) => {
          setNvidiaStatus(nextStatus);
          refreshArchiveAndMetrics();
        }}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex w-60 shrink-0 flex-col bg-[#0B111E]/95 backdrop-blur border-r border-slate-800/80 no-print sticky top-0 h-screen">
        <div className="h-16 px-5 flex items-center gap-3 border-b border-slate-800/80">
          <div className="w-9 h-9 rounded-xl bg-[#0F1623] border border-sky-500/30 shadow-md shadow-sky-500/10 flex items-center justify-center overflow-hidden shrink-0">
            <img src="/logo.jpg" alt="OSINT·AI" className="w-full h-full object-cover" />
          </div>
          <div className="min-w-0">
            <p className="text-sm font-semibold text-white tracking-tight truncate">OSINT·AI</p>
            <p className="text-[10px] font-mono text-sky-400/90 uppercase tracking-[0.14em] truncate">
              Nemotron VL
            </p>
          </div>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setView(item.id)}
                className={`w-full relative flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm transition-all whitespace-nowrap shrink-0 ${
                  active
                    ? "bg-sky-500/14 text-sky-200 font-medium shadow-sm shadow-sky-500/10"
                    : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/50"
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? "text-sky-400" : ""}`} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/80 space-y-2">
          <button
            type="button"
            onClick={() => setView("settings")}
            className="w-full text-left bg-[#070B14] border border-slate-800 hover:border-sky-500/40 rounded-xl p-3.5 transition-colors"
          >
            <div className="flex items-center gap-2 text-[11px] font-mono mb-1">
              {nvidiaStatus.connectionStatus === "connected" ? (
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              ) : (
                <AlertCircle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              )}
              <span className="text-slate-200 truncate">
                {nvidiaStatus.connectionStatus === "connected" ? "Nemotron Ready" : "Key Configured"}
              </span>
            </div>
            <p className="text-[10px] font-mono text-slate-500 truncate">
              {nvidiaStatus.maskedKey}
              {nvidiaStatus.latencyMs != null ? ` · ${nvidiaStatus.latencyMs}ms` : ""}
            </p>
          </button>
          {authRequired && (
            <button
              type="button"
              onClick={handleSignOut}
              className="w-full flex items-center justify-center gap-2 rounded-xl border border-slate-800 hover:border-rose-500/40 hover:bg-rose-500/10 py-2 text-xs text-slate-400 hover:text-rose-300 transition-colors"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign out</span>
            </button>
          )}
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex no-print">
          <div className="fixed inset-0 bg-black/65 backdrop-blur-sm" onClick={() => setMobileNavOpen(false)} />
          <aside className="relative w-64 bg-[#0B111E] border-r border-slate-800 flex flex-col z-10">
            <div className="h-16 px-4 flex items-center justify-between border-b border-slate-800">
              <div className="flex items-center gap-2.5">
                <img src="/logo.jpg" alt="OSINT·AI" className="w-7 h-7 rounded-lg object-cover border border-sky-500/30" />
                <span className="font-semibold text-white">OSINT·AI</span>
              </div>
              <button type="button" onClick={() => setMobileNavOpen(false)} className="text-slate-400">
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = view === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setView(item.id);
                      setMobileNavOpen(false);
                    }}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-sm ${
                      active ? "bg-sky-500/15 text-sky-300 font-medium" : "text-slate-400 hover:text-slate-100"
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 px-5 lg:px-7 border-b border-slate-800/80 bg-[#070B14]/80 backdrop-blur-md sticky top-0 z-20 flex items-center justify-between gap-4 no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden text-slate-400 hover:text-white"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="text-base font-semibold text-white truncate">{VIEW_TITLES[view]}</h1>
            {running && (
              <span className="hidden sm:inline-flex items-center gap-1.5 text-xs font-mono text-sky-400 whitespace-nowrap shrink-0">
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                Investigating
              </span>
            )}
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => setView("settings")}
              className="hidden md:inline-flex items-center gap-1.5 text-xs font-mono text-slate-400 hover:text-slate-200 whitespace-nowrap shrink-0"
            >
              <span>{nvidiaStatus.model.split("/").pop()}</span>
            </button>
            <button
              type="button"
              onClick={() => setView("workspace")}
              className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-sky-500 hover:bg-sky-400 text-[#070B14] text-xs font-semibold shadow-md shadow-sky-500/15 transition-all whitespace-nowrap shrink-0"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>New Investigation</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-5 lg:p-7 max-w-[1440px] w-full mx-auto">
          {view === "dashboard" && (
            <DashboardView
              metrics={metrics}
              templates={templates}
              onQuickLaunch={startTextRun}
              onOpenInvestigation={(id) => handleOpenInvestigation(id, "workspace")}
              onToggleBookmark={handleToggleBookmark}
              onNavigate={setView}
            />
          )}

          {view === "workspace" && (
            <WorkspaceView
              record={activeRecord}
              running={running}
              error={runError}
              templates={templates}
              defaultDepth={settings.defaultDepth}
              onStartText={startTextRun}
              onStartImage={startImageRun}
              onCancel={handleCancel}
              onToggleBookmark={handleToggleBookmark}
              onRecordUpdated={(updated) => {
                setActiveRecord(updated);
                if (reportRecord?.runId === updated.runId) setReportRecord(updated);
              }}
            />
          )}

          {view === "agents" && (
            <AgentCenterView
              agentDefs={agentDefs}
              liveAgents={activeRecord?.agents || null}
              modelName={nvidiaStatus.model}
            />
          )}

          {view === "tools" && <ToolsCenterView tools={tools} />}

          {view === "reports" && (
            <ReportsView
              summaries={summaries}
              selectedRecord={reportRecord}
              onSelect={(id) => handleOpenInvestigation(id, "reports")}
              onToggleBookmark={handleToggleBookmark}
              onDelete={handleDelete}
              onOpenInWorkspace={(id) => handleOpenInvestigation(id, "workspace")}
            />
          )}

          {view === "settings" && (
            <SettingsView
              nvidiaStatus={nvidiaStatus}
              settings={settings}
              tools={tools}
              onNvidiaChange={(st) => {
                setNvidiaStatus(st);
                refreshArchiveAndMetrics();
              }}
              onSettingsChange={setSettings}
              onToolsChange={setTools}
            />
          )}
        </main>
      </div>
    </div>
  );
}
