import { useEffect, useState } from "react";
import {
  CheckCircle2,
  AlertCircle,
  Loader2,
  ShieldCheck,
  KeyRound,
  RotateCcw,
  Trash2,
} from "lucide-react";
import type {
  AppSettings,
  InvestigationDepth,
  NvidiaStatus,
  OptionalKeyStatus,
  ToolDefinition,
} from "../../shared/types";
import { api, type NvidiaTestResult } from "../api";
import { formatDuration, formatTimestamp } from "../components/StatusText";

interface SettingsViewProps {
  nvidiaStatus: NvidiaStatus;
  settings: AppSettings;
  tools: ToolDefinition[];
  onNvidiaChange: (status: NvidiaStatus) => void;
  onSettingsChange: (settings: AppSettings) => void;
  onToolsChange: (tools: ToolDefinition[]) => void;
}

export function SettingsView({
  nvidiaStatus,
  settings,
  tools,
  onNvidiaChange,
  onSettingsChange,
  onToolsChange,
}: SettingsViewProps) {
  const [newKey, setNewKey] = useState("");
  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testResult, setTestResult] = useState<NvidiaTestResult | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [optionalKeys, setOptionalKeys] = useState<OptionalKeyStatus[]>([]);

  useEffect(() => {
    let active = true;
    api
      .getOptionalKeysStatus()
      .then((rows) => {
        if (active) setOptionalKeys(rows);
      })
      .catch(() => {
        if (active) setOptionalKeys([]);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleTest = async () => {
    setTesting(true);
    setFeedback(null);
    setTestResult(null);
    try {
      const res = await api.testNvidia({
        apiKey: newKey.trim() || undefined,
      });
      setTestResult(res);
      if (res.nvidiaStatus) onNvidiaChange(res.nvidiaStatus);
    } catch (err) {
      setFeedback({ kind: "err", text: err instanceof Error ? err.message : "Test failed." });
    } finally {
      setTesting(false);
    }
  };

  const handleSaveKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newKey.trim()) {
      setFeedback({ kind: "err", text: "Enter a new NVIDIA API key to update." });
      return;
    }
    setSaving(true);
    setFeedback(null);
    setTestResult(null);
    try {
      const res = await api.configureNvidia({
        apiKey: newKey.trim(),
        testNow: true,
      });
      if (res.test) setTestResult(res.test);
      onNvidiaChange(res.status);
      setNewKey("");
      setFeedback({ kind: "ok", text: "NVIDIA API key verified and updated in server memory." });
    } catch (err) {
      setFeedback({ kind: "err", text: err instanceof Error ? err.message : "Update failed." });
    } finally {
      setSaving(false);
    }
  };

  const handleClearKey = async () => {
    try {
      const res = await api.clearNvidiaKey();
      onNvidiaChange(res.status);
      setTestResult(null);
      setFeedback({ kind: "ok", text: "Session API key cleared." });
    } catch (err) {
      setFeedback({ kind: "err", text: err instanceof Error ? err.message : "Failed to clear key." });
    }
  };

  const handleSettingPatch = async (patch: Partial<AppSettings>) => {
    try {
      const updated = await api.updateSettings(patch);
      onSettingsChange(updated);
    } catch {
      // ignore
    }
  };

  const handleAdjustWeight = async (toolId: string, delta: number) => {
    try {
      const res = await api.updateToolWeight(toolId, delta);
      onToolsChange(tools.map((t) => (t.id === toolId ? { ...t, confidenceWeight: res.weight } : t)));
    } catch {
      // ignore
    }
  };

  const handleResetWeights = async () => {
    try {
      const res = await api.resetToolWeights();
      onToolsChange(res.tools);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-6 max-w-4xl animate-view">
      {/* NVIDIA Nemotron VL Config */}
      <section className="bg-[#0F1623] border border-slate-800/80 rounded-xl p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-white">NVIDIA Nemotron VL Provider</h2>
            <p className="text-xs text-slate-400 mt-1">
              Exclusive model for all 10 agents. No fallback providers are enabled.
            </p>
          </div>
          <div className="text-right font-mono text-xs">
            <span
              className={
                nvidiaStatus.connectionStatus === "connected"
                  ? "text-emerald-400"
                  : nvidiaStatus.configured
                    ? "text-amber-400"
                    : "text-rose-400"
              }
            >
              {nvidiaStatus.connectionStatus.replace("_", " ").toUpperCase()}
            </span>
            {nvidiaStatus.latencyMs !== null && (
              <p className="text-[11px] text-slate-500 tabular-nums mt-0.5">{formatDuration(nvidiaStatus.latencyMs)}</p>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs bg-[#090D16] border border-slate-800 rounded-lg p-4">
          <div>
            <p className="text-slate-500 mb-0.5">Active Key</p>
            <p className="font-mono text-slate-200">{nvidiaStatus.maskedKey || "Not configured"}</p>
          </div>
          <div>
            <p className="text-slate-500 mb-0.5">Key Source</p>
            <p className="font-mono text-slate-200 uppercase">{nvidiaStatus.keySource}</p>
          </div>
          <div>
            <p className="text-slate-500 mb-0.5">Last Tested</p>
            <p className="font-mono text-slate-200 tabular-nums">{formatTimestamp(nvidiaStatus.lastTestedAt)}</p>
          </div>
        </div>

        <form onSubmit={handleSaveKey} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Replace NVIDIA API Key
            </label>
            <div className="relative">
              <KeyRound className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="password"
                autoComplete="off"
                placeholder="nvapi-..."
                value={newKey}
                onChange={(e) => setNewKey(e.target.value)}
                className="w-full bg-[#090D16] border border-slate-700/70 rounded-lg pl-9 pr-3 py-2 text-sm font-mono text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-sky-500"
              />
            </div>
            <p className="text-[11px] font-mono text-slate-500 mt-2">
              Locked Model: <span className="text-slate-300">{nvidiaStatus.model}</span>
            </p>
          </div>

          {testResult && (
            <div
              className={`flex items-start gap-2.5 text-xs rounded-lg px-3.5 py-2.5 border ${
                testResult.ok
                  ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
                  : "bg-rose-500/10 border-rose-500/25 text-rose-300"
              }`}
            >
              {testResult.ok ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
              ) : (
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
              )}
              <div className="min-w-0 space-y-1">
                <p className="break-words">{testResult.message}</p>
                <p className="text-[11px] font-mono opacity-75 tabular-nums">
                  {testResult.errorCode ? `code: ${testResult.errorCode} · ` : ""}
                  finish_reason: {testResult.finishReason || "none"}
                  {testResult.tokensUsed != null ? ` · tokens: ${testResult.tokensUsed}` : ""}
                  {testResult.reasoningReturned ? " · reasoning_content present" : ""}
                </p>
                {testResult.availableModels?.length > 0 && (
                  <p className="text-[11px] font-mono opacity-80">
                    Available Nemotron models: {testResult.availableModels.slice(0, 6).join(", ")}
                  </p>
                )}
              </div>
            </div>
          )}

          {feedback && (
            <p className={`text-xs ${feedback.kind === "ok" ? "text-emerald-400" : "text-rose-400"}`}>
              {feedback.text}
            </p>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleTest}
              disabled={testing}
              className="flex items-center gap-2 px-4 py-2 rounded-lg border border-slate-700/80 bg-[#151D2E] hover:bg-slate-800 text-xs font-medium text-slate-200 whitespace-nowrap shrink-0"
            >
              {testing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5 text-sky-400" />}
              <span>{testing ? "Testing..." : "Test Connection"}</span>
            </button>
            <button
              type="submit"
              disabled={saving}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-[#090D16] text-xs font-semibold whitespace-nowrap shrink-0"
            >
              {saving ? "Saving..." : "Save Configuration"}
            </button>
            {nvidiaStatus.keySource === "session" && (
              <button
                type="button"
                onClick={handleClearKey}
                className="flex items-center gap-1.5 px-3 py-2 rounded-lg border border-rose-500/30 bg-rose-500/10 hover:bg-rose-500/20 text-xs text-rose-300 ml-auto whitespace-nowrap shrink-0"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Clear Session Key</span>
              </button>
            )}
          </div>
        </form>
      </section>

      {/* Optional OSINT API Keys */}
      <section className="bg-[#0F1623] border border-slate-800/80 rounded-xl p-6 space-y-4">
        <div>
          <h2 className="text-base font-semibold text-white">Optional OSINT API Keys</h2>
          <p className="text-xs text-slate-400 mt-1">
            Configured via server environment variables. Values are never sent to the browser.
          </p>
        </div>
        <div className="divide-y divide-slate-800/60 border border-slate-800 rounded-lg bg-[#090D16]">
          {optionalKeys.length === 0 ? (
            <p className="px-4 py-3 text-xs text-slate-500">Key status unavailable.</p>
          ) : (
            optionalKeys.map((item) => (
              <div
                key={item.envVar}
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-4 py-3 text-xs"
              >
                <div className="min-w-0">
                  <p className="font-medium text-slate-200">
                    {item.label}{" "}
                    <span className="font-mono text-[11px] text-slate-500">({item.envVar})</span>
                  </p>
                  <p className="text-[11px] text-slate-500 mt-0.5">{item.usedBy}</p>
                </div>
                <span
                  className={`shrink-0 font-mono text-[11px] px-2 py-0.5 rounded border ${
                    item.configured
                      ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-400"
                      : "bg-slate-800/80 border-slate-700 text-slate-400"
                  }`}
                >
                  {item.configured ? "Configured" : "Not set"}
                </span>
              </div>
            ))
          )}
        </div>
      </section>

      {/* Investigation Defaults */}
      <section className="bg-[#0F1623] border border-slate-800/80 rounded-xl p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">Investigation Defaults</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
          <div>
            <label className="block text-xs text-slate-400 mb-1.5">Default Depth</label>
            <select
              value={settings.defaultDepth}
              onChange={(e) => handleSettingPatch({ defaultDepth: e.target.value as InvestigationDepth })}
              className="w-full bg-[#090D16] border border-slate-700/70 rounded-lg px-3 py-2 text-xs text-slate-200"
            >
              <option value="quick">Quick (Fast high-signal tools)</option>
              <option value="standard">Standard (Balanced coverage)</option>
              <option value="deep">Deep (All tools incl. Wayback & BGP)</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1.5">
              Max Concurrent Tools ({settings.maxConcurrentTools})
            </label>
            <input
              type="range"
              min={1}
              max={12}
              value={settings.maxConcurrentTools}
              onChange={(e) => handleSettingPatch({ maxConcurrentTools: Number(e.target.value) })}
              className="w-full accent-sky-500"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2 text-xs">
          {(
            [
              ["autoVerify", "Verification Agent Audit"],
              ["includeWayback", "Wayback Machine Lookups"],
              ["saveReports", "Persist Reports to Disk"],
            ] as const
          ).map(([key, label]) => (
            <label
              key={key}
              className="flex items-center justify-between bg-[#090D16] border border-slate-800 rounded-lg px-3.5 py-2.5 cursor-pointer"
            >
              <span className="text-slate-300">{label}</span>
              <input
                type="checkbox"
                checked={settings[key]}
                onChange={(e) => handleSettingPatch({ [key]: e.target.checked })}
                className="accent-sky-500 w-4 h-4"
              />
            </label>
          ))}
        </div>
      </section>

      {/* Tool Confidence Calibration */}
      <section className="bg-[#0F1623] border border-slate-800/80 rounded-xl overflow-hidden">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800/80">
          <div>
            <h2 className="text-base font-semibold text-white">Tool Confidence Calibration</h2>
            <p className="text-xs text-slate-400 mt-0.5">Adjust source reliability weighting (0.10 – 2.00).</p>
          </div>
          <button
            type="button"
            onClick={handleResetWeights}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700/80 bg-[#151D2E] hover:bg-slate-800 text-xs text-slate-300"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
        </div>

        <div className="divide-y divide-slate-800/60 max-h-96 overflow-y-auto">
          {tools.map((tool) => (
            <div key={tool.id} className="flex items-center justify-between px-6 py-2.5 text-xs">
              <div>
                <p className="font-medium text-slate-200">{tool.name}</p>
                <p className="font-mono text-[10px] text-slate-500">{tool.id}</p>
              </div>
              <div className="flex items-center gap-2 font-mono">
                <button
                  type="button"
                  onClick={() => handleAdjustWeight(tool.id, -0.05)}
                  className="w-6 h-6 rounded bg-[#090D16] border border-slate-700 hover:border-sky-500 text-slate-300"
                >
                  −
                </button>
                <span className="w-12 text-center tabular-nums text-slate-100">
                  {tool.confidenceWeight.toFixed(2)}
                </span>
                <button
                  type="button"
                  onClick={() => handleAdjustWeight(tool.id, 0.05)}
                  className="w-6 h-6 rounded bg-[#090D16] border border-slate-700 hover:border-sky-500 text-slate-300"
                >
                  +
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
