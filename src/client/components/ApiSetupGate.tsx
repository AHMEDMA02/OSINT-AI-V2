import { useState } from "react";
import { KeyRound, ShieldCheck, CheckCircle2, AlertCircle, Loader2, Lock } from "lucide-react";
import { api, type NvidiaTestResult } from "../api";
import type { NvidiaStatus } from "../../shared/types";

interface ApiSetupGateProps {
  initialStatus: NvidiaStatus;
  onConfigured: (status: NvidiaStatus) => void;
}

export function ApiSetupGate({ initialStatus, onConfigured }: ApiSetupGateProps) {
  const [apiKey, setApiKey] = useState("");
  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testResult, setTestResult] = useState<NvidiaTestResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const lockedModel = initialStatus.model || "nvidia/nemotron-3.5-super-vl-120b-a12b";

  const handleTest = async () => {
    setError(null);
    setTestResult(null);
    if (!apiKey.trim()) {
      setError("Enter your NVIDIA API key before testing.");
      return;
    }
    setTesting(true);
    try {
      const res = await api.testNvidia({ apiKey: apiKey.trim() });
      setTestResult(res);
      if (!res.ok) setError(res.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to test NVIDIA connection.");
    } finally {
      setTesting(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!apiKey.trim()) {
      setError("An NVIDIA API key is required to unlock OSINT·AI.");
      return;
    }
    setSaving(true);
    try {
      const res = await api.configureNvidia({
        apiKey: apiKey.trim(),
        testNow: true,
      });
      if (res.test) setTestResult(res.test);
      onConfigured(res.status);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to verify and save NVIDIA API key.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#090D16] flex items-center justify-center p-6 relative overflow-hidden">
      <div
        className="pointer-events-none absolute inset-0 opacity-35"
        style={{
          backgroundImage:
            "radial-gradient(circle at 20% 20%, rgba(14,165,233,0.12), transparent 42%), radial-gradient(circle at 80% 80%, rgba(16,185,129,0.08), transparent 40%)",
        }}
      />

      <div className="relative w-full max-w-xl bg-[#0F1623] border border-slate-700/50 rounded-xl p-8 shadow-2xl animate-view">
        <div className="flex items-center gap-3.5 mb-7">
          <div className="w-11 h-11 rounded-lg bg-[#0F1623] border border-slate-700/60 flex items-center justify-center overflow-hidden shrink-0">
            <img src="/logo.jpg" alt="OSINT·AI" className="w-full h-full object-cover" />
          </div>
          <div>
            <h1 className="text-xl font-semibold text-white tracking-tight">OSINT·AI</h1>
            <p className="text-xs text-slate-400">Multi-Agent Open-Source Intelligence Platform</p>
          </div>
        </div>

        <div className="border-t border-slate-800/80 pt-6 mb-6">
          <div className="flex items-center gap-2 text-sky-400 text-xs font-mono uppercase tracking-wider mb-2">
            <Lock className="w-3.5 h-3.5" />
            <span>Required Provider Configuration</span>
          </div>
          <h2 className="text-lg font-medium text-slate-100 mb-1.5">Enter Your NVIDIA API Key</h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            Every specialized agent runs automatically on{" "}
            <span className="font-mono text-xs text-slate-200">{lockedModel}</span>. Just paste your NVIDIA API key
            below — the official endpoint and model are preconfigured.
          </p>
        </div>

        <form onSubmit={handleSave} className="space-y-4">
          <div>
            <label htmlFor="nvidia-api-key" className="block text-xs font-medium text-slate-300 mb-1.5">
              NVIDIA API Key
            </label>
            <div className="relative">
              <KeyRound className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="nvidia-api-key"
                type="password"
                autoComplete="off"
                spellCheck={false}
                placeholder="nvapi-..."
                value={apiKey}
                onChange={(e) => {
                  setApiKey(e.target.value);
                  setTestResult(null);
                  setError(null);
                }}
                className="w-full bg-[#090D16] border border-slate-700/70 rounded-lg pl-10 pr-4 py-2.5 text-sm font-mono text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-sky-500 transition-colors"
              />
            </div>
          </div>

          {testResult?.ok && (
            <div className="flex items-start gap-2.5 text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 rounded-lg px-3.5 py-2.5">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
              <div className="space-y-0.5 min-w-0">
                <p className="font-medium">Connection verified</p>
                <p className="text-emerald-200/80 font-mono tabular-nums break-words">{testResult.message}</p>
                <p className="text-[11px] font-mono text-emerald-200/60 tabular-nums">
                  finish_reason: {testResult.finishReason || "stop"}
                  {testResult.tokensUsed != null ? ` · tokens: ${testResult.tokensUsed}` : ""}
                  {testResult.reasoningReturned ? " · reasoning separated" : ""}
                </p>
              </div>
            </div>
          )}

          {error && (
            <div className="flex items-start gap-2.5 text-xs text-rose-300 bg-rose-500/10 border border-rose-500/25 rounded-lg px-3.5 py-2.5">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
              <p>{error}</p>
            </div>
          )}

          <div className="flex flex-col sm:flex-row gap-3 pt-2">
            <button
              type="button"
              onClick={handleTest}
              disabled={testing || saving}
              className="flex-1 flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg border border-slate-700/80 bg-[#151D2E] hover:bg-slate-800 text-slate-200 text-sm font-medium transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {testing ? <Loader2 className="w-4 h-4 animate-spin" /> : <ShieldCheck className="w-4 h-4 text-sky-400" />}
              <span>{testing ? "Testing..." : "Test Connection"}</span>
            </button>

            <button
              type="submit"
              disabled={saving || testing || !apiKey.trim()}
              className="flex-1 flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-[#090D16] text-sm font-semibold transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
              <span>{saving ? "Verifying..." : "Save & Enter Platform"}</span>
            </button>
          </div>
        </form>

        <p className="mt-6 pt-4 border-t border-slate-800/70 text-[11px] text-slate-500 leading-relaxed">
          Privacy guarantee: Your API key is stored strictly in server memory for this session. It is never
          written to disk, browser storage, logs, or exported reports. You can replace or clear it anytime in Settings.
        </p>
      </div>
    </div>
  );
}
