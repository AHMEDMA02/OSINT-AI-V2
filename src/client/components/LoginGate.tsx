import { useState, type FormEvent } from "react";
import { Lock, Loader2, AlertCircle, ArrowRight } from "lucide-react";
import { api, setAuthToken } from "../api";

interface LoginGateProps {
  onAuthenticated: () => void;
}

export function LoginGate({ onAuthenticated }: LoginGateProps) {
  const [token, setToken] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const cleaned = token.trim();
    if (!cleaned) {
      setError("Enter your workspace access token.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const res = await api.login(cleaned);
      if (res.sessionToken) {
        setAuthToken(res.sessionToken);
      }
      setToken("");
      onAuthenticated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100 flex items-center justify-center p-6">
      <div className="w-full max-w-md soc-panel rounded-2xl p-7 shadow-2xl shadow-black/40">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-11 h-11 rounded-xl bg-[#0F1623] border border-sky-500/30 flex items-center justify-center overflow-hidden shrink-0">
            <img src="/logo.jpg" alt="OSINT·AI" className="w-full h-full object-cover" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-white tracking-tight">OSINT·AI</h1>
            <p className="text-[11px] font-mono text-sky-400/90 uppercase tracking-[0.14em]">
              Protected Workspace
            </p>
          </div>
        </div>

        <p className="text-sm text-slate-400 leading-relaxed mb-5">
          Enter your workspace access token (<code className="font-mono text-xs text-slate-200">APP_ACCESS_TOKEN</code>) to access investigations, tools, and provider settings.
        </p>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="access-token" className="block text-xs font-medium text-slate-300 mb-1.5">
              Access Token
            </label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="access-token"
                type="password"
                autoComplete="current-password"
                autoFocus
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Paste workspace access token"
                className="w-full bg-[#070B14] border border-slate-700/80 rounded-xl pl-10 pr-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-sky-500"
              />
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200"
            >
              <AlertCircle className="w-4 h-4 shrink-0 text-rose-400 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full flex items-center justify-center gap-2 rounded-xl bg-sky-500 hover:bg-sky-400 disabled:opacity-60 text-[#090D16] font-semibold text-sm py-2.5 transition-colors"
          >
            {submitting ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Verifying...</span>
              </>
            ) : (
              <>
                <span>Unlock Workspace</span>
                <ArrowRight className="w-4 h-4" />
              </>
            )}
          </button>
        </form>

        <p className="mt-5 text-[11px] text-slate-500 leading-relaxed">
          Your session token stays in memory for this tab only and is never stored in browser storage or cookies.
        </p>
      </div>
    </div>
  );
}
