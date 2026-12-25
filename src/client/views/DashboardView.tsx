import { useState } from "react";
import {
  ArrowRight,
  ArrowUpRight,
  Bookmark,
  CheckCircle2,
  Globe,
  Image as ImageIcon,
  Mail,
  Network,
  Phone,
  Play,
  Radar,
  Server,
  ShieldAlert,
  User,
  Wrench,
} from "lucide-react";
import { Bar, BarChart, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { InvestigationDepth, InvestigationTemplate } from "../../shared/types";
import type { DashboardMetrics } from "../api";
import { RiskLabel, formatDuration, formatTimestamp } from "../components/StatusText";

interface DashboardViewProps {
  metrics: DashboardMetrics | null;
  templates: InvestigationTemplate[];
  onQuickLaunch: (target: string, depth?: InvestigationDepth, templateId?: string) => void;
  onOpenInvestigation: (runId: string) => void;
  onToggleBookmark: (runId: string) => void;
  onNavigate: (view: "dashboard" | "workspace" | "agents" | "tools" | "reports" | "settings") => void;
}

const RISK_COLORS: Record<string, string> = {
  LOW: "#34d399",
  MEDIUM: "#fbbf24",
  HIGH: "#fb923c",
  CRITICAL: "#f43f5e",
  UNKNOWN: "#64748b",
};

const QUICK_EXAMPLES = [
  { label: "Domain", value: "example.org", icon: Globe },
  { label: "IP", value: "8.8.8.8", icon: Server },
  { label: "Email", value: "security@example.com", icon: Mail },
  { label: "Username", value: "torvalds", icon: User },
  { label: "Phone", value: "+14155550100", icon: Phone },
];

export function DashboardView({
  metrics,
  templates,
  onQuickLaunch,
  onOpenInvestigation,
  onToggleBookmark,
  onNavigate,
}: DashboardViewProps) {
  const [target, setTarget] = useState("");

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!target.trim()) return;
    onQuickLaunch(target.trim());
    setTarget("");
  };

  const verificationData = [
    { name: "Verified", value: metrics?.totalVerified || 0, fill: "#34d399" },
    { name: "Inferred", value: metrics?.totalInferred || 0, fill: "#fbbf24" },
    { name: "Unverified", value: metrics?.totalUnverified || 0, fill: "#64748b" },
  ];

  const typeData = Object.entries(metrics?.byType || {}).map(([name, count]) => ({
    name: name.toUpperCase(),
    count,
  }));

  const riskData = Object.entries(metrics?.byRisk || {})
    .filter(([, count]) => count > 0)
    .map(([name, value]) => ({ name, value, fill: RISK_COLORS[name] || "#64748b" }));

  const totalVerCount =
    (metrics?.totalVerified || 0) + (metrics?.totalInferred || 0) + (metrics?.totalUnverified || 0);

  return (
    <div className="space-y-6 animate-view">
      {/* Command Hero */}
      <section className="soc-panel rounded-2xl p-6 lg:p-7 relative overflow-hidden">
        <div
          className="pointer-events-none absolute -top-24 -right-24 w-72 h-72 rounded-full opacity-25 blur-3xl"
          style={{ background: "radial-gradient(circle, #38bdf8 0%, transparent 70%)" }}
        />

        <div className="relative flex flex-col lg:flex-row lg:items-end justify-between gap-4">
          <div className="max-w-2xl">
            <p className="font-mono text-[11px] uppercase tracking-[0.16em] text-sky-400 mb-2">
              Command Console
            </p>
            <h2 className="text-xl lg:text-2xl font-semibold text-white tracking-tight mb-1.5">
              Start a Multi-Agent Investigation
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Enter a domain, IP, email, username, phone number, or upload an image in the workspace. The Orchestrator
              coordinates specialized agents powered exclusively by NVIDIA Nemotron VL.
            </p>
          </div>

          <div className="flex items-center gap-4 text-xs font-mono text-slate-400 shrink-0 tabular-nums">
            <div className="text-right">
              <p className="text-lg font-semibold text-white leading-none">{metrics?.agentCount || 10}</p>
              <p className="text-[10px] uppercase tracking-wider text-slate-500 mt-1">Agents</p>
            </div>
            <div className="w-px h-7 bg-slate-800" />
            <div className="text-right">
              <p className="text-lg font-semibold text-white leading-none">{metrics?.toolCount || 19}</p>
              <p className="text-[10px] uppercase tracking-wider text-slate-500 mt-1">Real Tools</p>
            </div>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="relative mt-6 flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Radar className="w-4 h-4 text-sky-400/80 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              placeholder="example.org, 8.8.8.8, security@example.com, torvalds, +14155550100"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              className="w-full bg-[#070B14] border border-slate-700/70 rounded-xl pl-11 pr-4 py-3 text-sm font-mono text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-sky-400 focus:ring-2 focus:ring-sky-500/15 transition-all"
            />
          </div>
          <button
            type="submit"
            disabled={!target.trim()}
            className="flex items-center justify-center gap-2 px-6 py-3 rounded-xl bg-sky-500 hover:bg-sky-400 text-[#070B14] text-sm font-semibold shadow-lg shadow-sky-500/15 transition-all disabled:opacity-40 whitespace-nowrap shrink-0"
          >
            <Play className="w-4 h-4 fill-current" />
            <span>Launch Investigation</span>
          </button>
        </form>

        <div className="relative mt-4 flex flex-wrap items-center gap-2 text-xs">
          <span className="text-slate-500 font-mono text-[11px] mr-1">Try:</span>
          {QUICK_EXAMPLES.map((ex) => {
            const Icon = ex.icon;
            return (
              <button
                key={ex.label}
                type="button"
                onClick={() => setTarget(ex.value)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-[#070B14]/80 border border-slate-800 hover:border-sky-500/40 text-slate-300 hover:text-sky-200 font-mono text-[11px] transition-colors whitespace-nowrap shrink-0"
              >
                <Icon className="w-3 h-3 text-slate-500" />
                <span>{ex.value}</span>
              </button>
            );
          })}
          <button
            type="button"
            onClick={() => onNavigate("workspace")}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-[#070B14]/80 border border-slate-800 hover:border-sky-500/40 text-sky-300 font-mono text-[11px] transition-colors whitespace-nowrap shrink-0"
          >
            <ImageIcon className="w-3 h-3" />
            <span>Image Forensics</span>
          </button>
        </div>
      </section>

      {/* Primary KPI row */}
      <section className="grid grid-cols-2 lg:grid-cols-5 gap-3.5">
        {[
          {
            label: "Investigations",
            value: metrics?.totalInvestigations ?? 0,
            icon: Radar,
            color: "text-sky-400",
            accent: "bg-sky-500/60",
          },
          {
            label: "Entities Mapped",
            value: metrics?.totalEntities ?? 0,
            icon: Network,
            color: "text-indigo-400",
            accent: "bg-indigo-500/60",
          },
          {
            label: "Verified Findings",
            value: metrics?.totalVerified ?? 0,
            icon: CheckCircle2,
            color: "text-emerald-400",
            accent: "bg-emerald-500/60",
          },
          {
            label: "Exposures Flagged",
            value: metrics?.totalExposures ?? 0,
            icon: ShieldAlert,
            color: "text-rose-400",
            accent: "bg-rose-500/60",
          },
          {
            label: "Tool Executions",
            value: metrics?.totalToolsRun ?? 0,
            icon: Wrench,
            color: "text-amber-400",
            accent: "bg-amber-500/60",
          },
        ].map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div
              key={kpi.label}
              className="soc-panel rounded-xl px-4 py-4 relative overflow-hidden flex flex-col justify-between"
            >
              <div className={`absolute top-0 left-0 right-0 h-px ${kpi.accent}`} />
              <div className="flex items-center justify-between text-slate-400 mb-3">
                <span className="text-xs font-medium">{kpi.label}</span>
                <Icon className={`w-4 h-4 ${kpi.color}`} />
              </div>
              <p className="text-2xl lg:text-[26px] font-semibold text-white font-mono tabular-nums tracking-tight">
                {kpi.value}
              </p>
            </div>
          );
        })}
      </section>

      {/* Analytics charts */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="soc-panel rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-medium text-slate-100">Findings by Verification</h3>
            <span className="text-[11px] font-mono text-slate-500 tabular-nums">{totalVerCount} total</span>
          </div>
          {totalVerCount === 0 ? (
            <p className="text-xs text-slate-500 h-44 flex items-center justify-center">
              Run an investigation to populate verification breakdown.
            </p>
          ) : (
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={verificationData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                  <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fill: "#64748b", fontSize: 11 }} axisLine={false} tickLine={false} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      background: "#070B14",
                      border: "1px solid rgba(148,163,184,0.22)",
                      borderRadius: 10,
                      fontSize: 12,
                    }}
                    cursor={{ fill: "rgba(148,163,184,0.06)" }}
                  />
                  <Bar dataKey="value" radius={[6, 6, 0, 0]}>
                    {verificationData.map((entry) => (
                      <Cell key={entry.name} fill={entry.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="soc-panel rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-medium text-slate-100">Targets Investigated</h3>
            <span className="text-[11px] font-mono text-slate-500 tabular-nums">{typeData.length} types</span>
          </div>
          {typeData.length === 0 ? (
            <p className="text-xs text-slate-500 h-44 flex items-center justify-center">
              No completed target history yet.
            </p>
          ) : (
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={typeData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                  <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 10 }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fill: "#64748b", fontSize: 11 }} axisLine={false} tickLine={false} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      background: "#070B14",
                      border: "1px solid rgba(148,163,184,0.22)",
                      borderRadius: 10,
                      fontSize: 12,
                    }}
                    cursor={{ fill: "rgba(148,163,184,0.06)" }}
                  />
                  <Bar dataKey="count" fill="#38bdf8" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="soc-panel rounded-xl p-5">
          <h3 className="text-sm font-medium text-slate-100 mb-4">Risk Distribution</h3>
          {riskData.length === 0 ? (
            <p className="text-xs text-slate-500 h-44 flex items-center justify-center">
              No risk assessments recorded yet.
            </p>
          ) : (
            <div className="h-44 flex items-center">
              <ResponsiveContainer width="58%" height="100%">
                <PieChart>
                  <Pie data={riskData} dataKey="value" nameKey="name" innerRadius={42} outerRadius={64} stroke="none" paddingAngle={2}>
                    {riskData.map((entry) => (
                      <Cell key={entry.name} fill={entry.fill} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      background: "#070B14",
                      border: "1px solid rgba(148,163,184,0.22)",
                      borderRadius: 10,
                      fontSize: 12,
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className="space-y-2 text-xs flex-1 pl-2">
                {riskData.map((r) => (
                  <div key={r.name} className="flex items-center justify-between">
                    <span className="flex items-center gap-2 text-slate-300">
                      <span className="w-2 h-2 rounded-full" style={{ backgroundColor: r.fill }} />
                      {r.name}
                    </span>
                    <span className="font-mono text-slate-400 tabular-nums">{r.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Investigation Templates */}
      <section>
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-slate-100">Investigation Templates</h3>
          <button
            type="button"
            onClick={() => onNavigate("workspace")}
            className="text-xs text-sky-400 hover:text-sky-300 flex items-center gap-1 font-medium"
          >
            <span>Open Workspace</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5">
          {templates.map((tpl) => (
            <button
              key={tpl.id}
              type="button"
              onClick={() =>
                tpl.targetTypes.includes("image")
                  ? onNavigate("workspace")
                  : onQuickLaunch(tpl.exampleTarget, tpl.depth, tpl.id)
              }
              className="text-left soc-panel soc-panel-hover rounded-xl p-4.5 group flex flex-col justify-between"
            >
              <div>
                <div className="flex items-start justify-between gap-2 mb-1.5">
                  <h4 className="text-sm font-semibold text-slate-100 group-hover:text-sky-300 transition-colors">
                    {tpl.name}
                  </h4>
                  <ArrowUpRight className="w-4 h-4 text-slate-600 group-hover:text-sky-400 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 transition-all shrink-0" />
                </div>
                <p className="text-xs text-slate-400 leading-relaxed mb-3.5">{tpl.description}</p>
              </div>
              <div className="pt-2.5 border-t border-slate-800/70 flex items-center justify-between text-[11px] font-mono text-slate-500">
                <span className="truncate">{tpl.focusAgents.length} agents · {tpl.depth}</span>
                <span className="text-slate-400 truncate max-w-[140px]">{tpl.exampleTarget}</span>
              </div>
            </button>
          ))}
        </div>
      </section>

      {/* Recent Investigations */}
      <section className="soc-panel rounded-xl overflow-hidden">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-800/80">
          <h3 className="text-sm font-semibold text-slate-100">Recent Investigations</h3>
          <button
            type="button"
            onClick={() => onNavigate("reports")}
            className="text-xs text-sky-400 hover:text-sky-300 font-medium"
          >
            View Archive
          </button>
        </div>
        {!metrics?.recent?.length ? (
          <div className="p-10 text-center text-sm text-slate-500">
            No investigations saved yet. Launch a target above to create your first dossier.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-[11px] font-mono uppercase tracking-wider text-slate-500 border-b border-slate-800/70 bg-[#070B14]/40">
                  <th className="py-2.5 px-5 font-medium">Target</th>
                  <th className="py-2.5 px-3 font-medium">Type</th>
                  <th className="py-2.5 px-3 font-medium">Risk</th>
                  <th className="py-2.5 px-3 font-medium">Findings</th>
                  <th className="py-2.5 px-3 font-medium">Duration</th>
                  <th className="py-2.5 px-3 font-medium">Started</th>
                  <th className="py-2.5 px-5 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {metrics.recent.map((inv) => (
                  <tr
                    key={inv.runId}
                    className="border-b border-slate-800/50 last:border-0 hover:bg-slate-800/25 transition-colors"
                  >
                    <td className="py-3 px-5 font-mono text-xs text-slate-100">{inv.primaryTarget}</td>
                    <td className="py-3 px-3 text-xs text-slate-400 uppercase font-mono">{inv.primaryType}</td>
                    <td className="py-3 px-3">
                      <RiskLabel risk={inv.riskLevel} />
                    </td>
                    <td className="py-3 px-3 text-xs font-mono text-slate-300 tabular-nums">
                      {inv.stats?.verifiedCount ?? 0}V / {inv.stats?.inferredCount ?? 0}I / {inv.stats?.unverifiedCount ?? 0}U
                    </td>
                    <td className="py-3 px-3 text-xs font-mono text-slate-400 tabular-nums">
                      {formatDuration(inv.elapsedMs)}
                    </td>
                    <td className="py-3 px-3 text-xs text-slate-400 tabular-nums">
                      {formatTimestamp(inv.startedAt)}
                    </td>
                    <td className="py-3 px-5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onToggleBookmark(inv.runId)}
                        className={`p-1 mr-2 inline-flex align-middle transition-colors ${
                          inv.bookmarked ? "text-amber-400" : "text-slate-600 hover:text-slate-300"
                        }`}
                        title="Toggle bookmark"
                      >
                        <Bookmark className="w-3.5 h-3.5" fill={inv.bookmarked ? "currentColor" : "none"} />
                      </button>
                      <button
                        type="button"
                        onClick={() => onOpenInvestigation(inv.runId)}
                        className="text-xs text-sky-400 hover:text-sky-300 font-medium"
                      >
                        Open
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
