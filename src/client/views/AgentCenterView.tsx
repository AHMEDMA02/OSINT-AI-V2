import { ArrowRight, Cpu } from "lucide-react";
import type { AgentSnapshot } from "../../shared/types";
import { AgentStatusText, formatDuration } from "../components/StatusText";

interface AgentCenterViewProps {
  agentDefs: Array<Omit<AgentSnapshot, "status" | "currentTask" | "tasksCompleted" | "findingsProduced" | "durationMs" | "errors" | "warnings">>;
  liveAgents: AgentSnapshot[] | null;
  modelName: string;
}

const PIPELINE_STAGES = [
  { label: "Stage 1", title: "Orchestrator", desc: "Target parsing & plan" },
  { label: "Stage 2", title: "6 Specialists", desc: "Parallel recon wave" },
  { label: "Stage 3", title: "Correlation", desc: "Entity graph synthesis" },
  { label: "Stage 4", title: "Verification", desc: "Evidence & contradiction audit" },
  { label: "Stage 5", title: "Reporting", desc: "Structured dossier" },
];

export function AgentCenterView({ agentDefs, liveAgents, modelName }: AgentCenterViewProps) {
  const agents = liveAgents?.length
    ? liveAgents
    : agentDefs.map((d) => ({
        ...d,
        status: "idle" as const,
        currentTask: "Standby",
        tasksCompleted: 0,
        findingsProduced: 0,
        durationMs: 0,
        errors: [],
        warnings: [],
      }));

  return (
    <div className="space-y-6 animate-view">
      <div className="bg-[#0F1623] border border-slate-800/80 rounded-xl p-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-5">
          <div>
            <h2 className="text-lg font-semibold text-white">Multi-Agent Architecture</h2>
            <p className="text-sm text-slate-400">
              Ten specialized agents collaborating on a shared context with deduplicated tool calls and evidence auditing.
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs font-mono text-sky-300 bg-[#090D16] border border-slate-800 px-3 py-2 rounded-lg shrink-0">
            <Cpu className="w-3.5 h-3.5 text-sky-400" />
            <span>{modelName}</span>
          </div>
        </div>

        {/* Clean orchestration pipeline diagram */}
        <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
          {PIPELINE_STAGES.map((stage, i) => (
            <div key={stage.label} className="relative bg-[#090D16] border border-slate-800/80 rounded-lg p-3.5">
              <p className="font-mono text-[10px] uppercase tracking-wider text-sky-400 mb-1">{stage.label}</p>
              <p className="text-sm font-medium text-slate-100">{stage.title}</p>
              <p className="text-xs text-slate-500 mt-0.5">{stage.desc}</p>
              {i < PIPELINE_STAGES.length - 1 && (
                <ArrowRight className="hidden md:block w-3.5 h-3.5 text-slate-600 absolute -right-2.5 top-1/2 -translate-y-1/2 z-10 bg-[#0F1623] rounded-full" />
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Detailed agent roster */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {agents.map((ag) => (
          <div key={ag.id} className="bg-[#0F1623] border border-slate-800/80 rounded-xl p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-start justify-between gap-3 mb-2">
                <div>
                  <h3 className="text-sm font-semibold text-slate-100">{ag.name}</h3>
                  <p className="text-xs text-slate-400">{ag.role}</p>
                </div>
                <AgentStatusText status={ag.status} />
              </div>

              <ul className="mt-3 space-y-1.5 text-xs text-slate-300">
                {ag.responsibilities.map((r) => (
                  <li key={r} className="flex items-start gap-2">
                    <span className="text-slate-600 mt-0.5">·</span>
                    <span>{r}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="mt-4 pt-3 border-t border-slate-800/70 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
              <span className="text-slate-400 truncate max-w-[240px]">{ag.currentTask}</span>
              <span className="text-slate-500 tabular-nums">
                {ag.tasksCompleted} tasks · {ag.findingsProduced} findings · {formatDuration(ag.durationMs)}
              </span>
            </div>

            {(ag.errors.length > 0 || ag.warnings.length > 0) && (
              <div className="mt-2.5 space-y-1 text-xs">
                {ag.errors.slice(0, 2).map((err, idx) => (
                  <p key={idx} className="text-rose-400 font-mono truncate">{err}</p>
                ))}
                {ag.warnings.slice(0, 2).map((w, idx) => (
                  <p key={idx} className="text-amber-400 font-mono truncate">{w}</p>
                ))}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
