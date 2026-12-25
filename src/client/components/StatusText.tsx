import type { AgentStatus, ReliabilityLevel, RiskLevel, VerificationStatus } from "../../shared/types";

export function VerificationLabel({ status }: { status: VerificationStatus }) {
  const color =
    status === "verified"
      ? "text-emerald-400"
      : status === "inferred"
        ? "text-amber-400"
        : "text-slate-400";
  const label = status === "verified" ? "Verified" : status === "inferred" ? "Inferred" : "Unverified";
  return <span className={`font-mono text-[11px] uppercase tracking-wider font-medium ${color}`}>{label}</span>;
}

export function RiskLabel({ risk }: { risk: RiskLevel }) {
  const color =
    risk === "CRITICAL"
      ? "text-rose-400"
      : risk === "HIGH"
        ? "text-orange-400"
        : risk === "MEDIUM"
          ? "text-amber-400"
          : risk === "LOW"
            ? "text-emerald-400"
            : "text-slate-400";
  return <span className={`font-mono text-[11px] uppercase tracking-wider font-semibold ${color}`}>{risk}</span>;
}

export function ReliabilityLabel({ level }: { level: ReliabilityLevel }) {
  const color =
    level === "high" ? "text-sky-400" : level === "medium" ? "text-amber-300" : "text-slate-400";
  return <span className={`font-mono text-[11px] uppercase tracking-wider ${color}`}>{level} reliability</span>;
}

export function AgentStatusText({ status }: { status: AgentStatus }) {
  const meta: Record<AgentStatus, { label: string; cls: string }> = {
    idle: { label: "Idle", cls: "text-slate-400" },
    queued: { label: "Queued", cls: "text-sky-300" },
    running: { label: "Running", cls: "text-sky-400" },
    done: { label: "Done", cls: "text-emerald-400" },
    error: { label: "Error", cls: "text-rose-400" },
    skipped: { label: "Skipped", cls: "text-slate-500" },
  };
  const info = meta[status] || meta.idle;
  return <span className={`font-mono text-[11px] uppercase tracking-wider font-medium ${info.cls}`}>{info.label}</span>;
}

export function formatDuration(ms?: number | null): string {
  if (!ms || ms < 0) return "—";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

export function formatTimestamp(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
