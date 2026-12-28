import { useEffect, useState } from "react";
import {
  Play,
  Square,
  Upload,
  Bookmark,
  Download,
  Printer,
  ChevronDown,
  ChevronRight,
  AlertTriangle,
  ExternalLink,
  Check,
  Loader2,
  X,
  Image as ImageIcon,
  Radar,
} from "lucide-react";
import type {
  InvestigationDepth,
  InvestigationRecord,
  InvestigationTemplate,
  VerificationStatus,
} from "../../shared/types";
import { api } from "../api";
import { EntityGraph } from "../components/EntityGraph";
import {
  AgentStatusText,
  ReliabilityLabel,
  RiskLabel,
  VerificationLabel,
  formatDuration,
  formatTimestamp,
} from "../components/StatusText";

interface WorkspaceViewProps {
  record: InvestigationRecord | null;
  running: boolean;
  error: string | null;
  templates: InvestigationTemplate[];
  defaultDepth: InvestigationDepth;
  onStartText: (target: string, depth: InvestigationDepth, templateId?: string) => void;
  onStartImage: (file: File, depth: InvestigationDepth, templateId?: string) => void;
  onCancel: () => void;
  onToggleBookmark: (runId: string) => void;
  onRecordUpdated: (record: InvestigationRecord) => void;
}

type WorkspaceTab = "overview" | "findings" | "graph" | "activity" | "tools";

export function WorkspaceView({
  record,
  running,
  error,
  templates,
  defaultDepth,
  onStartText,
  onStartImage,
  onCancel,
  onToggleBookmark,
  onRecordUpdated,
}: WorkspaceViewProps) {
  const [mode, setMode] = useState<"text" | "image">("text");
  const [target, setTarget] = useState("");
  const [imageFile, setImageFile] = useState<File | null>(null);
  const [imagePreviewUrl, setImagePreviewUrl] = useState<string | null>(null);
  const [depth, setDepth] = useState<InvestigationDepth>(defaultDepth);
  const [templateId, setTemplateId] = useState<string>("");
  const [tab, setTab] = useState<WorkspaceTab>("overview");
  const [findingFilter, setFindingFilter] = useState<"all" | VerificationStatus>("all");
  const [expandedEvidence, setExpandedEvidence] = useState<Set<string>>(new Set());
  const [expandedTools, setExpandedTools] = useState<Set<string>>(new Set());
  const [notes, setNotes] = useState(record?.notes || "");
  const [savingNotes, setSavingNotes] = useState(false);
  const [savedNotesHint, setSavedNotesHint] = useState(false);

  useEffect(() => {
    setNotes(record?.notes || "");
  }, [record?.runId, record?.notes]);

  useEffect(() => {
    if (!imageFile) {
      setImagePreviewUrl(null);
      return;
    }
    const url = URL.createObjectURL(imageFile);
    setImagePreviewUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [imageFile]);

  const handleLaunch = (e: React.FormEvent) => {
    e.preventDefault();
    if (running) return;
    if (mode === "image") {
      if (!imageFile) return;
      onStartImage(imageFile, depth, templateId || undefined);
    } else {
      if (!target.trim()) return;
      onStartText(target.trim(), depth, templateId || undefined);
    }
    setTab("overview");
  };

  const handleTemplateChange = (id: string) => {
    setTemplateId(id);
    const tpl = templates.find((t) => t.id === id);
    if (!tpl) return;
    setDepth(tpl.depth);
    if (tpl.targetTypes.includes("image")) {
      setMode("image");
    } else {
      setMode("text");
    }
  };

  const handleSaveNotes = async () => {
    if (!record) return;
    setSavingNotes(true);
    setSavedNotesHint(false);
    try {
      const res = await api.saveNotes(record.runId, notes);
      onRecordUpdated({ ...record, notes: res.notes });
      setSavedNotesHint(true);
      setTimeout(() => setSavedNotesHint(false), 1800);
    } catch {
      // ignore inline
    } finally {
      setSavingNotes(false);
    }
  };

  const toggleEvidence = (id: string) => {
    setExpandedEvidence((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleTool = (key: string) => {
    setExpandedTools((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const filteredFindings = (record?.findings || []).filter(
    (f) => findingFilter === "all" || f.status === findingFilter
  );

  const evidenceMap = new Map((record?.evidence || []).map((e) => [e.id, e]));

  const completedAgents = (record?.agents || []).filter(
    (a) => a.status === "done" || a.status === "skipped" || a.status === "error"
  ).length;
  const totalAgents = record?.agents.length || 10;
  const progressPct = Math.round((completedAgents / totalAgents) * 100);

  return (
    <div className="space-y-5 animate-view">
      {/* Investigation Launcher */}
      <form onSubmit={handleLaunch} className="soc-panel rounded-2xl p-5 space-y-4 no-print">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 bg-[#070B14] border border-slate-800 rounded-xl p-1">
            <button
              type="button"
              onClick={() => setMode("text")}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
                mode === "text" ? "bg-sky-500/20 text-sky-300" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Radar className="w-3.5 h-3.5" />
              <span>Text / Multi-Target</span>
            </button>
            <button
              type="button"
              onClick={() => setMode("image")}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
                mode === "image" ? "bg-sky-500/20 text-sky-300" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <ImageIcon className="w-3.5 h-3.5" />
              <span>Image Forensics</span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <select
              value={templateId}
              onChange={(e) => handleTemplateChange(e.target.value)}
              className="bg-[#070B14] border border-slate-700/70 rounded-xl px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-sky-500"
            >
              <option value="">Auto-select Template</option>
              {templates.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>

            <div className="flex items-center gap-1 bg-[#070B14] border border-slate-800 rounded-xl p-1">
              {(["quick", "standard", "deep"] as InvestigationDepth[]).map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => setDepth(d)}
                  className={`px-3 py-1 rounded-lg text-xs capitalize transition-colors whitespace-nowrap shrink-0 ${
                    depth === d ? "bg-slate-700/80 text-white font-medium" : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {d}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row gap-3 items-stretch">
          {mode === "text" ? (
            <input
              type="text"
              placeholder="Enter IP, domain, email, username, phone, or multiple targets (e.g. example.org 8.8.8.8)"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              className="flex-1 bg-[#070B14] border border-slate-700/70 rounded-xl px-4 py-3 text-sm font-mono text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-sky-400 focus:ring-2 focus:ring-sky-500/15 transition-all"
            />
          ) : (
            <label className="flex-1 flex items-center gap-3.5 bg-[#070B14] border border-dashed border-slate-700 hover:border-sky-500/70 rounded-xl px-4 py-2.5 cursor-pointer transition-colors">
              {imagePreviewUrl ? (
                <img
                  src={imagePreviewUrl}
                  alt="Preview"
                  className="w-12 h-12 rounded-lg object-cover border border-slate-700 shrink-0"
                />
              ) : (
                <div className="w-12 h-12 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-center shrink-0">
                  <Upload className="w-4 h-4 text-sky-400" />
                </div>
              )}
              <div className="min-w-0 flex-1">
                <p className="text-xs font-mono text-slate-200 truncate">
                  {imageFile ? imageFile.name : "Upload image for EXIF + Nemotron VL analysis"}
                </p>
                <p className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                  {imageFile
                    ? `${(imageFile.size / 1024).toFixed(0)} KB · ${imageFile.type || "image"}`
                    : "JPEG, PNG, WebP, GIF, BMP (max 6 MB recommended for visual analysis)"}
                </p>
              </div>
              {imageFile && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.preventDefault();
                    setImageFile(null);
                  }}
                  className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-500 hover:text-slate-200"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
              <input
                type="file"
                accept="image/jpeg,image/png,image/webp,image/gif,image/bmp,image/tiff"
                className="hidden"
                onChange={(e) => setImageFile(e.target.files?.[0] || null)}
              />
            </label>
          )}

          {running ? (
            <button
              type="button"
              onClick={onCancel}
              className="flex items-center justify-center gap-2 px-6 py-3 rounded-xl bg-rose-500/20 border border-rose-500/40 hover:bg-rose-500/30 text-rose-300 text-sm font-medium transition-colors whitespace-nowrap shrink-0"
            >
              <Square className="w-3.5 h-3.5 fill-current" />
              <span>Cancel Run</span>
            </button>
          ) : (
            <button
              type="submit"
              disabled={mode === "text" ? !target.trim() : !imageFile}
              className="flex items-center justify-center gap-2 px-6 py-3 rounded-xl bg-sky-500 hover:bg-sky-400 text-[#070B14] text-sm font-semibold shadow-lg shadow-sky-500/15 transition-all disabled:opacity-40 whitespace-nowrap shrink-0"
            >
              <Play className="w-4 h-4 fill-current" />
              <span>Run Investigation</span>
            </button>
          )}
        </div>

        {error && (
          <div className="flex items-start gap-2.5 text-xs text-rose-300 bg-rose-500/10 border border-rose-500/25 rounded-xl px-4 py-3">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
            <p className="break-words">{error}</p>
          </div>
        )}
      </form>

      {/* Active / Selected Investigation View */}
      {!record ? (
        <div className="soc-panel rounded-2xl p-14 text-center">
          <div className="w-12 h-12 rounded-2xl bg-sky-500/10 border border-sky-500/20 flex items-center justify-center mx-auto mb-4">
            <Radar className="w-6 h-6 text-sky-400" />
          </div>
          <h3 className="text-base font-semibold text-slate-100 mb-1.5">Ready for Intelligence Collection</h3>
          <p className="text-sm text-slate-400 max-w-md mx-auto">
            Launch a target or upload an image above to watch all ten specialized agents collaborate in real time,
            audit evidence, correlate entities, and generate a structured dossier.
          </p>
        </div>
      ) : (
        <div className="space-y-5">
          {/* Header summary bar */}
          <div className="soc-panel rounded-2xl p-5 lg:p-6 print-surface">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400 mb-1.5">
                  <span className="uppercase">{record.primaryType}</span>
                  <span>·</span>
                  <span className="uppercase">{record.depth}</span>
                  <span>·</span>
                  <span
                    className={
                      record.status === "completed"
                        ? "text-emerald-400"
                        : record.status === "running"
                          ? "text-sky-400"
                          : "text-rose-400"
                    }
                  >
                    {record.status.toUpperCase()}
                  </span>
                  {record.report?.riskLevel && (
                    <>
                      <span>·</span>
                      <RiskLabel risk={record.report.riskLevel} />
                    </>
                  )}
                </div>
                <h2 className="text-xl lg:text-2xl font-semibold text-white font-mono break-all">
                  {record.title || record.rawInput}
                </h2>
                <p className="text-xs text-slate-400 mt-1 tabular-nums">
                  Started {formatTimestamp(record.startedAt)} · Duration {formatDuration(record.elapsedMs)} · Model{" "}
                  <span className="font-mono text-slate-300">{record.modelUsed}</span>
                </p>
              </div>

              <div className="flex items-center gap-2 no-print shrink-0">
                <button
                  type="button"
                  onClick={() => onToggleBookmark(record.runId)}
                  className={`flex items-center gap-1.5 px-3 py-2 rounded-lg border text-xs transition-colors whitespace-nowrap shrink-0 ${
                    record.bookmarked
                      ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                      : "border-slate-700/80 bg-[#131C2E] text-slate-300 hover:bg-slate-800"
                  }`}
                >
                  <Bookmark className="w-3.5 h-3.5" fill={record.bookmarked ? "currentColor" : "none"} />
                  <span>{record.bookmarked ? "Saved" : "Bookmark"}</span>
                </button>
                <button
                  type="button"
                  onClick={() => api.downloadExport(record.runId).catch(() => null)}
                  className="flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-700/80 bg-[#131C2E] hover:bg-slate-800 text-slate-300 text-xs transition-colors whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>JSON</span>
                </button>
                <button
                  type="button"
                  onClick={() => window.print()}
                  className="flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-700/80 bg-[#131C2E] hover:bg-slate-800 text-slate-300 text-xs transition-colors whitespace-nowrap shrink-0"
                >
                  <Printer className="w-3.5 h-3.5" />
                  <span>Print / PDF</span>
                </button>
              </div>
            </div>

            {/* Live progress bar + 10-agent status strip */}
            <div className="mt-5 pt-4 border-t border-slate-800/80 space-y-3 no-print">
              <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                <span>
                  Pipeline Progress ({completedAgents}/{totalAgents} agents finalized)
                </span>
                <span className="tabular-nums text-sky-300">{progressPct}%</span>
              </div>
              <div className="h-1.5 w-full bg-[#070B14] rounded-full overflow-hidden">
                <div
                  className={`h-full transition-all duration-300 rounded-full ${
                    record.status === "failed" ? "bg-rose-500" : "bg-gradient-to-r from-sky-500 to-emerald-400"
                  }`}
                  style={{ width: `${Math.max(record.status === "running" ? 8 : 0, progressPct)}%` }}
                />
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-5 lg:grid-cols-10 gap-2 pt-1">
                {record.agents.map((ag) => (
                  <div
                    key={ag.id}
                    title={`${ag.name}: ${ag.currentTask}`}
                    className={`rounded-lg px-2.5 py-2 border text-left transition-all ${
                      ag.status === "running"
                        ? "bg-sky-500/12 border-sky-400/50 shadow-sm shadow-sky-500/10"
                        : ag.status === "done"
                          ? "bg-emerald-500/6 border-emerald-500/25"
                          : ag.status === "error"
                            ? "bg-rose-500/10 border-rose-500/35"
                            : "bg-[#070B14] border-slate-800/80"
                    }`}
                  >
                    <p className="text-[10px] font-medium text-slate-200 truncate capitalize">{ag.id}</p>
                    <div className="mt-0.5 flex items-center gap-1">
                      {ag.status === "running" && (
                        <Loader2 className="w-2.5 h-2.5 text-sky-400 animate-spin shrink-0" />
                      )}
                      <span
                        className={`font-mono text-[9px] uppercase tracking-wider truncate ${
                          ag.status === "done"
                            ? "text-emerald-400"
                            : ag.status === "running"
                              ? "text-sky-300"
                              : ag.status === "error"
                                ? "text-rose-400"
                                : "text-slate-500"
                        }`}
                      >
                        {ag.status}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Result Tabs */}
          <div className="flex flex-wrap items-center gap-1 border-b border-slate-800/80 no-print">
            {(
              [
                ["overview", "Overview"],
                ["findings", `Findings & Evidence (${record.findings.length})`],
                ["graph", `Relationship Graph (${record.entities.length})`],
                ["activity", `Agent Log & Timeline (${record.messages.length})`],
                ["tools", `Tool Output (${record.toolResults.length})`],
              ] as Array<[WorkspaceTab, string]>
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className={`px-4 py-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                  tab === id
                    ? "border-sky-400 text-sky-300"
                    : "border-transparent text-slate-400 hover:text-slate-200"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {/* TAB: Overview */}
          {tab === "overview" && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                {[
                  { label: "Verified", value: record.stats.verifiedCount, color: "text-emerald-400" },
                  { label: "Inferred", value: record.stats.inferredCount, color: "text-amber-400" },
                  { label: "Unverified", value: record.stats.unverifiedCount, color: "text-slate-400" },
                  { label: "Entities", value: record.stats.entitiesCount, color: "text-sky-400" },
                  { label: "Evidence", value: record.stats.evidenceCount, color: "text-indigo-400" },
                  { label: "Exposures", value: record.stats.exposuresCount, color: "text-rose-400" },
                ].map((m) => (
                  <div key={m.label} className="soc-panel rounded-xl px-4 py-3.5">
                    <p className="text-[11px] text-slate-400">{m.label}</p>
                    <p className={`text-2xl font-mono font-semibold tabular-nums mt-0.5 ${m.color}`}>{m.value}</p>
                  </div>
                ))}
              </div>

              {record.report ? (
                <div className="soc-panel rounded-2xl p-6 space-y-5 print-surface">
                  <div className="grid grid-cols-1 md:grid-cols-[1fr_240px] gap-6">
                    <div>
                      <h3 className="text-xs font-mono uppercase tracking-wider text-slate-400 mb-2">
                        Executive Summary
                      </h3>
                      <p className="text-sm text-slate-200 leading-relaxed">{record.report.executiveSummary}</p>
                    </div>
                    <div className="bg-[#070B14] border border-slate-800 rounded-xl p-4">
                      <p className="text-[11px] font-mono uppercase text-slate-500 mb-1">Risk Level</p>
                      <div className="text-lg">
                        <RiskLabel risk={record.report.riskLevel} />
                      </div>
                      <p className="text-xs text-slate-400 mt-2 leading-relaxed">{record.report.riskRationale}</p>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4 border-t border-slate-800/80 pt-5 text-xs leading-relaxed">
                    <div>
                      <p className="font-mono uppercase text-[11px] text-emerald-400 mb-1.5">Verified Facts</p>
                      <p className="text-slate-300">{record.report.verifiedSummary || "No verified summary provided."}</p>
                    </div>
                    <div>
                      <p className="font-mono uppercase text-[11px] text-amber-400 mb-1.5">Inferred Clues</p>
                      <p className="text-slate-300">{record.report.inferredSummary || "No inferred summary provided."}</p>
                    </div>
                    <div>
                      <p className="font-mono uppercase text-[11px] text-slate-400 mb-1.5">Unverified / Gaps</p>
                      <p className="text-slate-300">{record.report.unverifiedSummary || "No unverified items reported."}</p>
                    </div>
                  </div>

                  {(record.report.infrastructureSummary ||
                    record.report.digitalFootprintSummary ||
                    record.report.exposureSummary) && (
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4 border-t border-slate-800/80 pt-5 text-xs leading-relaxed">
                      <div>
                        <p className="font-semibold text-slate-200 mb-1.5">Infrastructure</p>
                        <p className="text-slate-400">{record.report.infrastructureSummary || "—"}</p>
                      </div>
                      <div>
                        <p className="font-semibold text-slate-200 mb-1.5">Digital Footprint</p>
                        <p className="text-slate-400">{record.report.digitalFootprintSummary || "—"}</p>
                      </div>
                      <div>
                        <p className="font-semibold text-slate-200 mb-1.5">Exposure & Risk</p>
                        <p className="text-slate-400">{record.report.exposureSummary || "—"}</p>
                      </div>
                    </div>
                  )}

                  {record.report.keyFindings.length > 0 && (
                    <div className="border-t border-slate-800/80 pt-4">
                      <h4 className="text-xs font-mono uppercase tracking-wider text-slate-400 mb-2">Key Findings</h4>
                      <ul className="space-y-1.5 text-sm text-slate-300">
                        {record.report.keyFindings.map((kf, i) => (
                          <li key={i} className="flex items-start gap-2.5">
                            <span className="text-sky-400 font-mono text-xs mt-1">{i + 1}.</span>
                            <span>{kf}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {record.report.recommendations.length > 0 && (
                    <div className="border-t border-slate-800/80 pt-4">
                      <h4 className="text-xs font-mono uppercase tracking-wider text-slate-400 mb-2">Recommendations</h4>
                      <ul className="space-y-1.5 text-sm text-slate-300">
                        {record.report.recommendations.map((rec, i) => (
                          <li key={i} className="flex items-start gap-2">
                            <span className="text-emerald-400 mt-0.5">·</span>
                            <span>{rec}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              ) : (
                <div className="soc-panel rounded-2xl p-6 text-sm text-slate-400">
                  {running
                    ? "Agents are actively collecting and verifying public sources. The Nemotron VL dossier will appear here once auditing completes."
                    : record.error || "No report generated for this investigation."}
                </div>
              )}

              {/* Analyst Notes */}
              <div className="soc-panel rounded-2xl p-5 no-print">
                <div className="flex items-center justify-between mb-2">
                  <h3 className="text-sm font-medium text-slate-200">Analyst Notes</h3>
                  <button
                    type="button"
                    onClick={handleSaveNotes}
                    disabled={savingNotes}
                    className="flex items-center gap-1.5 text-xs text-sky-400 hover:text-sky-300 disabled:opacity-50"
                  >
                    {savedNotesHint ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : null}
                    <span>{savingNotes ? "Saving..." : savedNotesHint ? "Saved" : "Save Notes"}</span>
                  </button>
                </div>
                <textarea
                  rows={3}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Record analyst observations, follow-up leads, or triage decisions..."
                  className="w-full bg-[#070B14] border border-slate-700/70 rounded-xl px-3.5 py-2.5 text-sm text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-sky-500 resize-y"
                />
              </div>
            </div>
          )}

          {/* TAB: Findings & Evidence */}
          {tab === "findings" && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-1.5">
                {(["all", "verified", "inferred", "unverified"] as const).map((status) => (
                  <button
                    key={status}
                    type="button"
                    onClick={() => setFindingFilter(status)}
                    className={`px-3.5 py-1.5 rounded-lg text-xs capitalize transition-colors whitespace-nowrap shrink-0 ${
                      findingFilter === status
                        ? "bg-sky-500/20 text-sky-300 font-medium border border-sky-500/35"
                        : "soc-panel text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {status}
                  </button>
                ))}
              </div>

              {filteredFindings.length === 0 ? (
                <div className="soc-panel rounded-xl p-8 text-center text-sm text-slate-500">
                  No findings match this verification filter.
                </div>
              ) : (
                <div className="space-y-3">
                  {filteredFindings.map((f) => (
                    <div key={f.id} className="soc-panel rounded-xl p-4.5 space-y-2.5">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div>
                          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-500 mb-1">
                            <span>{f.id}</span>
                            <span>·</span>
                            <span className="uppercase">{f.category}</span>
                            <span>·</span>
                            <span className="capitalize">{f.agentId}</span>
                            <span>·</span>
                            <VerificationLabel status={f.status} />
                            <span>·</span>
                            <span className="tabular-nums">{Math.round(f.confidence * 100)}%</span>
                          </div>
                          <h4 className="text-sm font-semibold text-slate-100">{f.title}</h4>
                        </div>
                        <ReliabilityLabel level={f.reliability} />
                      </div>
                      <p className="text-xs text-slate-300 leading-relaxed">{f.detail}</p>

                      {f.contradiction && (
                        <div className="flex items-start gap-2 text-xs text-amber-300 bg-amber-500/10 border border-amber-500/25 rounded-lg px-3 py-2">
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-400" />
                          <span>Contradiction flagged: {f.contradiction}</span>
                        </div>
                      )}

                      {f.evidenceIds.length > 0 && (
                        <div className="pt-2.5 border-t border-slate-800/60 space-y-1.5">
                          {f.evidenceIds.map((evId) => {
                            const ev = evidenceMap.get(evId);
                            if (!ev) return null;
                            const isOpen = expandedEvidence.has(`${f.id}-${evId}`);
                            return (
                              <div key={evId} className="text-xs">
                                <button
                                  type="button"
                                  onClick={() => toggleEvidence(`${f.id}-${evId}`)}
                                  className="flex items-center gap-2 text-slate-400 hover:text-sky-300 transition-colors"
                                >
                                  {isOpen ? (
                                    <ChevronDown className="w-3.5 h-3.5" />
                                  ) : (
                                    <ChevronRight className="w-3.5 h-3.5" />
                                  )}
                                  <span className="font-mono text-sky-400">{ev.id}</span>
                                  <span>{ev.sourceName}</span>
                                  <span className="text-slate-500 truncate max-w-md">{ev.summary}</span>
                                </button>
                                {isOpen && (
                                  <div className="mt-2 ml-5 bg-[#070B14] border border-slate-800 rounded-lg p-3 space-y-2">
                                    {ev.sourceUrl && (
                                      <a
                                        href={ev.sourceUrl}
                                        target="_blank"
                                        rel="noreferrer"
                                        className="inline-flex items-center gap-1 text-[11px] font-mono text-sky-400 hover:underline break-all"
                                      >
                                        <ExternalLink className="w-3 h-3 shrink-0" />
                                        {ev.sourceUrl}
                                      </a>
                                    )}
                                    <pre className="text-[11px] font-mono text-slate-300 whitespace-pre-wrap break-all max-h-48 overflow-auto">
                                      {ev.rawSnippet}
                                    </pre>
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* TAB: Relationship Graph */}
          {tab === "graph" && <EntityGraph entities={record.entities} edges={record.edges} />}

          {/* TAB: Agent Log & Timeline */}
          {tab === "activity" && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="soc-panel rounded-xl p-5">
                <h3 className="text-sm font-semibold text-slate-100 mb-3">Inter-Agent Messages</h3>
                {record.messages.length === 0 ? (
                  <p className="text-xs text-slate-500">No agent communications recorded yet.</p>
                ) : (
                  <div className="space-y-2.5 max-h-[500px] overflow-y-auto pr-1">
                    {record.messages.map((m) => (
                      <div key={m.id} className="border-b border-slate-800/60 pb-2.5 last:border-0 text-xs">
                        <div className="flex items-center justify-between gap-2 font-mono text-[10px] text-slate-500 mb-0.5">
                          <span>
                            <span className="text-sky-400">{m.fromAgent}</span> →{" "}
                            <span className="text-slate-300">{m.toAgent}</span> · {m.kind}
                          </span>
                          <span className="tabular-nums">{formatTimestamp(m.ts)}</span>
                        </div>
                        <p className="text-slate-300 leading-relaxed">{m.message}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="soc-panel rounded-xl p-5">
                <h3 className="text-sm font-semibold text-slate-100 mb-3">Investigation Timeline</h3>
                {record.timeline.length === 0 ? (
                  <p className="text-xs text-slate-500">No timeline events recorded yet.</p>
                ) : (
                  <div className="space-y-2.5 max-h-[500px] overflow-y-auto pr-1">
                    {record.timeline.map((ev) => (
                      <div key={ev.id} className="border-b border-slate-800/60 pb-2.5 last:border-0 text-xs">
                        <div className="flex items-center justify-between gap-2 font-mono text-[10px] text-slate-500 mb-0.5">
                          <span
                            className={
                              ev.severity === "error"
                                ? "text-rose-400"
                                : ev.severity === "warning"
                                  ? "text-amber-400"
                                  : ev.severity === "success"
                                    ? "text-emerald-400"
                                    : "text-sky-400"
                            }
                          >
                            {ev.phase.toUpperCase()}
                            {ev.agentId ? ` · ${ev.agentId}` : ""}
                          </span>
                          <span className="tabular-nums">{formatTimestamp(ev.ts)}</span>
                        </div>
                        <p className="text-slate-200 font-medium">{ev.title}</p>
                        {ev.detail && <p className="text-slate-400 mt-0.5">{ev.detail}</p>}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="lg:col-span-2 soc-panel rounded-xl overflow-hidden">
                <div className="px-5 py-3 border-b border-slate-800/80">
                  <h3 className="text-sm font-semibold text-slate-100">Agent Performance Summary</h3>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="text-left text-[10px] font-mono uppercase tracking-wider text-slate-500 border-b border-slate-800/70 bg-[#070B14]/40">
                        <th className="py-2.5 px-5">Agent</th>
                        <th className="py-2.5 px-3">Status</th>
                        <th className="py-2.5 px-3">Current / Final Task</th>
                        <th className="py-2.5 px-3 text-right">Tasks</th>
                        <th className="py-2.5 px-3 text-right">Findings</th>
                        <th className="py-2.5 px-5 text-right">Duration</th>
                      </tr>
                    </thead>
                    <tbody>
                      {record.agents.map((ag) => (
                        <tr key={ag.id} className="border-b border-slate-800/50 last:border-0">
                          <td className="py-2.5 px-5 font-medium text-slate-200">{ag.name}</td>
                          <td className="py-2.5 px-3">
                            <AgentStatusText status={ag.status} />
                          </td>
                          <td className="py-2.5 px-3 text-slate-400">{ag.currentTask}</td>
                          <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-300">
                            {ag.tasksCompleted}
                          </td>
                          <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-300">
                            {ag.findingsProduced}
                          </td>
                          <td className="py-2.5 px-5 text-right font-mono tabular-nums text-slate-400">
                            {formatDuration(ag.durationMs)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* TAB: Raw Tool Output */}
          {tab === "tools" && (
            <div className="space-y-2.5">
              {record.toolResults.length === 0 ? (
                <div className="soc-panel rounded-xl p-8 text-center text-sm text-slate-500">
                  No tool executions recorded yet.
                </div>
              ) : (
                record.toolResults.map((tr, idx) => {
                  const key = `${tr.toolId}-${idx}`;
                  const isOpen = expandedTools.has(key);
                  return (
                    <div key={key} className="soc-panel rounded-xl overflow-hidden">
                      <button
                        type="button"
                        onClick={() => toggleTool(key)}
                        className="w-full flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-left hover:bg-slate-800/30 transition-colors"
                      >
                        <div className="flex items-center gap-2.5">
                          {isOpen ? (
                            <ChevronDown className="w-4 h-4 text-slate-400" />
                          ) : (
                            <ChevronRight className="w-4 h-4 text-slate-400" />
                          )}
                          <span className="text-sm font-medium text-slate-100">{tr.toolName}</span>
                          <span className="font-mono text-xs text-slate-400">{tr.target}</span>
                        </div>
                        <div className="flex items-center gap-3 text-xs font-mono">
                          <span
                            className={
                              tr.status === "ok"
                                ? "text-emerald-400"
                                : tr.status === "empty"
                                  ? "text-slate-400"
                                  : "text-rose-400"
                            }
                          >
                            {tr.status.toUpperCase()}
                          </span>
                          <span className="text-slate-500 tabular-nums">{formatDuration(tr.elapsedMs)}</span>
                        </div>
                      </button>
                      {isOpen && (
                        <div className="border-t border-slate-800/80 bg-[#070B14] p-4 space-y-2">
                          <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-slate-400">
                            <span>Source: {tr.sourceName}</span>
                            <span>·</span>
                            <ReliabilityLabel level={tr.reliability} />
                            {tr.sourceUrl && (
                              <a
                                href={tr.sourceUrl}
                                target="_blank"
                                rel="noreferrer"
                                className="text-sky-400 hover:underline inline-flex items-center gap-1"
                              >
                                <ExternalLink className="w-3 h-3" />
                                Source
                              </a>
                            )}
                          </div>
                          {tr.error && <p className="text-xs text-rose-400 font-mono">{tr.error}</p>}
                          {tr.note && <p className="text-xs text-slate-400">{tr.note}</p>}
                          <pre className="text-xs font-mono text-slate-300 overflow-auto max-h-80 whitespace-pre-wrap break-all">
                            {JSON.stringify(tr.data, null, 2)}
                          </pre>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
