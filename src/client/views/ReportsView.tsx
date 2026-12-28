import { useMemo, useState } from "react";
import { Bookmark, Download, Printer, Search, Trash2, Link2, ExternalLink } from "lucide-react";
import type { InvestigationRecord, RiskLevel } from "../../shared/types";
import { api, type InvestigationSummary } from "../api";
import { ReliabilityLabel, RiskLabel, VerificationLabel, formatDuration, formatTimestamp } from "../components/StatusText";

interface ReportsViewProps {
  summaries: InvestigationSummary[];
  selectedRecord: InvestigationRecord | null;
  onSelect: (runId: string) => void;
  onToggleBookmark: (runId: string) => void;
  onDelete: (runId: string) => void;
  onOpenInWorkspace: (runId: string) => void;
}

export function ReportsView({
  summaries,
  selectedRecord,
  onSelect,
  onToggleBookmark,
  onDelete,
  onOpenInWorkspace,
}: ReportsViewProps) {
  const [search, setSearch] = useState("");
  const [onlyBookmarked, setOnlyBookmarked] = useState(false);
  const [riskFilter, setRiskFilter] = useState<"ALL" | RiskLevel>("ALL");

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return summaries.filter((s) => {
      if (onlyBookmarked && !s.bookmarked) return false;
      if (riskFilter !== "ALL" && s.riskLevel !== riskFilter) return false;
      if (!q) return true;
      return (
        s.primaryTarget.toLowerCase().includes(q) ||
        s.title.toLowerCase().includes(q) ||
        s.primaryType.toLowerCase().includes(q)
      );
    });
  }, [summaries, search, onlyBookmarked, riskFilter]);

  return (
    <div className="grid grid-cols-1 xl:grid-cols-[340px_1fr] gap-5 animate-view">
      {/* Left archive list */}
      <aside className="bg-[#0F1623] border border-slate-800/80 rounded-xl flex flex-col overflow-hidden max-h-[82vh] no-print">
        <div className="p-4 border-b border-slate-800/80 space-y-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search archive..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full bg-[#090D16] border border-slate-700/70 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-sky-500"
            />
          </div>
          <div className="flex items-center gap-2">
            <select
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value as any)}
              className="flex-1 bg-[#090D16] border border-slate-700/70 rounded-lg px-2.5 py-1.5 text-xs text-slate-300"
            >
              <option value="ALL">All Risks</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
            <button
              type="button"
              onClick={() => setOnlyBookmarked((v) => !v)}
              className={`px-2.5 py-1.5 rounded-lg border text-xs flex items-center gap-1 whitespace-nowrap shrink-0 ${
                onlyBookmarked
                  ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                  : "border-slate-700/70 bg-[#090D16] text-slate-400"
              }`}
            >
              <Bookmark className="w-3 h-3" fill={onlyBookmarked ? "currentColor" : "none"} />
              <span>Saved</span>
            </button>
          </div>
        </div>

        <div className="overflow-y-auto divide-y divide-slate-800/60">
          {filtered.length === 0 ? (
            <p className="p-6 text-xs text-slate-500 text-center">No saved reports match your filter.</p>
          ) : (
            filtered.map((s) => {
              const active = selectedRecord?.runId === s.runId;
              return (
                <button
                  key={s.runId}
                  type="button"
                  onClick={() => onSelect(s.runId)}
                  className={`w-full text-left p-4 transition-colors ${
                    active ? "bg-[#151D2E]" : "hover:bg-slate-800/30"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <p className="font-mono text-xs font-medium text-slate-100 truncate">{s.primaryTarget}</p>
                    <RiskLabel risk={s.riskLevel} />
                  </div>
                  <p className="text-[11px] text-slate-400 mt-1 tabular-nums">
                    {s.primaryType.toUpperCase()} · {formatTimestamp(s.startedAt)} · {formatDuration(s.elapsedMs)}
                  </p>
                  <p className="text-[11px] font-mono text-slate-500 mt-1 tabular-nums">
                    {s.stats?.verifiedCount ?? 0}V / {s.stats?.inferredCount ?? 0}I / {s.stats?.unverifiedCount ?? 0}U
                  </p>
                </button>
              );
            })
          )}
        </div>
      </aside>

      {/* Dossier Viewer */}
      <section className="space-y-4">
        {!selectedRecord ? (
          <div className="bg-[#0F1623] border border-slate-800/80 rounded-xl p-12 text-center text-sm text-slate-400">
            Select an investigation from the archive to view the full intelligence dossier.
          </div>
        ) : (
          <article className="bg-[#0F1623] border border-slate-800/80 rounded-xl p-6 sm:p-8 space-y-6 print-surface">
            {/* Dossier header */}
            <header className="flex flex-col md:flex-row md:items-start justify-between gap-4 border-b border-slate-800/80 pb-5">
              <div>
                <p className="font-mono text-[11px] uppercase tracking-wider text-sky-400 mb-1">
                  Intelligence Dossier · Run {selectedRecord.runId}
                </p>
                <h2 className="text-2xl font-semibold text-white font-mono break-all">
                  {selectedRecord.title || selectedRecord.primaryTarget}
                </h2>
                <p className="text-xs text-slate-400 mt-1.5 tabular-nums">
                  {selectedRecord.primaryType.toUpperCase()} · Depth: {selectedRecord.depth} · Generated{" "}
                  {formatTimestamp(selectedRecord.report?.generatedAt || selectedRecord.finishedAt || selectedRecord.startedAt)}
                  {" · "}Model: <span className="font-mono text-slate-300">{selectedRecord.modelUsed}</span>
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 no-print shrink-0">
                <button
                  type="button"
                  onClick={() => onOpenInWorkspace(selectedRecord.runId)}
                  className="px-3 py-1.5 rounded-lg border border-slate-700/80 bg-[#151D2E] hover:bg-slate-800 text-xs text-slate-200 whitespace-nowrap shrink-0"
                >
                  Open Graph
                </button>
                <button
                  type="button"
                  onClick={() => onToggleBookmark(selectedRecord.runId)}
                  className={`p-2 rounded-lg border ${
                    selectedRecord.bookmarked
                      ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                      : "border-slate-700/80 bg-[#151D2E] text-slate-400 hover:text-slate-200"
                  }`}
                  title="Toggle bookmark"
                >
                  <Bookmark className="w-3.5 h-3.5" fill={selectedRecord.bookmarked ? "currentColor" : "none"} />
                </button>
                <button
                  type="button"
                  onClick={() => api.downloadExport(selectedRecord.runId).catch(() => null)}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700/80 bg-[#151D2E] hover:bg-slate-800 text-xs text-slate-200 whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export JSON</span>
                </button>
                <button
                  type="button"
                  onClick={() => window.print()}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-[#090D16] text-xs font-semibold whitespace-nowrap shrink-0"
                >
                  <Printer className="w-3.5 h-3.5" />
                  <span>Print / PDF</span>
                </button>
                <button
                  type="button"
                  onClick={() => onDelete(selectedRecord.runId)}
                  className="p-2 rounded-lg border border-rose-500/30 bg-rose-500/10 hover:bg-rose-500/20 text-rose-300"
                  title="Delete investigation"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            </header>

            {selectedRecord.report ? (
              <>
                <div className="grid grid-cols-1 md:grid-cols-[1fr_240px] gap-6">
                  <div>
                    <h3 className="text-xs font-mono uppercase tracking-wider text-slate-400 mb-2">Executive Summary</h3>
                    <p className="text-sm text-slate-200 leading-relaxed">{selectedRecord.report.executiveSummary}</p>
                  </div>
                  <div className="bg-[#090D16] border border-slate-800 rounded-xl p-4">
                    <p className="text-[11px] font-mono uppercase text-slate-500 mb-1">Risk Assessment</p>
                    <div className="text-lg">
                      <RiskLabel risk={selectedRecord.report.riskLevel} />
                    </div>
                    <p className="text-xs text-slate-400 mt-2 leading-relaxed">{selectedRecord.report.riskRationale}</p>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 border-t border-slate-800/80 pt-5 text-xs leading-relaxed">
                  <div>
                    <h4 className="font-mono uppercase text-[11px] text-emerald-400 mb-1.5">Verified Intelligence</h4>
                    <p className="text-slate-300">{selectedRecord.report.verifiedSummary || "None recorded."}</p>
                  </div>
                  <div>
                    <h4 className="font-mono uppercase text-[11px] text-amber-400 mb-1.5">Inferred Information</h4>
                    <p className="text-slate-300">{selectedRecord.report.inferredSummary || "None recorded."}</p>
                  </div>
                  <div>
                    <h4 className="font-mono uppercase text-[11px] text-slate-400 mb-1.5">Unverified / Uncertain</h4>
                    <p className="text-slate-300">{selectedRecord.report.unverifiedSummary || "None recorded."}</p>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 border-t border-slate-800/80 pt-5 text-xs leading-relaxed">
                  <div>
                    <h4 className="font-semibold text-slate-200 mb-1.5">Infrastructure & Network</h4>
                    <p className="text-slate-400">{selectedRecord.report.infrastructureSummary || "N/A"}</p>
                  </div>
                  <div>
                    <h4 className="font-semibold text-slate-200 mb-1.5">Digital Footprint</h4>
                    <p className="text-slate-400">{selectedRecord.report.digitalFootprintSummary || "N/A"}</p>
                  </div>
                  <div>
                    <h4 className="font-semibold text-slate-200 mb-1.5">Security Exposure</h4>
                    <p className="text-slate-400">{selectedRecord.report.exposureSummary || "N/A"}</p>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-6 border-t border-slate-800/80 pt-5 text-xs">
                  <div>
                    <h4 className="font-mono uppercase text-[11px] text-slate-400 mb-2">Methodology</h4>
                    <p className="text-slate-300 leading-relaxed">{selectedRecord.report.methodology}</p>
                  </div>
                  <div>
                    <h4 className="font-mono uppercase text-[11px] text-slate-400 mb-2">Limitations</h4>
                    <ul className="space-y-1 text-slate-300">
                      {selectedRecord.report.limitations.length ? (
                        selectedRecord.report.limitations.map((l, i) => <li key={i}>· {l}</li>)
                      ) : (
                        <li className="text-slate-500">Only public, unauthenticated sources were queried.</li>
                      )}
                    </ul>
                  </div>
                </div>

                {selectedRecord.report.recommendations.length > 0 && (
                  <div className="border-t border-slate-800/80 pt-5">
                    <h4 className="font-mono uppercase text-[11px] text-slate-400 mb-2">Recommendations</h4>
                    <ul className="space-y-1.5 text-sm text-slate-300">
                      {selectedRecord.report.recommendations.map((r, i) => (
                        <li key={i} className="flex items-start gap-2">
                          <span className="text-emerald-400 font-mono text-xs mt-0.5">{i + 1}.</span>
                          <span>{r}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </>
            ) : (
              <p className="text-sm text-rose-300">{selectedRecord.error || "Report unavailable for this run."}</p>
            )}

            {/* Cross-Investigation Correlations */}
            {selectedRecord.correlations && selectedRecord.correlations.length > 0 && (
              <div className="border-t border-slate-800/80 pt-5">
                <h4 className="font-mono uppercase text-[11px] text-sky-400 mb-3 flex items-center gap-1.5">
                  <Link2 className="w-3.5 h-3.5" />
                  <span>Cross-Investigation Correlations</span>
                </h4>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {selectedRecord.correlations.map((c) => (
                    <button
                      key={c.runId}
                      type="button"
                      onClick={() => onSelect(c.runId)}
                      className="text-left bg-[#090D16] border border-slate-800 hover:border-sky-500/40 rounded-lg p-3 transition-colors"
                    >
                      <p className="text-xs font-mono text-slate-100">{c.target}</p>
                      <p className="text-[11px] text-slate-400 mt-1">
                        Shared: {c.sharedEntities.map((e) => `${e.type}:${e.value}`).join(", ")}
                      </p>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {/* Evidence Index */}
            {selectedRecord.evidence.length > 0 && (
              <div className="border-t border-slate-800/80 pt-5">
                <h4 className="font-mono uppercase text-[11px] text-slate-400 mb-3">
                  Evidence Index ({selectedRecord.evidence.length})
                </h4>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="text-left text-[10px] font-mono uppercase tracking-wider text-slate-500 border-b border-slate-800/70">
                        <th className="py-2 pr-3">ID</th>
                        <th className="py-2 pr-3">Source</th>
                        <th className="py-2 pr-3">Summary</th>
                        <th className="py-2 pr-3">Reliability</th>
                        <th className="py-2">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedRecord.evidence.map((ev) => (
                        <tr key={ev.id} className="border-b border-slate-800/50 last:border-0">
                          <td className="py-2 pr-3 font-mono text-sky-400 whitespace-nowrap">{ev.id}</td>
                          <td className="py-2 pr-3 text-slate-300 whitespace-nowrap">
                            {ev.sourceUrl ? (
                              <a
                                href={ev.sourceUrl}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 hover:text-sky-300"
                              >
                                {ev.sourceName}
                                <ExternalLink className="w-3 h-3" />
                              </a>
                            ) : (
                              ev.sourceName
                            )}
                          </td>
                          <td className="py-2 pr-3 text-slate-400">{ev.summary}</td>
                          <td className="py-2 pr-3 whitespace-nowrap">
                            <ReliabilityLabel level={ev.reliability} />
                          </td>
                          <td className="py-2 whitespace-nowrap">
                            <VerificationLabel status={ev.reliability === "high" ? "verified" : "inferred"} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {selectedRecord.notes && (
              <div className="border-t border-slate-800/80 pt-5">
                <h4 className="font-mono uppercase text-[11px] text-slate-400 mb-1.5">Analyst Notes</h4>
                <p className="text-xs text-slate-300 whitespace-pre-wrap">{selectedRecord.notes}</p>
              </div>
            )}
          </article>
        )}
      </section>
    </div>
  );
}
