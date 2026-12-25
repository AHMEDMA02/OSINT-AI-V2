import { useEffect, useMemo, useState } from "react";
import { Play, Search, Upload, Loader2, ExternalLink, AlertCircle, Code2 } from "lucide-react";
import type { ToolDefinition, ToolExecutionResult } from "../../shared/types";
import { api } from "../api";
import { ReliabilityLabel, formatDuration } from "../components/StatusText";

interface ToolsCenterViewProps {
  tools: ToolDefinition[];
}

export function ToolsCenterView({ tools }: ToolsCenterViewProps) {
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState<string>("all");
  const [selectedId, setSelectedId] = useState<string | null>(tools[0]?.id || null);
  const [target, setTarget] = useState("");
  const [imageFile, setImageFile] = useState<File | null>(null);
  const [imagePreviewUrl, setImagePreviewUrl] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<ToolExecutionResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showRawJson, setShowRawJson] = useState(false);

  useEffect(() => {
    if (!imageFile) {
      setImagePreviewUrl(null);
      return;
    }
    const url = URL.createObjectURL(imageFile);
    setImagePreviewUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [imageFile]);

  const categories = useMemo(() => ["all", ...new Set(tools.map((t) => t.category))], [tools]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return tools.filter((t) => {
      if (category !== "all" && t.category !== category) return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        t.id.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        t.sourceName.toLowerCase().includes(q)
      );
    });
  }, [tools, query, category]);

  const selectedTool = useMemo(
    () => tools.find((t) => t.id === selectedId) || filtered[0] || null,
    [tools, selectedId, filtered]
  );

  const isImageTool = selectedTool?.id === "image_exif" || selectedTool?.id === "image_vision_vl";

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedTool) return;
    setError(null);
    setResult(null);
    setShowRawJson(false);
    setRunning(true);
    try {
      if (selectedTool.id === "image_exif" || selectedTool.id === "image_vision_vl") {
        if (!imageFile) {
          setError("Attach an image file to execute this tool.");
          setRunning(false);
          return;
        }
        const res = await api.runImageTool(selectedTool.id, imageFile);
        setResult(res);
      } else {
        if (!target.trim()) {
          setError("Enter a target value to execute this tool.");
          setRunning(false);
          return;
        }
        const res = await api.runTool(selectedTool.id, target.trim());
        setResult(res);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Tool execution failed.");
    } finally {
      setRunning(false);
    }
  };

  const renderStructuredSummary = (res: ToolExecutionResult) => {
    if (res.status !== "ok" || !res.data) return null;
    const d = res.data;

    if (res.toolId === "image_vision_vl") {
      const lists: Array<[string, string[]]> = [
        ["Visible Text", Array.isArray(d.visibleText) ? d.visibleText : []],
        ["Organizations / Logos", Array.isArray(d.organizationsOrLogos) ? d.organizationsOrLogos : []],
        ["Location Clues", Array.isArray(d.locationClues) ? d.locationClues : []],
        ["Objects of Interest", Array.isArray(d.objectsOfInterest) ? d.objectsOfInterest : []],
        ["Public Figures", Array.isArray(d.possiblePublicFigures) ? d.possiblePublicFigures : []],
        ["Follow-up Checks", Array.isArray(d.osintFollowUps) ? d.osintFollowUps : []],
      ];
      return (
        <div className="space-y-3 text-xs">
          {d.sceneDescription && (
            <div className="bg-[#070B14] border border-slate-800 rounded-lg p-3.5">
              <p className="font-mono text-[10px] uppercase tracking-wider text-sky-400 mb-1">Scene Description</p>
              <p className="text-slate-200 leading-relaxed">{d.sceneDescription}</p>
            </div>
          )}
          <div className="grid grid-cols-1 gap-2">
            {lists
              .filter(([, items]) => items.length > 0)
              .map(([label, items]) => (
                <div key={label} className="bg-[#070B14] border border-slate-800 rounded-lg px-3.5 py-2.5">
                  <p className="font-mono text-[10px] uppercase tracking-wider text-slate-400 mb-1">{label}</p>
                  <p className="text-slate-200 leading-relaxed">{items.join(" · ")}</p>
                </div>
              ))}
          </div>
        </div>
      );
    }

    if (res.toolId === "image_exif") {
      return (
        <div className="bg-[#070B14] border border-slate-800 rounded-lg p-3.5 space-y-2 text-xs font-mono">
          <div className="flex justify-between gap-2">
            <span className="text-slate-500">Size</span>
            <span className="text-slate-200 tabular-nums">{d.sizeKb} KB</span>
          </div>
          {d.dimensions && (
            <div className="flex justify-between gap-2">
              <span className="text-slate-500">Dimensions</span>
              <span className="text-slate-200 tabular-nums">{d.dimensions.width} × {d.dimensions.height}</span>
            </div>
          )}
          {d.device && (
            <div className="flex justify-between gap-2">
              <span className="text-slate-500">Device</span>
              <span className="text-slate-200">{[d.device.make, d.device.model].filter(Boolean).join(" ")}</span>
            </div>
          )}
          {d.gps && (
            <div className="flex justify-between gap-2 items-center">
              <span className="text-slate-500">GPS</span>
              <a
                href={d.gps.mapsUrl}
                target="_blank"
                rel="noreferrer"
                className="text-sky-400 hover:underline inline-flex items-center gap-1"
              >
                {d.gps.latitude}, {d.gps.longitude}
                <ExternalLink className="w-3 h-3" />
              </a>
            </div>
          )}
          {d.sha256 && (
            <div className="pt-1 border-t border-slate-800/70">
              <span className="text-slate-500 block mb-0.5">SHA-256</span>
              <span className="text-slate-300 break-all text-[10px]">{d.sha256}</span>
            </div>
          )}
        </div>
      );
    }

    return null;
  };

  const hasSummaryCard =
    result?.status === "ok" && (result.toolId === "image_vision_vl" || result.toolId === "image_exif");

  return (
    <div className="space-y-5 animate-view">
      {/* Search and Category Filters */}
      <div className="soc-panel rounded-2xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            placeholder="Search tools, IDs, or sources..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="w-full bg-[#070B14] border border-slate-700/70 rounded-xl pl-10 pr-3 py-2 text-sm text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-sky-500"
          />
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {categories.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setCategory(cat)}
              className={`px-3 py-1.5 rounded-lg text-xs capitalize transition-colors whitespace-nowrap shrink-0 ${
                category === cat
                  ? "bg-sky-500/20 text-sky-300 font-medium border border-sky-500/35"
                  : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60 border border-transparent"
              }`}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[1.1fr_1fr] gap-4 items-start">
        {/* Tool Directory */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {filtered.map((tool) => {
            const active = selectedTool?.id === tool.id;
            return (
              <button
                key={tool.id}
                type="button"
                onClick={() => {
                  setSelectedId(tool.id);
                  setResult(null);
                  setError(null);
                }}
                className={`text-left rounded-xl p-4 border transition-all ${
                  active
                    ? "bg-[#131C2E] border-sky-400/55 shadow-md shadow-sky-500/10"
                    : "soc-panel soc-panel-hover"
                }`}
              >
                <div className="flex items-start justify-between gap-2 mb-1.5">
                  <h3 className="text-sm font-semibold text-slate-100">{tool.name}</h3>
                  <span className="font-mono text-[10px] uppercase text-slate-500 shrink-0">{tool.category}</span>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed mb-3">{tool.description}</p>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500">
                  <span>{tool.sourceName}</span>
                  <span className="tabular-nums">w={tool.confidenceWeight.toFixed(2)}</span>
                </div>
                {tool.requiresKey && (
                  <p className="text-[10px] font-mono text-amber-400/80 mt-1.5">{tool.requiresKey}</p>
                )}
              </button>
            );
          })}
        </div>

        {/* Direct Tool Runner */}
        <div className="soc-panel rounded-2xl p-5 sticky top-20 space-y-4">
          {selectedTool ? (
            <>
              <div>
                <p className="font-mono text-[11px] uppercase tracking-wider text-sky-400 mb-1">
                  Direct Tool Runner · {selectedTool.id}
                </p>
                <h3 className="text-base font-semibold text-white">{selectedTool.name}</h3>
                <p className="text-xs text-slate-400 mt-1">{selectedTool.description}</p>
                <p className="text-[11px] font-mono text-slate-500 mt-2">
                  Supports: {selectedTool.supportedTargets.join(", ")} ·{" "}
                  <ReliabilityLabel level={selectedTool.defaultReliability} />
                </p>
              </div>

              <form onSubmit={handleRun} className="space-y-3 border-t border-slate-800/80 pt-4">
                {isImageTool ? (
                  <label className="flex items-center gap-3 bg-[#070B14] border border-dashed border-slate-700 hover:border-sky-500/70 rounded-xl px-3.5 py-2.5 cursor-pointer transition-colors">
                    {imagePreviewUrl ? (
                      <img
                        src={imagePreviewUrl}
                        alt="Selected preview"
                        className="w-12 h-12 rounded-lg object-cover border border-slate-700 shrink-0"
                      />
                    ) : (
                      <Upload className="w-4 h-4 text-sky-400 shrink-0" />
                    )}
                    <div className="min-w-0 flex-1">
                      <span className="text-xs font-mono text-slate-200 truncate block">
                        {imageFile ? imageFile.name : "Select image file to analyze"}
                      </span>
                      <span className="text-[10px] text-slate-500 block mt-0.5 tabular-nums">
                        {imageFile ? `${(imageFile.size / 1024).toFixed(0)} KB` : "JPEG, PNG, WebP, GIF, BMP"}
                      </span>
                    </div>
                    <input
                      type="file"
                      accept="image/jpeg,image/png,image/webp,image/gif,image/bmp,image/tiff"
                      className="hidden"
                      onChange={(e) => setImageFile(e.target.files?.[0] || null)}
                    />
                  </label>
                ) : (
                  <input
                    type="text"
                    placeholder={`Enter ${selectedTool.supportedTargets.join(" / ")} target...`}
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    className="w-full bg-[#070B14] border border-slate-700/70 rounded-xl px-3.5 py-2.5 text-sm font-mono text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-sky-500"
                  />
                )}

                <button
                  type="submit"
                  disabled={running}
                  className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-sky-500 hover:bg-sky-400 text-[#070B14] text-sm font-semibold shadow-lg shadow-sky-500/15 transition-all disabled:opacity-50"
                >
                  {running ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4 fill-current" />}
                  <span>{running ? "Executing..." : `Run ${selectedTool.name}`}</span>
                </button>
              </form>

              {error && (
                <div className="flex items-start gap-2 text-xs text-rose-300 bg-rose-500/10 border border-rose-500/25 rounded-xl px-3.5 py-2.5">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
                  <p className="break-words">{error}</p>
                </div>
              )}

              {result && (
                <div className="border-t border-slate-800/80 pt-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                    <span
                      className={
                        result.status === "ok"
                          ? "text-emerald-400"
                          : result.status === "empty"
                            ? "text-slate-400"
                            : "text-rose-400"
                      }
                    >
                      {result.status.toUpperCase()}
                    </span>
                    <div className="flex items-center gap-3">
                      {hasSummaryCard && (
                        <button
                          type="button"
                          onClick={() => setShowRawJson((v) => !v)}
                          className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-sky-300"
                        >
                          <Code2 className="w-3.5 h-3.5" />
                          <span>{showRawJson ? "Summary" : "Raw JSON"}</span>
                        </button>
                      )}
                      <span className="text-slate-400 tabular-nums">{formatDuration(result.elapsedMs)}</span>
                    </div>
                  </div>
                  {result.sourceUrl && (
                    <a
                      href={result.sourceUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-[11px] font-mono text-sky-400 hover:underline break-all"
                    >
                      <ExternalLink className="w-3 h-3 shrink-0" />
                      {result.sourceUrl}
                    </a>
                  )}
                  {result.error && <p className="text-xs text-rose-400 font-mono break-words">{result.error}</p>}
                  {result.note && <p className="text-xs text-slate-400">{result.note}</p>}

                  {hasSummaryCard && !showRawJson ? (
                    renderStructuredSummary(result)
                  ) : (
                    <pre className="bg-[#070B14] border border-slate-800 rounded-xl p-3 text-xs font-mono text-slate-300 overflow-auto max-h-96 whitespace-pre-wrap break-all">
                      {JSON.stringify(result.data, null, 2)}
                    </pre>
                  )}
                </div>
              )}
            </>
          ) : (
            <p className="text-sm text-slate-400">Select a tool from the catalog to run it directly.</p>
          )}
        </div>
      </div>
    </div>
  );
}
