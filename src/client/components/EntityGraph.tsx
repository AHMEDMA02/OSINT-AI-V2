import { useMemo, useState } from "react";
import { ZoomIn, ZoomOut, RotateCcw } from "lucide-react";
import type { EntityEdge, EntityNode } from "../../shared/types";
import { VerificationLabel } from "./StatusText";

interface EntityGraphProps {
  entities: EntityNode[];
  edges: EntityEdge[];
}

const TYPE_COLOR: Record<string, string> = {
  domain: "#38bdf8",
  subdomain: "#7dd3fc",
  ip: "#34d399",
  email: "#fbbf24",
  username: "#a78bfa",
  social: "#c084fc",
  phone: "#f472b6",
  name: "#e2e8f0",
  org: "#60a5fa",
  location: "#2dd4bf",
  asn: "#818cf8",
  port: "#fb923c",
  cve: "#fb7185",
  breach: "#f43f5e",
  cert: "#22d3ee",
  technology: "#94a3b8",
  url: "#64748b",
  image: "#facc15",
};

export function EntityGraph({ entities, edges }: EntityGraphProps) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState<string>("all");
  const [zoom, setZoom] = useState<number>(1);

  const entityTypes = useMemo(() => {
    const counts = new Map<string, number>();
    for (const e of entities) {
      counts.set(e.type, (counts.get(e.type) || 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  }, [entities]);

  const visibleNodes = useMemo(() => {
    const filtered = typeFilter === "all" ? entities : entities.filter((e) => e.type === typeFilter || e.isRoot);
    return filtered.slice(0, 60);
  }, [entities, typeFilter]);

  const layout = useMemo(() => {
    const width = 920;
    const height = 520;
    const cx = width / 2;
    const cy = height / 2;

    const roots = visibleNodes.filter((n) => n.isRoot);
    const others = visibleNodes.filter((n) => !n.isRoot);

    const pos = new Map<string, { x: number; y: number }>();
    if (roots.length === 1) {
      pos.set(roots[0].id, { x: cx, y: cy });
    } else if (roots.length > 1) {
      roots.forEach((r, idx) => {
        const angle = (idx / roots.length) * Math.PI * 2 - Math.PI / 2;
        pos.set(r.id, { x: cx + Math.cos(angle) * 58, y: cy + Math.sin(angle) * 58 });
      });
    }

    // Group non-root nodes into two concentric rings so dense investigations stay readable
    const innerRingCount = Math.min(others.length, 14);
    const inner = others.slice(0, innerRingCount);
    const outer = others.slice(innerRingCount);

    inner.forEach((n, idx) => {
      const angle = (idx / Math.max(1, inner.length)) * Math.PI * 2 - Math.PI / 2;
      pos.set(n.id, { x: cx + Math.cos(angle) * 145, y: cy + Math.sin(angle) * 125 });
    });

    outer.forEach((n, idx) => {
      const angle = (idx / Math.max(1, outer.length)) * Math.PI * 2 - Math.PI / 2 + 0.17;
      pos.set(n.id, { x: cx + Math.cos(angle) * 285, y: cy + Math.sin(angle) * 205 });
    });

    return { width, height, pos };
  }, [visibleNodes]);

  const visibleEdges = useMemo(() => {
    const ids = new Set(visibleNodes.map((n) => n.id));
    return edges.filter((e) => ids.has(e.from) && ids.has(e.to));
  }, [edges, visibleNodes]);

  const selectedNode = useMemo(
    () => visibleNodes.find((n) => n.id === selectedId) || visibleNodes.find((n) => n.isRoot) || null,
    [visibleNodes, selectedId]
  );

  const relatedEdges = useMemo(() => {
    if (!selectedNode) return [];
    return visibleEdges.filter((e) => e.from === selectedNode.id || e.to === selectedNode.id);
  }, [selectedNode, visibleEdges]);

  const nodeById = useMemo(() => new Map(entities.map((e) => [e.id, e])), [entities]);

  if (entities.length === 0) {
    return (
      <div className="bg-[#0F1623] border border-slate-800/80 rounded-xl p-10 text-center text-sm text-slate-400">
        No correlated entities collected yet. Launch an investigation to populate the relationship graph.
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 xl:grid-cols-[1fr_300px] gap-4">
      <div className="bg-[#0F1623] border border-slate-800/80 rounded-xl overflow-hidden flex flex-col">
        <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-slate-800/80">
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setTypeFilter("all")}
              className={`px-2.5 py-1 rounded text-xs transition-colors whitespace-nowrap shrink-0 ${
                typeFilter === "all"
                  ? "bg-sky-500/20 text-sky-300 font-medium"
                  : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60"
              }`}
            >
              All ({entities.length})
            </button>
            {entityTypes.slice(0, 7).map(([type, count]) => (
              <button
                key={type}
                type="button"
                onClick={() => setTypeFilter(type)}
                className={`px-2.5 py-1 rounded text-xs capitalize transition-colors whitespace-nowrap shrink-0 ${
                  typeFilter === type
                    ? "bg-sky-500/20 text-sky-300 font-medium"
                    : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60"
                }`}
              >
                {type} ({count})
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.65, Number((z - 0.15).toFixed(2))))}
              className="p-1.5 rounded hover:bg-slate-800 text-slate-400 hover:text-slate-200"
              title="Zoom out"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(1.6, Number((z + 0.15).toFixed(2))))}
              className="p-1.5 rounded hover:bg-slate-800 text-slate-400 hover:text-slate-200"
              title="Zoom in"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setZoom(1)}
              className="p-1.5 rounded hover:bg-slate-800 text-slate-400 hover:text-slate-200"
              title="Reset zoom"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="overflow-auto bg-[#090D16] flex-1 min-h-[420px]">
          <svg
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            className="w-full h-[460px] transition-transform duration-200"
            style={{ transform: `scale(${zoom})`, transformOrigin: "center center" }}
          >
            {/* Subtle concentric rings */}
            <ellipse
              cx={layout.width / 2}
              cy={layout.height / 2}
              rx={145}
              ry={125}
              fill="none"
              stroke="rgba(148,163,184,0.06)"
              strokeDasharray="4 4"
            />
            <ellipse
              cx={layout.width / 2}
              cy={layout.height / 2}
              rx={285}
              ry={205}
              fill="none"
              stroke="rgba(148,163,184,0.05)"
              strokeDasharray="4 4"
            />

            {/* Edges */}
            {visibleEdges.map((edge) => {
              const p1 = layout.pos.get(edge.from);
              const p2 = layout.pos.get(edge.to);
              if (!p1 || !p2) return null;
              const isHighlighted =
                selectedNode && (edge.from === selectedNode.id || edge.to === selectedNode.id);
              return (
                <line
                  key={edge.id}
                  x1={p1.x}
                  y1={p1.y}
                  x2={p2.x}
                  y2={p2.y}
                  stroke={isHighlighted ? "rgba(56,189,248,0.65)" : "rgba(148,163,184,0.2)"}
                  strokeWidth={isHighlighted ? 1.8 : 1}
                />
              );
            })}

            {/* Nodes */}
            {visibleNodes.map((node) => {
              const p = layout.pos.get(node.id);
              if (!p) return null;
              const color = TYPE_COLOR[node.type] || "#94a3b8";
              const isSelected = selectedNode?.id === node.id;
              const radius = node.isRoot ? 15 : 8;
              const label = node.value.length > 22 ? `${node.value.slice(0, 20)}…` : node.value;
              return (
                <g
                  key={node.id}
                  onClick={() => setSelectedId(node.id)}
                  className="cursor-pointer"
                >
                  {isSelected && (
                    <circle
                      cx={p.x}
                      cy={p.y}
                      r={radius + 6}
                      fill="none"
                      stroke={color}
                      strokeOpacity={0.55}
                      strokeWidth={1.5}
                    />
                  )}
                  <circle
                    cx={p.x}
                    cy={p.y}
                    r={radius}
                    fill={node.isRoot ? color : "#0F1623"}
                    stroke={color}
                    strokeWidth={node.isRoot ? 2 : 1.8}
                  />
                  <text
                    x={p.x}
                    y={p.y + radius + 13}
                    textAnchor="middle"
                    fill={isSelected ? "#f8fafc" : "#cbd5e1"}
                    fontSize={node.isRoot ? 11 : 9.5}
                    fontFamily="JetBrains Mono, monospace"
                    fontWeight={node.isRoot ? 600 : 400}
                  >
                    {label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      </div>

      {/* Inspector sidebar */}
      <aside className="bg-[#0F1623] border border-slate-800/80 rounded-xl p-5 space-y-4">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-wider text-slate-500 mb-1">Entity Inspector</p>
          {selectedNode ? (
            <>
              <h3 className="text-sm font-semibold text-slate-100 break-all font-mono">{selectedNode.value}</h3>
              <p className="text-xs text-slate-400 mt-1 capitalize">
                {selectedNode.type}
                {" · "}
                <VerificationLabel status={selectedNode.status} />
                {" · "}
                <span className="font-mono tabular-nums">{Math.round(selectedNode.confidence * 100)}%</span>
              </p>
            </>
          ) : (
            <p className="text-xs text-slate-400">Select a node to inspect evidence and links.</p>
          )}
        </div>

        {selectedNode && (
          <>
            <div className="border-t border-slate-800/80 pt-3">
              <p className="text-[11px] font-medium text-slate-400 uppercase tracking-wider mb-1.5">Sources</p>
              <p className="text-xs text-slate-300 font-mono">
                {selectedNode.sources.length ? selectedNode.sources.join(" · ") : "user_input"}
              </p>
            </div>

            {selectedNode.evidenceIds.length > 0 && (
              <div className="border-t border-slate-800/80 pt-3">
                <p className="text-[11px] font-medium text-slate-400 uppercase tracking-wider mb-1.5">Evidence IDs</p>
                <p className="text-xs text-sky-300 font-mono">{selectedNode.evidenceIds.join(", ")}</p>
              </div>
            )}

            <div className="border-t border-slate-800/80 pt-3">
              <p className="text-[11px] font-medium text-slate-400 uppercase tracking-wider mb-2">
                Connected Relations ({relatedEdges.length})
              </p>
              {relatedEdges.length === 0 ? (
                <p className="text-xs text-slate-500">No direct relationships in view.</p>
              ) : (
                <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
                  {relatedEdges.slice(0, 18).map((e) => {
                    const otherId = e.from === selectedNode.id ? e.to : e.from;
                    const other = nodeById.get(otherId);
                    return (
                      <button
                        key={e.id}
                        type="button"
                        onClick={() => setSelectedId(otherId)}
                        className="w-full text-left text-xs py-1.5 border-b border-slate-800/60 hover:text-sky-300 transition-colors"
                      >
                        <span className="text-slate-500 font-mono">{e.relation}</span>
                        <span className="block text-slate-200 font-mono truncate">{other?.value || otherId}</span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </>
        )}
      </aside>
    </div>
  );
}
