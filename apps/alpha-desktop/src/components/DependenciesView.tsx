import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { alphaApi, normalizeError } from "../api/tauri";
import type { DependencyGraph, DepNode } from "../types/alpha";

interface Props {
  onCopy: (text: string, label: string) => void;
  onNotify: (kind: "success" | "warning" | "error", title: string, detail?: string) => void;
}

function langColor(name: string): string {
  const lower = name.toLowerCase();
  if (lower.endsWith(".rs")) return "#38bdf8";
  if (lower.endsWith(".ts") || lower.endsWith(".tsx") || lower.endsWith(".js") || lower.endsWith(".jsx")) {
    return "#10b981";
  }
  if (lower.endsWith(".py")) return "#818cf8";
  if (
    lower.endsWith(".c") ||
    lower.endsWith(".cpp") ||
    lower.endsWith(".cc") ||
    lower.endsWith(".h") ||
    lower.endsWith(".hpp")
  ) {
    return "#a78bfa";
  }
  return "#f59e0b";
}

function groupColor(_group: string, _groups: string[]): string {
  return "#38bdf8";
}

export function DependenciesView({ onCopy, onNotify }: Props) {
  const [graph, setGraph] = useState<DependencyGraph | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [inspectorTab, setInspectorTab] = useState<"imports" | "direct" | "blast">("imports");
  const [expandedDetailId, setExpandedDetailId] = useState<string | null>(null);
  const [inspectorWidth, setInspectorWidth] = useState<number>(() => {
    try {
      const saved = Number(localStorage.getItem("alpha.codeMapInspectorWidth"));
      return Number.isFinite(saved) && saved >= 220 && saved <= 560 ? saved : 300;
    } catch {
      return 300;
    }
  });
  const [resizingInspector, setResizingInspector] = useState(false);
  const [filter, setFilter] = useState("");
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [isPanning, setIsPanning] = useState(false);
  const viewportRef = useRef<HTMLDivElement>(null);
  const zoomRef = useRef(zoom);
  const panRef = useRef(pan);
  zoomRef.current = zoom;
  panRef.current = pan;
  const dragRef = useRef<{
    active: boolean;
    moved: boolean;
    startClientX: number;
    startClientY: number;
    startPanX: number;
    startPanY: number;
  }>({
    active: false,
    moved: false,
    startClientX: 0,
    startClientY: 0,
    startPanX: 0,
    startPanY: 0,
  });

  const BASE_W = 820;
  const BASE_H = 540;

  const applyZoom = useCallback((nextZoomRaw: number, clientX?: number, clientY?: number) => {
    const oldZoom = zoomRef.current;
    const oldPan = panRef.current;
    const nextZoom = Math.max(0.35, Math.min(3.5, Number(nextZoomRaw.toFixed(3))));
    if (nextZoom === oldZoom) return;
    const rect = viewportRef.current?.getBoundingClientRect();
    let nx = 0.5;
    let ny = 0.5;
    if (rect && rect.width > 0 && rect.height > 0 && clientX !== undefined && clientY !== undefined) {
      nx = (clientX - rect.left) / rect.width;
      ny = (clientY - rect.top) / rect.height;
    }
    const oldW = BASE_W / oldZoom;
    const oldH = BASE_H / oldZoom;
    const newW = BASE_W / nextZoom;
    const newH = BASE_H / nextZoom;
    const wx = oldPan.x + nx * oldW;
    const wy = oldPan.y + ny * oldH;
    const nextPan = {
      x: wx - nx * newW,
      y: wy - ny * newH,
    };
    zoomRef.current = nextZoom;
    panRef.current = nextPan;
    setZoom(nextZoom);
    setPan(nextPan);
  }, []);

  const resetView = useCallback(() => {
    zoomRef.current = 1;
    panRef.current = { x: 0, y: 0 };
    setZoom(1);
    setPan({ x: 0, y: 0 });
  }, []);

  const loadGraph = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const g = await alphaApi.repoDependencyGraph();
      setGraph(g);
      setSelectedId((prev) => (prev && g.nodes.some((n) => n.id === prev) ? prev : null));
    } catch (err) {
      const msg = normalizeError(err).message;
      setError(msg);
      onNotify("error", "Failed to analyze dependencies", msg);
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    void loadGraph();
  }, [loadGraph]);

  useEffect(() => {
    if (!resizingInspector) return;
    document.documentElement.classList.add("is-resizing");
    window.getSelection()?.removeAllRanges();
    const onMove = (e: MouseEvent) => {
      const next = Math.max(220, Math.min(560, Math.round(window.innerWidth - e.clientX)));
      setInspectorWidth(next);
    };
    const onUp = () => setResizingInspector(false);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      document.documentElement.classList.remove("is-resizing");
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [resizingInspector]);

  useEffect(() => {
    try {
      localStorage.setItem("alpha.codeMapInspectorWidth", String(inspectorWidth));
    } catch {
      // ignore storage errors
    }
  }, [inspectorWidth]);

  useEffect(() => {
    setExpandedDetailId(null);
  }, [selectedId, inspectorTab]);

  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      // Pinch-to-zoom (ctrlKey) or vertical scroll zooms centered on cursor;
      // two-finger horizontal swipe without ctrlKey pans smoothly in 2D space.
      if (!e.ctrlKey && Math.abs(e.deltaX) > Math.abs(e.deltaY) * 1.15) {
        const rect = el.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0) {
          const scaleX = BASE_W / zoomRef.current / rect.width;
          const scaleY = BASE_H / zoomRef.current / rect.height;
          const nextPan = {
            x: panRef.current.x + e.deltaX * scaleX,
            y: panRef.current.y + e.deltaY * scaleY,
          };
          panRef.current = nextPan;
          setPan(nextPan);
        }
        return;
      }
      const factor = Math.exp(-e.deltaY * (e.ctrlKey ? 0.008 : 0.0022));
      applyZoom(zoomRef.current * factor, e.clientX, e.clientY);
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [applyZoom, graph]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (document.querySelector('[role="dialog"]')) return;
      if (e.key === "Escape" && selectedId !== null) {
        setSelectedId(null);
      } else if ((e.metaKey || e.ctrlKey) && (e.key === "=" || e.key === "+")) {
        e.preventDefault();
        applyZoom(zoomRef.current * 1.2);
      } else if ((e.metaKey || e.ctrlKey) && e.key === "-") {
        e.preventDefault();
        applyZoom(zoomRef.current / 1.2);
      } else if ((e.metaKey || e.ctrlKey) && e.key === "0") {
        e.preventDefault();
        resetView();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedId, applyZoom, resetView]);

  const groups = useMemo(() => {
    if (!graph) return [];
    return Array.from(new Set(graph.nodes.map((n) => n.group))).sort();
  }, [graph]);

  const filteredNodes = useMemo(() => {
    if (!graph) return [];
    const q = filter.trim().toLowerCase();
    if (!q) return graph.nodes;
    return graph.nodes.filter(
      (n) => n.id.toLowerCase().includes(q) || n.group.toLowerCase().includes(q)
    );
  }, [graph, filter]);

  // Deterministic clustered circular/radial layout by folder group
  const positions = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    const total = filteredNodes.length;
    if (total === 0) return map;
    const width = 820;
    const height = 540;
    const cx = width / 2;
    const cy = height / 2;
    const byGroup = new Map<string, DepNode[]>();
    for (const n of filteredNodes) {
      const arr = byGroup.get(n.group) ?? [];
      arr.push(n);
      byGroup.set(n.group, arr);
    }
    const groupKeys = Array.from(byGroup.keys()).sort();
    const outerRadius = Math.min(width, height) * 0.4;
    let flatIndex = 0;
    groupKeys.forEach((gKey, gIdx) => {
      const items = byGroup.get(gKey) ?? [];
      if (groupKeys.length === 1) {
        items.forEach((node, i) => {
          const angle = (i / Math.max(items.length, 1)) * Math.PI * 2 - Math.PI / 2;
          const r = items.length === 1 ? 0 : Math.min(235, 95 + items.length * 12);
          map.set(node.id, {
            x: cx + Math.cos(angle) * r,
            y: cy + Math.sin(angle) * r,
          });
        });
        return;
      }
      const gAngle = (gIdx / groupKeys.length) * Math.PI * 2 - Math.PI / 2;
      const gx = cx + Math.cos(gAngle) * outerRadius;
      const gy = cy + Math.sin(gAngle) * outerRadius;
      const localR = items.length <= 1 ? 0 : Math.min(115, 36 + items.length * 12);
      items.forEach((node, i) => {
        const a = (i / Math.max(items.length, 1)) * Math.PI * 2 + flatIndex * 0.05;
        map.set(node.id, {
          x: gx + Math.cos(a) * localR,
          y: gy + Math.sin(a) * localR,
        });
        flatIndex++;
      });
    });
    return map;
  }, [filteredNodes]);

  const selectedNode = useMemo(
    () => graph?.nodes.find((n) => n.id === selectedId) ?? null,
    [graph, selectedId]
  );

  const directImports = useMemo(() => {
    if (!graph || !selectedId) return new Set<string>();
    return new Set(graph.edges.filter((e) => e.from === selectedId).map((e) => e.to));
  }, [graph, selectedId]);

  const directDependents = useMemo(() => {
    if (!graph || !selectedId) return new Set<string>();
    return new Set(graph.edges.filter((e) => e.to === selectedId).map((e) => e.from));
  }, [graph, selectedId]);

  const blastSet = useMemo(
    () => new Set(selectedNode?.blastRadius ?? []),
    [selectedNode]
  );

  // Non-overlapping label visibility: prioritize active/neighbor/high-impact nodes,
  // then admit more labels as space and zoom allow without bounding-box collisions.
  const visibleLabelIds = useMemo(() => {
    const visible = new Set<string>();
    if (!graph) return visible;
    const activeId = hoveredId ?? selectedId;
    const boxes: Array<{ x1: number; y1: number; x2: number; y2: number }> = [];
    const prioritized = [...filteredNodes].sort((a, b) => {
      const aActive = a.id === selectedId || a.id === hoveredId ? 2 : 0;
      const bActive = b.id === selectedId || b.id === hoveredId ? 2 : 0;
      if (aActive !== bActive) return bActive - aActive;
      const aNeighbor =
        activeId !== null && (directImports.has(a.id) || directDependents.has(a.id)) ? 1 : 0;
      const bNeighbor =
        activeId !== null && (directImports.has(b.id) || directDependents.has(b.id)) ? 1 : 0;
      if (aNeighbor !== bNeighbor) return bNeighbor - aNeighbor;
      return b.dependentsCount - a.dependentsCount;
    });
    const invZoom = 1 / Math.max(0.5, zoom);
    for (const node of prioritized) {
      const pos = positions.get(node.id);
      if (!pos) continue;
      const isActive = node.id === selectedId || node.id === hoveredId;
      const isNeighbor =
        activeId !== null && (directImports.has(node.id) || directDependents.has(node.id));
      const w = (node.name.length * 6.5 + 14) * invZoom;
      const h = 16 * invZoom;
      const r = isActive ? 8 : Math.min(8, 4.5 + node.dependentsCount * 0.6);
      const cx = pos.x;
      const cy = pos.y + r + 14 * invZoom;
      const box = { x1: cx - w / 2, y1: cy - h / 2, x2: cx + w / 2, y2: cy + h / 2 };
      const collides = boxes.some(
        (b) => !(box.x2 < b.x1 || box.x1 > b.x2 || box.y2 < b.y1 || box.y1 > b.y2)
      );
      if (isActive || !collides || (isNeighbor && zoom >= 1.15)) {
        visible.add(node.id);
        boxes.push(box);
      }
    }
    return visible;
  }, [graph, filteredNodes, positions, zoom, hoveredId, selectedId, directImports, directDependents]);

  const handleOpenFile = async (relPath: string) => {
    try {
      const res = await alphaApi.repoOpenFile(relPath);
      if (!res.opened) {
        onNotify("warning", res.message, relPath);
      }
    } catch (err) {
      onNotify("error", "Could not open file", normalizeError(err).message);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      {/* Header bar */}
      <div
        className="pane-header"
        style={{
          justifyContent: "space-between",
          gap: 12,
          padding: "8px 16px",
          borderBottom: "1px solid var(--border-hairline)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
          <span className="card-title">Code Map</span>
          {graph && (
            <span className="muted mono" style={{ fontSize: 12 }}>
              {graph.nodes.length} files · {graph.edges.length} links
              {graph.cycleCount > 0 ? ` · ${graph.cycleCount} circular` : " · 0 cycles"}
            </span>
          )}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <input
            className="input"
            placeholder="Filter modules…"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            style={{ width: 170, height: 28, fontSize: 12, padding: "4px 8px" }}
          />
          <button
            type="button"
            className="btn btn-secondary"
            style={{ padding: "4px 8px", fontSize: 11 }}
            onClick={resetView}
          >
            Reset View
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            style={{ padding: "4px 8px", fontSize: 11 }}
            onClick={() => void loadGraph()}
            disabled={loading}
          >
            {loading ? "Scanning…" : "Rescan"}
          </button>
        </div>
      </div>

      {/* Main split: Graph Canvas + Inspector */}
      <div style={{ flex: 1, minHeight: 0, display: "flex" }}>
        <div
          ref={viewportRef}
          style={{
            flex: 1,
            minWidth: 0,
            minHeight: 0,
            position: "relative",
            background: "var(--bg-canvas)",
            overflow: "hidden",
            cursor: isPanning ? "grabbing" : "grab",
          }}
          onMouseDown={(e) => {
            if ((e.target as HTMLElement).closest("[data-node-id]") || (e.target as HTMLElement).closest("[data-hud]")) {
              return;
            }
            e.preventDefault();
            dragRef.current = {
              active: true,
              moved: false,
              startClientX: e.clientX,
              startClientY: e.clientY,
              startPanX: panRef.current.x,
              startPanY: panRef.current.y,
            };
            setIsPanning(true);
          }}
          onMouseMove={(e) => {
            if (!dragRef.current.active) return;
            const rect = viewportRef.current?.getBoundingClientRect();
            if (!rect || rect.width <= 0 || rect.height <= 0) return;
            const dxPx = e.clientX - dragRef.current.startClientX;
            const dyPx = e.clientY - dragRef.current.startClientY;
            if (Math.abs(dxPx) > 3 || Math.abs(dyPx) > 3) {
              dragRef.current.moved = true;
            }
            const scaleX = BASE_W / zoomRef.current / rect.width;
            const scaleY = BASE_H / zoomRef.current / rect.height;
            const nextPan = {
              x: dragRef.current.startPanX - dxPx * scaleX,
              y: dragRef.current.startPanY - dyPx * scaleY,
            };
            panRef.current = nextPan;
            setPan(nextPan);
          }}
          onMouseUp={() => {
            dragRef.current.active = false;
            setIsPanning(false);
          }}
          onMouseLeave={() => {
            dragRef.current.active = false;
            setIsPanning(false);
          }}
          onClick={(e) => {
            if (dragRef.current.moved) {
              dragRef.current.moved = false;
              return;
            }
            if (
              !(e.target as HTMLElement).closest("[data-node-id]") &&
              !(e.target as HTMLElement).closest("[data-hud]")
            ) {
              setSelectedId(null);
            }
          }}
        >
          {loading && !graph ? (
            <div className="empty-state" style={{ height: "100%" }}>
              Scanning static imports across workspace…
            </div>
          ) : error && !graph ? (
            <div className="empty-state" style={{ height: "100%" }}>
              <div style={{ color: "var(--status-red)", fontWeight: 500 }}>Failed to analyze dependencies</div>
              <div className="muted" style={{ fontSize: 12, maxWidth: 420 }}>{error}</div>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => void loadGraph()}>
                Retry
              </button>
            </div>
          ) : !graph || graph.nodes.length === 0 ? (
            <div className="empty-state" style={{ height: "100%" }}>
              <div>No supported source files found</div>
              <div className="muted" style={{ fontSize: 11 }}>
                Add .c, .cpp, .h, .hpp, .rs, .ts, .tsx, .js, .jsx, .py, or .go files to visualize module dependencies.
              </div>
            </div>
          ) : (
            <svg
              width="100%"
              height="100%"
              viewBox={`${pan.x} ${pan.y} ${BASE_W / zoom} ${BASE_H / zoom}`}
              shapeRendering="geometricPrecision"
              style={{
                display: "block",
                userSelect: "none",
                transform: "translateZ(0)",
                WebkitTransform: "translateZ(0)",
                backfaceVisibility: "hidden",
                WebkitBackfaceVisibility: "hidden",
              }}
            >
              <defs>
                <marker
                  id="arrow-muted"
                  viewBox="0 0 10 10"
                  refX="14"
                  refY="5"
                  markerWidth="5"
                  markerHeight="5"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="rgba(255,255,255,0.22)" />
                </marker>
                <marker
                  id="arrow-active"
                  viewBox="0 0 10 10"
                  refX="14"
                  refY="5"
                  markerWidth="5.5"
                  markerHeight="5.5"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#818cf8" />
                </marker>
                <marker
                  id="arrow-cycle"
                  viewBox="0 0 10 10"
                  refX="14"
                  refY="5"
                  markerWidth="5.5"
                  markerHeight="5.5"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#f43f5e" />
                </marker>
              </defs>

              <g>
                {graph.edges.map((edge, idx) => {
                  const p1 = positions.get(edge.from);
                  const p2 = positions.get(edge.to);
                  if (!p1 || !p2) return null;
                  const dx = p2.x - p1.x;
                  const dy = p2.y - p1.y;
                  const mx = (p1.x + p2.x) / 2 - dy * 0.14;
                  const my = (p1.y + p2.y) / 2 + dx * 0.14;
                  const isConnected =
                    selectedId !== null && (edge.from === selectedId || edge.to === selectedId);
                  const dimmed = selectedId !== null && !isConnected;
                  const stroke = edge.circular
                    ? "#f43f5e"
                    : isConnected
                      ? "#818cf8"
                      : "rgba(255,255,255,0.14)";
                  return (
                    <path
                      key={`${edge.from}->${edge.to}-${idx}`}
                      d={`M ${p1.x} ${p1.y} Q ${mx} ${my} ${p2.x} ${p2.y}`}
                      fill="none"
                      stroke={stroke}
                      strokeWidth={edge.circular || isConnected ? 1.8 : 1}
                      strokeOpacity={dimmed ? 0.14 : edge.circular ? 0.9 : isConnected ? 0.95 : 0.65}
                      markerEnd={
                        edge.circular
                          ? "url(#arrow-cycle)"
                          : isConnected
                            ? "url(#arrow-active)"
                            : "url(#arrow-muted)"
                      }
                    />
                  );
                })}

                {filteredNodes.map((node) => {
                  const pos = positions.get(node.id);
                  if (!pos) return null;
                  const activeId = hoveredId ?? selectedId;
                  const isSelected = node.id === selectedId || node.id === hoveredId;
                  const isNeighbor =
                    (activeId !== null &&
                      graph.edges.some(
                        (e) =>
                          (e.from === activeId && e.to === node.id) ||
                          (e.to === activeId && e.from === node.id)
                      )) ||
                    directImports.has(node.id) ||
                    directDependents.has(node.id) ||
                    blastSet.has(node.id);
                  const dimmed = activeId !== null && !isSelected && !isNeighbor;
                  const showLabel = visibleLabelIds.has(node.id);
                  const fill = node.inCycle ? "#f43f5e" : langColor(node.name);
                  const _unused = groupColor(node.group, groups);
                  void _unused;
                  const radius = isSelected ? 8 : Math.min(8, 4.5 + node.dependentsCount * 0.6);

                  return (
                    <g
                      key={node.id}
                      data-node-id={node.id}
                      transform={`translate(${pos.x}, ${pos.y})`}
                      style={{
                        cursor: "pointer",
                        opacity: dimmed ? 0.15 : 1,
                      }}
                      onMouseEnter={() => setHoveredId(node.id)}
                      onMouseLeave={() => setHoveredId((prev) => (prev === node.id ? null : prev))}
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedId((prev) => (prev === node.id ? null : node.id));
                      }}
                    >
                      {isSelected && (
                        <circle
                          r={radius + 5}
                          fill="none"
                          stroke="#6366f1"
                          strokeWidth={1.5}
                          strokeOpacity={0.85}
                        />
                      )}
                      <circle
                        r={radius}
                        fill={fill}
                        stroke={node.inCycle ? "#fda4af" : "rgba(9,9,11,0.9)"}
                        strokeWidth={1.5}
                      />
                      {showLabel && (
                        <g transform={`translate(0, ${radius + 14})`}>
                          <rect
                            x={-(node.name.length * 3.5 + 6)}
                            y={-10}
                            width={node.name.length * 7 + 12}
                            height={15}
                            rx={4}
                            fill="rgba(9, 9, 11, 0.86)"
                            stroke="rgba(255, 255, 255, 0.08)"
                            strokeWidth={0.75}
                          />
                          <text
                            y={1}
                            textAnchor="middle"
                            fill={isSelected ? "#ffffff" : "rgba(244,244,245,0.88)"}
                            fontSize={11.5}
                            fontFamily="var(--font-mono)"
                          >
                            {node.name}
                          </text>
                        </g>
                      )}
                    </g>
                  );
                })}
              </g>
            </svg>
          )}

          {/* Legend overlay */}
          {graph && graph.nodes.length > 0 && (
            <div
              style={{
                position: "absolute",
                left: 14,
                bottom: 14,
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                gap: 12,
                padding: "8px 12px",
                borderRadius: "var(--radius-md)",
                background: "rgba(18, 19, 24, 0.92)",
                border: "1px solid var(--border-strong)",
                fontSize: 12,
                color: "var(--text-secondary)",
                backdropFilter: "blur(16px)",
                boxShadow: "0 8px 24px rgba(0,0,0,0.45)",
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                <span style={{ width: 8, height: 8, borderRadius: "50%", background: "#38bdf8" }} /> Rust (.rs)
              </span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                <span style={{ width: 8, height: 8, borderRadius: "50%", background: "#10b981" }} /> TS / React
              </span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                <span style={{ width: 8, height: 8, borderRadius: "50%", background: "#818cf8" }} /> Python (.py)
              </span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                <span style={{ width: 8, height: 8, borderRadius: "50%", background: "#a78bfa" }} /> C / C++
              </span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                <span style={{ width: 8, height: 8, borderRadius: "50%", background: "#f59e0b" }} /> Config / Other
              </span>
              {graph.cycleCount > 0 && (
                <span style={{ display: "inline-flex", alignItems: "center", gap: 5, color: "#fb7185" }}>
                  <span style={{ width: 8, height: 8, borderRadius: "50%", background: "#f43f5e" }} /> Cycle
                </span>
              )}
              <span style={{ color: "var(--text-muted)", fontSize: 11.5 }}>
                Arrows: imports → · Scroll to zoom · Drag to pan
              </span>
            </div>
          )}

          {graph && graph.nodes.length > 0 && (
            <div
              data-hud="true"
              style={{
                position: "absolute",
                right: 14,
                bottom: 14,
                display: "flex",
                alignItems: "center",
                gap: 4,
                padding: "4px 6px",
                borderRadius: "var(--radius-md)",
                background: "rgba(18, 19, 24, 0.92)",
                border: "1px solid var(--border-strong)",
                backdropFilter: "blur(16px)",
                boxShadow: "0 8px 24px rgba(0,0,0,0.45)",
              }}
            >
              <button
                type="button"
                className="btn-ghost"
                style={{ width: 26, height: 26, borderRadius: 6, fontSize: 15, fontWeight: 600, display: "flex", alignItems: "center", justifyContent: "center" }}
                onClick={() => applyZoom(zoomRef.current / 1.2)}
                title="Zoom Out (⌘-)"
                aria-label="Zoom Out"
              >
                −
              </button>
              <button
                type="button"
                className="btn-ghost mono"
                style={{ minWidth: 50, height: 26, padding: "0 6px", borderRadius: 6, fontSize: 11.5, color: "var(--text-secondary)" }}
                onClick={resetView}
                title="Reset Zoom to 100% (⌘0)"
              >
                {Math.round(zoom * 100)}%
              </button>
              <button
                type="button"
                className="btn-ghost"
                style={{ width: 26, height: 26, borderRadius: 6, fontSize: 15, fontWeight: 600, display: "flex", alignItems: "center", justifyContent: "center" }}
                onClick={() => applyZoom(zoomRef.current * 1.2)}
                title="Zoom In (⌘+)"
                aria-label="Zoom In"
              >
                +
              </button>
            </div>
          )}
        </div>

        {/* Sliding Resize Handle for Right-hand Inspector */}
        <div
          role="separator"
          aria-orientation="vertical"
          title="Drag to resize Inspector"
          className={`split-resizer ${resizingInspector ? "dragging" : ""}`}
          onMouseDown={(e) => {
            e.preventDefault();
            window.getSelection()?.removeAllRanges();
            setResizingInspector(true);
          }}
        />

        {/* Right-hand Inspector */}
        <aside
          style={{
            width: inspectorWidth,
            flexShrink: 0,
            borderLeft: "1px solid var(--border-hairline)",
            background: "var(--bg-chrome)",
            display: "flex",
            flexDirection: "column",
            minHeight: 0,
          }}
        >
          <div className="pane-header" style={{ padding: "8px 12px" }}>
            <span className="section-title">Inspector</span>
            {selectedNode && (
              <button
                type="button"
                className="btn-ghost"
                style={{ fontSize: 13, lineHeight: 1, padding: "2px 6px", borderRadius: 4 }}
                onClick={() => setSelectedId(null)}
                title="Close Inspector (Esc)"
              >
                ×
              </button>
            )}
          </div>
          <div
            style={{
              flex: 1,
              minHeight: 0,
              overflowY: "auto",
              padding: 12,
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            {!selectedNode ? (
              <div className="empty-state" style={{ padding: "28px 10px", fontSize: 12 }}>
                Select a module node in the graph to inspect imports, dependents, and transitive blast radius.
              </div>
            ) : (
              <>
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                    <span className="mono truncate" style={{ fontSize: 12.5, fontWeight: 600 }} title={selectedNode.id}>
                      {selectedNode.name}
                    </span>
                    {selectedNode.inCycle && <span className="pill pill-rose">Cycle</span>}
                  </div>
                  <div className="mono muted truncate" style={{ fontSize: 11 }} title={selectedNode.id}>
                    {selectedNode.id}
                  </div>
                </div>

                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 6 }}>
                  {(
                    [
                      { id: "imports", label: "Imports", count: directImports.size },
                      { id: "direct", label: "Direct", count: directDependents.size },
                      { id: "blast", label: "Blast", count: selectedNode.blastRadius.length },
                    ] as const
                  ).map((item) => {
                    const active = inspectorTab === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => setInspectorTab(item.id)}
                        style={{
                          padding: "6px 8px",
                          borderRadius: 6,
                          textAlign: "left",
                          background: active ? "var(--accent-bg)" : "var(--bg-input)",
                          border: active
                            ? "1px solid rgba(99, 102, 241, 0.45)"
                            : "1px solid var(--border-hairline)",
                        }}
                      >
                        <div className="field-label">{item.label}</div>
                        <div
                          className="mono"
                          style={{
                            fontSize: 14,
                            fontWeight: 600,
                            color:
                              item.id === "blast" && item.count > 0
                                ? "var(--amber-text)"
                                : "var(--text-primary)",
                          }}
                        >
                          {item.count}
                        </div>
                      </button>
                    );
                  })}
                </div>

                <div style={{ display: "flex", gap: 6 }}>
                  <button
                    type="button"
                    className="btn btn-primary"
                    style={{ flex: 1, padding: "5px 8px", fontSize: 11.5 }}
                    onClick={() => void handleOpenFile(selectedNode.id)}
                  >
                    Open File
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ padding: "5px 8px", fontSize: 11.5 }}
                    onClick={() => onCopy(selectedNode.id, "Module Path")}
                  >
                    Copy Path
                  </button>
                </div>

                {(() => {
                  const listIds =
                    inspectorTab === "imports"
                      ? Array.from(directImports).sort()
                      : inspectorTab === "direct"
                        ? Array.from(directDependents).sort()
                        : [...selectedNode.blastRadius].sort();
                  const sectionTitle =
                    inspectorTab === "imports"
                      ? `Imports (${listIds.length})`
                      : inspectorTab === "direct"
                        ? `Direct Dependents (${listIds.length})`
                        : `Blast Radius (${listIds.length})`;
                  const emptyText =
                    inspectorTab === "imports"
                      ? "No outgoing static imports."
                      : inspectorTab === "direct"
                        ? "No direct dependents."
                        : "No transitive dependents (leaf module).";

                  return (
                    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                      <div className="field-label">{sectionTitle}</div>
                      {listIds.length === 0 ? (
                        <div className="muted" style={{ fontSize: 11.5 }}>
                          {emptyText}
                        </div>
                      ) : (
                        <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                          {listIds.map((depId) => {
                            const depNode = graph?.nodes.find((n) => n.id === depId);
                            const isExpanded = expandedDetailId === depId;
                            return (
                              <div
                                key={depId}
                                style={{
                                  borderRadius: 6,
                                  border: isExpanded
                                    ? "1px solid rgba(99, 102, 241, 0.35)"
                                    : "1px solid var(--border-hairline)",
                                  background: isExpanded ? "rgba(99, 102, 241, 0.08)" : "var(--bg-elevated)",
                                  overflow: "hidden",
                                }}
                              >
                                <button
                                  type="button"
                                  className="compact-row"
                                  style={{
                                    width: "100%",
                                    justifyContent: "space-between",
                                    padding: "5px 8px",
                                    textAlign: "left",
                                    gap: 6,
                                  }}
                                  onClick={() =>
                                    setExpandedDetailId((prev) => (prev === depId ? null : depId))
                                  }
                                  title={depId}
                                >
                                  <span className="mono truncate" style={{ fontSize: 11.5, flex: 1 }}>
                                    {depNode?.name ?? depId.split("/").pop() ?? depId}
                                  </span>
                                  <span className="mono shrink-0" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
                                    {isExpanded ? "▾" : "▸"}
                                  </span>
                                </button>
                                {isExpanded && (
                                  <div
                                    style={{
                                      padding: "6px 8px 8px",
                                      borderTop: "1px solid var(--border-hairline)",
                                      display: "flex",
                                      flexDirection: "column",
                                      gap: 6,
                                      fontSize: 11,
                                    }}
                                  >
                                    <div className="mono break-anywhere" style={{ color: "var(--text-secondary)" }}>
                                      {depId}
                                    </div>
                                    {depNode && (
                                      <div className="mono" style={{ color: "var(--text-muted)", fontSize: 10.5 }}>
                                        {depNode.group} · {depNode.importsCount} imp · {depNode.dependentsCount} dir · {depNode.blastRadius.length} blast
                                        {depNode.inCycle ? " · cycle" : ""}
                                      </div>
                                    )}
                                    <div style={{ display: "flex", gap: 6 }}>
                                      <button
                                        type="button"
                                        className="btn btn-primary btn-sm"
                                        style={{ padding: "2px 8px", fontSize: 10.5 }}
                                        onClick={() => setSelectedId(depId)}
                                      >
                                        Focus
                                      </button>
                                      <button
                                        type="button"
                                        className="btn btn-secondary btn-sm"
                                        style={{ padding: "2px 8px", fontSize: 10.5 }}
                                        onClick={() => void handleOpenFile(depId)}
                                      >
                                        Open
                                      </button>
                                      <button
                                        type="button"
                                        className="btn btn-secondary btn-sm"
                                        style={{ padding: "2px 8px", fontSize: 10.5 }}
                                        onClick={() => onCopy(depId, "Module Path")}
                                      >
                                        Copy
                                      </button>
                                    </div>
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                })()}
              </>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
