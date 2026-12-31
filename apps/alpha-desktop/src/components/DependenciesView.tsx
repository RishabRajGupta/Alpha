import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { alphaApi, normalizeError } from "../api/tauri";
import type { DependencyGraph, DepNode } from "../types/alpha";
import { Button, EmptyState, Input, Toolbar } from "./ui";

interface Props {
  onCopy: (text: string, label: string) => void;
  onNotify: (kind: "success" | "warning" | "error", title: string, detail?: string) => void;
  onOpenFile?: (path: string) => void;
}

type LangBucket = "rust" | "ts" | "python" | "cpp" | "other";

let measureCanvasCtx: CanvasRenderingContext2D | null = null;
function measureTextPx(text: string, fontSize: number): number {
  if (typeof document !== "undefined") {
    if (!measureCanvasCtx) {
      const c = document.createElement("canvas");
      measureCanvasCtx = c.getContext("2d");
    }
    if (measureCanvasCtx) {
      measureCanvasCtx.font = `${fontSize}px Menlo, "SF Mono", ui-monospace, monospace`;
      const w = measureCanvasCtx.measureText(text).width;
      if (w > 0) return w;
    }
  }
  return text.length * fontSize * 0.65;
}

/**
 * Enumerate distinct elementary cycle loops from directed edges (bounded for safety).
 * Counts cycles as loops rather than files or edges.
 */
function findCycleLoops(edges: Array<{ from: string; to: string }>, maxLoops = 48): string[][] {
  const adj = new Map<string, string[]>();
  const nodesSet = new Set<string>();
  for (const e of edges) {
    nodesSet.add(e.from);
    nodesSet.add(e.to);
    const list = adj.get(e.from) ?? [];
    if (!list.includes(e.to)) list.push(e.to);
    adj.set(e.from, list);
  }
  const nodes = Array.from(nodesSet).sort();
  const loops: string[][] = [];
  const seenKeys = new Set<string>();

  for (let startIdx = 0; startIdx < nodes.length && loops.length < maxLoops; startIdx++) {
    const start = nodes[startIdx];
    const allowed = new Set(nodes.slice(startIdx));
    const stack: string[] = [start];
    const onStack = new Set<string>([start]);

    const dfs = (u: string) => {
      if (loops.length >= maxLoops) return;
      for (const v of adj.get(u) ?? []) {
        if (!allowed.has(v)) continue;
        if (v === start) {
          const cycle = [...stack];
          const key = cycle.join("->");
          if (!seenKeys.has(key)) {
            seenKeys.add(key);
            loops.push(cycle);
          }
        } else if (!onStack.has(v) && stack.length < 12) {
          onStack.add(v);
          stack.push(v);
          dfs(v);
          stack.pop();
          onStack.delete(v);
        }
      }
    };
    dfs(start);
  }
  return loops;
}

function crateOrFolderGroup(node: DepNode): string {
  const parts = node.id.split("/").filter(Boolean);
  if (parts.length >= 2 && (parts[0] === "crates" || parts[0] === "apps" || parts[0] === "docs")) {
    return `${parts[0]}/${parts[1]}`;
  }
  return node.group || ".";
}

function truncateMapLabel(text: string, maxLen = 22): string {
  if (text.length <= maxLen) return text;
  const keep = Math.floor((maxLen - 1) / 2);
  return `${text.slice(0, keep)}…${text.slice(-(maxLen - 1 - keep))}`;
}

function langBucket(name: string): LangBucket {
  const lower = name.toLowerCase();
  if (lower.endsWith(".rs")) return "rust";
  if (lower.endsWith(".ts") || lower.endsWith(".tsx") || lower.endsWith(".js") || lower.endsWith(".jsx")) {
    return "ts";
  }
  if (lower.endsWith(".py")) return "python";
  if (
    lower.endsWith(".c") ||
    lower.endsWith(".cpp") ||
    lower.endsWith(".cc") ||
    lower.endsWith(".h") ||
    lower.endsWith(".hpp")
  ) {
    return "cpp";
  }
  return "other";
}

function langColor(name: string): string {
  switch (langBucket(name)) {
    case "rust":
      return "#0284c7";
    case "ts":
      return "#059669";
    case "python":
      return "#6366f1";
    case "cpp":
      return "#7c3aed";
    default:
      return "#d97706";
  }
}

interface RenderItem {
  kind: "group" | "file";
  id: string;
  label: string;
  sublabel?: string;
  group: string;
  x: number;
  y: number;
  r: number;
  color: string;
  inCycle: boolean;
  count?: number;
  node?: DepNode;
}

interface GroupFrame {
  group: string;
  x: number;
  y: number;
  w: number;
  h: number;
  count: number;
}

interface RenderEdge {
  from: string;
  to: string;
  count: number;
  circular: boolean;
  isGroupPair: boolean;
}

/**
 * Compute layered group placement by dependency direction:
 * users (callers) at the top, foundations (callees) at the bottom,
 * cycles grouped in the same SCC/layer, and barycenter-ordered to reduce crossings.
 */
function assignLayeredGroups(
  groupKeys: string[],
  groupLinks: Array<{ from: string; to: string }>
): string[][] {
  const keyToIdx = new Map<string, number>();
  groupKeys.forEach((k, i) => keyToIdx.set(k, i));

  const adj: number[][] = groupKeys.map(() => []);
  for (const l of groupLinks) {
    const u = keyToIdx.get(l.from);
    const v = keyToIdx.get(l.to);
    if (u !== undefined && v !== undefined && u !== v) {
      if (!adj[u].includes(v)) adj[u].push(v);
    }
  }

  // Tarjan's SCC so cyclic groups stay in the same layer
  let index = 0;
  const indices = new Array<number>(groupKeys.length).fill(-1);
  const lowlink = new Array<number>(groupKeys.length).fill(0);
  const onStack = new Array<boolean>(groupKeys.length).fill(false);
  const stack: number[] = [];
  const sccs: number[][] = [];
  const nodeToScc = new Array<number>(groupKeys.length).fill(0);

  const strongConnect = (v: number) => {
    indices[v] = index;
    lowlink[v] = index;
    index++;
    stack.push(v);
    onStack[v] = true;
    for (const w of adj[v]) {
      if (indices[w] === -1) {
        strongConnect(w);
        lowlink[v] = Math.min(lowlink[v], lowlink[w]);
      } else if (onStack[w]) {
        lowlink[v] = Math.min(lowlink[v], indices[w]);
      }
    }
    if (lowlink[v] === indices[v]) {
      const comp: number[] = [];
      while (true) {
        const w = stack.pop()!;
        onStack[w] = false;
        nodeToScc[w] = sccs.length;
        comp.push(w);
        if (w === v) break;
      }
      sccs.push(comp);
    }
  };

  for (let i = 0; i < groupKeys.length; i++) {
    if (indices[i] === -1) strongConnect(i);
  }

  // Condensation DAG edges: u_scc -> v_scc (user -> foundation)
  const sccAdj: Set<number>[] = sccs.map(() => new Set<number>());
  const inDeg = new Array<number>(sccs.length).fill(0);
  for (let u = 0; u < groupKeys.length; u++) {
    for (const v of adj[u]) {
      const su = nodeToScc[u];
      const sv = nodeToScc[v];
      if (su !== sv && !sccAdj[su].has(sv)) {
        sccAdj[su].add(sv);
        inDeg[sv]++;
      }
    }
  }

  // Longest-path layer assignment from top-level users (inDeg === 0)
  const sccLayer = new Array<number>(sccs.length).fill(0);
  const queue: number[] = [];
  const remInDeg = [...inDeg];
  for (let s = 0; s < sccs.length; s++) {
    if (remInDeg[s] === 0) queue.push(s);
  }
  while (queue.length > 0) {
    const u = queue.shift()!;
    for (const v of sccAdj[u]) {
      sccLayer[v] = Math.max(sccLayer[v], sccLayer[u] + 1);
      remInDeg[v]--;
      if (remInDeg[v] === 0) queue.push(v);
    }
  }

  const maxLayer = sccLayer.reduce((m, l) => Math.max(m, l), 0);
  const layers: string[][] = Array.from({ length: maxLayer + 1 }, () => []);
  sccs.forEach((comp, sIdx) => {
    const l = sccLayer[sIdx];
    const sortedNames = comp.map((ni) => groupKeys[ni]).sort();
    layers[l].push(...sortedNames);
  });

  // Barycenter passes to minimize crossings across adjacent layers
  const revAdj: number[][] = groupKeys.map(() => []);
  for (let u = 0; u < groupKeys.length; u++) {
    for (const v of adj[u]) revAdj[v].push(u);
  }

  for (let pass = 0; pass < 3; pass++) {
    // Top-down pass
    for (let l = 1; l < layers.length; l++) {
      const prevPos = new Map<string, number>();
      layers[l - 1].forEach((k, idx) => prevPos.set(k, idx));
      layers[l].sort((a, b) => {
        const bary = (k: string) => {
          const ni = keyToIdx.get(k)!;
          const preds = revAdj[ni].map((p) => prevPos.get(groupKeys[p])).filter((v): v is number => v !== undefined);
          if (preds.length === 0) return Number.MAX_SAFE_INTEGER;
          return preds.reduce((s, x) => s + x, 0) / preds.length;
        };
        return bary(a) - bary(b) || a.localeCompare(b);
      });
    }
    // Bottom-up pass
    for (let l = layers.length - 2; l >= 0; l--) {
      const nextPos = new Map<string, number>();
      layers[l + 1].forEach((k, idx) => nextPos.set(k, idx));
      layers[l].sort((a, b) => {
        const bary = (k: string) => {
          const ni = keyToIdx.get(k)!;
          const succs = adj[ni].map((s) => nextPos.get(groupKeys[s])).filter((v): v is number => v !== undefined);
          if (succs.length === 0) return Number.MAX_SAFE_INTEGER;
          return succs.reduce((s, x) => s + x, 0) / succs.length;
        };
        return bary(a) - bary(b) || a.localeCompare(b);
      });
    }
  }

  return layers.filter((l) => l.length > 0);
}

export function DependenciesView({ onCopy, onNotify, onOpenFile }: Props) {
  const [graph, setGraph] = useState<DependencyGraph | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(() => new Set());
  const [includeDotFolders, setIncludeDotFolders] = useState(false);
  const [focusDepth, setFocusDepth] = useState<0 | 1 | 2>(0);
  const [legendFilter, setLegendFilter] = useState<LangBucket | "cycle" | null>(null);
  const [inspectorOpen, setInspectorOpen] = useState(true);
  const [inspectorSection, setInspectorSection] = useState<"all" | "cycles">("all");
  const [inspectorTab, setInspectorTab] = useState<"imports" | "direct" | "blast">("imports");
  const [expandedDetailId, setExpandedDetailId] = useState<string | null>(null);
  const [inspectorWidth, setInspectorWidth] = useState<number>(() => {
    try {
      const saved = Number(localStorage.getItem("alpha.codeMapInspectorWidth"));
      return Number.isFinite(saved) && saved >= 240 && saved <= 520 ? saved : 300;
    } catch {
      return 300;
    }
  });
  const [resizingInspector, setResizingInspector] = useState(false);
  const [filter, setFilter] = useState("");
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [isPanning, setIsPanning] = useState(false);
  const [viewportSize, setViewportSize] = useState({ width: 960, height: 640 });
  const viewportRef = useRef<HTMLDivElement>(null);
  const zoomRef = useRef(zoom);
  const panRef = useRef(pan);
  const viewportSizeRef = useRef(viewportSize);
  zoomRef.current = zoom;
  panRef.current = pan;
  viewportSizeRef.current = viewportSize;

  const dragRef = useRef({
    active: false,
    moved: false,
    startClientX: 0,
    startClientY: 0,
    startPanX: 0,
    startPanY: 0,
  });

  useEffect(() => {
    const el = viewportRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const update = () => {
      const rect = el.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        setViewportSize({ width: rect.width, height: rect.height });
      }
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const applyZoom = useCallback((nextZoomRaw: number, clientX?: number, clientY?: number) => {
    const oldZoom = zoomRef.current;
    const oldPan = panRef.current;
    const nextZoom = Math.max(0.25, Math.min(3.5, Number(nextZoomRaw.toFixed(3))));
    if (nextZoom === oldZoom) return;
    const vw = viewportSizeRef.current.width || 960;
    const vh = viewportSizeRef.current.height || 640;
    const rect = viewportRef.current?.getBoundingClientRect();
    let nx = 0.5;
    let ny = 0.5;
    if (rect && rect.width > 0 && rect.height > 0 && clientX !== undefined && clientY !== undefined) {
      nx = (clientX - rect.left) / rect.width;
      ny = (clientY - rect.top) / rect.height;
    }
    const oldW = vw / oldZoom;
    const oldH = vh / oldZoom;
    const newW = vw / nextZoom;
    const newH = vh / nextZoom;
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

  const loadGraph = useCallback(
    async (dots: boolean) => {
      setLoading(true);
      setError(null);
      try {
        const g = await alphaApi.repoDependencyGraph(dots);
        setGraph(g);
        setSelectedId((prev) => (prev && g.nodes.some((n) => n.id === prev) ? prev : null));
      } catch (err) {
        const msg = normalizeError(err).message;
        setError(msg);
        onNotify("error", "Failed to analyze dependencies", msg);
      } finally {
        setLoading(false);
      }
    },
    [onNotify]
  );

  useEffect(() => {
    void loadGraph(includeDotFolders);
  }, [loadGraph, includeDotFolders]);

  useEffect(() => {
    if (!resizingInspector) return;
    document.documentElement.classList.add("is-resizing");
    window.getSelection()?.removeAllRanges();
    const onMove = (e: MouseEvent) => {
      const next = Math.max(240, Math.min(520, Math.round(window.innerWidth - e.clientX)));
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
    if (!selectedId) setFocusDepth(0);
  }, [selectedId, inspectorTab]);

  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      if (!e.ctrlKey && Math.abs(e.deltaX) > Math.abs(e.deltaY) * 1.15) {
        const rect = el.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0) {
          const vw = viewportSizeRef.current.width || rect.width;
          const vh = viewportSizeRef.current.height || rect.height;
          const scaleX = vw / zoomRef.current / rect.width;
          const scaleY = vh / zoomRef.current / rect.height;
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

  const duplicateNames = useMemo(() => {
    const counts = new Map<string, number>();
    const parentCounts = new Map<string, number>();
    for (const n of graph?.nodes ?? []) {
      counts.set(n.name, (counts.get(n.name) ?? 0) + 1);
      const parts = n.id.split("/").filter(Boolean);
      const parentKey = parts.length >= 2 ? `${parts[parts.length - 2]}/${n.name}` : n.name;
      parentCounts.set(parentKey, (parentCounts.get(parentKey) ?? 0) + 1);
    }
    const dups = new Set<string>();
    for (const [name, c] of counts.entries()) {
      if (c > 1) dups.add(name);
    }
    return { dups, parentCounts };
  }, [graph]);

  const nodeDisplayLabel = useCallback(
    (node: DepNode) => {
      if (!duplicateNames.dups.has(node.name)) {
        return truncateMapLabel(node.name, 26);
      }
      const parts = node.id.split("/").filter(Boolean);
      const parentName = parts.length >= 2 ? parts[parts.length - 2] : "";
      const parentKey = parentName ? `${parentName}/${node.name}` : node.name;
      if ((duplicateNames.parentCounts.get(parentKey) ?? 0) <= 1 && parentName) {
        return truncateMapLabel(parentKey, 28);
      }
      const g = crateOrFolderGroup(node);
      const shortGroup = g.split("/").pop() ?? g;
      if (parentName && parentName !== shortGroup) {
        return truncateMapLabel(`${shortGroup}/${parentName}/${node.name}`, 30);
      }
      return truncateMapLabel(`${shortGroup}/${node.name}`, 28);
    },
    [duplicateNames]
  );

  // Focus neighborhood (1 or 2 hops)
  const focusNodeIds = useMemo(() => {
    if (!graph || !selectedId || focusDepth === 0) return null;
    const set = new Set<string>([selectedId]);
    let frontier = new Set<string>([selectedId]);
    for (let step = 0; step < focusDepth; step++) {
      const next = new Set<string>();
      for (const e of graph.edges) {
        if (frontier.has(e.from) && !set.has(e.to)) {
          set.add(e.to);
          next.add(e.to);
        }
        if (frontier.has(e.to) && !set.has(e.from)) {
          set.add(e.from);
          next.add(e.from);
        }
      }
      frontier = next;
    }
    return set;
  }, [graph, selectedId, focusDepth]);

  const filteredNodes = useMemo(() => {
    if (!graph) return [];
    const q = filter.trim().toLowerCase();
    return graph.nodes.filter((n) => {
      if (focusNodeIds && !focusNodeIds.has(n.id)) return false;
      if (legendFilter === "cycle" && !n.inCycle) return false;
      if (legendFilter && legendFilter !== "cycle" && langBucket(n.name) !== legendFilter) {
        return false;
      }
      if (!q) return true;
      return n.id.toLowerCase().includes(q) || n.group.toLowerCase().includes(q);
    });
  }, [graph, filter, focusNodeIds, legendFilter]);

  // Auto-expand groups when filtering by text or focus mode
  const effectiveExpandedGroups = useMemo(() => {
    if (filter.trim() || focusNodeIds) {
      return new Set(filteredNodes.map((n) => crateOrFolderGroup(n)));
    }
    return expandedGroups;
  }, [filter, focusNodeIds, filteredNodes, expandedGroups]);

  // Layered layout by dependency direction + titled boxes for expanded groups
  const { renderItems, groupFrames, renderEdges } = useMemo(() => {
    if (!graph || filteredNodes.length === 0) {
      return {
        renderItems: [] as RenderItem[],
        groupFrames: [] as GroupFrame[],
        renderEdges: [] as RenderEdge[],
      };
    }

    const byGroup = new Map<string, DepNode[]>();
    const nodeGroupMap = new Map<string, string>();
    for (const n of filteredNodes) {
      const g = crateOrFolderGroup(n);
      nodeGroupMap.set(n.id, g);
      const arr = byGroup.get(g) ?? [];
      arr.push(n);
      byGroup.set(g, arr);
    }
    const groupKeys = Array.from(byGroup.keys()).sort();

    // Group-level directed edges for topological layering
    const groupLinks: Array<{ from: string; to: string }> = [];
    for (const e of graph.edges) {
      const gf = nodeGroupMap.get(e.from);
      const gt = nodeGroupMap.get(e.to);
      if (gf && gt && gf !== gt) {
        groupLinks.push({ from: gf, to: gt });
      }
    }

    const layers = assignLayeredGroups(groupKeys, groupLinks);

    // Precompute box size per group using measured label widths so labels never overlap
    const baseMeasureFont = 12;
    const boxMap = new Map<
      string,
      {
        gKey: string;
        groupNodes: DepNode[];
        isExpanded: boolean;
        w: number;
        h: number;
        localCols: number;
        spacingX: number;
        spacingY: number;
      }
    >();

    for (const gKey of groupKeys) {
      const groupNodes = byGroup.get(gKey) ?? [];
      const isExpanded = effectiveExpandedGroups.has(gKey);
      if (!isExpanded) {
        const shortName = gKey === "." ? "(root)" : gKey.replace(/^crates\//, "").replace(/^apps\//, "");
        const lbl = `${shortName} (${groupNodes.length})`;
        const w = Math.max(156, Math.ceil(measureTextPx(lbl, baseMeasureFont)) + 36);
        const h = 88;
        boxMap.set(gKey, { gKey, groupNodes, isExpanded, w, h, localCols: 1, spacingX: 0, spacingY: 0 });
      } else {
        const localCols = Math.max(1, Math.min(5, Math.ceil(Math.sqrt(groupNodes.length))));
        const localRows = Math.ceil(groupNodes.length / localCols);
        const maxMeasuredPx = groupNodes.reduce(
          (m, n) => Math.max(m, measureTextPx(nodeDisplayLabel(n), baseMeasureFont)),
          64
        );
        const titlePx = measureTextPx(`${gKey} (${groupNodes.length})`, baseMeasureFont) + 56;
        const spacingX = Math.max(164, Math.ceil(maxMeasuredPx) + 38);
        const spacingY = 70;
        const w = Math.max(240, titlePx, localCols * spacingX + 40);
        const h = localRows * spacingY + 72;
        boxMap.set(gKey, { gKey, groupNodes, isExpanded, w, h, localCols, spacingX, spacingY });
      }
    }

    // Spread layers across the canvas width while keeping generous gaps
    const minGapX = 44;
    const gapY = 64;
    const targetSpanW = Math.max(920, viewportSize.width * 0.92);
    const items: RenderItem[] = [];
    const frames: GroupFrame[] = [];
    const nodeToRenderId = new Map<string, string>();

    let curY = 24;
    for (const layerKeys of layers) {
      const layerBoxes = layerKeys.map((k) => boxMap.get(k)!).filter(Boolean);
      const sumWidths = layerBoxes.reduce((s, b) => s + b.w, 0);
      const extraSpace = Math.max(0, targetSpanW - sumWidths);
      const gapX =
        layerBoxes.length > 1
          ? Math.max(minGapX, Math.min(180, extraSpace / (layerBoxes.length + 1)))
          : minGapX;
      const totalW = sumWidths + Math.max(0, layerBoxes.length - 1) * gapX;
      const layerH = layerBoxes.reduce((m, b) => Math.max(m, b.h), 0);
      let curX = -totalW / 2;

      for (const box of layerBoxes) {
        const bx = curX;
        const by = curY + (layerH - box.h) / 2;
        if (!box.isExpanded) {
          const gid = `group:${box.gKey}`;
          const anyCycle = box.groupNodes.some((n) => n.inCycle);
          const shortName = box.gKey === "." ? "(root)" : box.gKey.replace(/^crates\//, "").replace(/^apps\//, "");
          items.push({
            kind: "group",
            id: gid,
            label: `${shortName} (${box.groupNodes.length})`,
            sublabel: box.gKey,
            group: box.gKey,
            x: bx + box.w / 2,
            y: by + box.h / 2 - 6,
            r: Math.min(20, 11 + Math.sqrt(box.groupNodes.length) * 2),
            color: anyCycle ? "#f43f5e" : "#6366f1",
            inCycle: anyCycle,
            count: box.groupNodes.length,
          });
          for (const n of box.groupNodes) {
            nodeToRenderId.set(n.id, gid);
          }
        } else {
          frames.push({
            group: box.gKey,
            x: bx,
            y: by,
            w: box.w,
            h: box.h,
            count: box.groupNodes.length,
          });
          box.groupNodes.forEach((node, i) => {
            const lc = i % box.localCols;
            const lr = Math.floor(i / box.localCols);
            const nx = bx + 20 + box.spacingX * (lc + 0.5);
            const ny = by + 38 + box.spacingY * (lr + 0.4);
            const r = Math.min(9, 5 + node.dependentsCount * 0.45);
            items.push({
              kind: "file",
              id: node.id,
              label: nodeDisplayLabel(node),
              sublabel: node.id,
              group: box.gKey,
              x: nx,
              y: ny,
              r,
              color: node.inCycle ? "#f43f5e" : langColor(node.name),
              inCycle: node.inCycle,
              node,
            });
            nodeToRenderId.set(node.id, node.id);
          });
        }
        curX += box.w + gapX;
      }
      curY += layerH + gapY;
    }

    // Aggregate edges between rendered items
    const edgeMap = new Map<string, RenderEdge>();
    for (const e of graph.edges) {
      const from = nodeToRenderId.get(e.from);
      const to = nodeToRenderId.get(e.to);
      if (!from || !to || from === to) continue;
      const key = `${from}->${to}`;
      const existing = edgeMap.get(key);
      if (existing) {
        existing.count += 1;
        if (e.circular) existing.circular = true;
      } else {
        edgeMap.set(key, {
          from,
          to,
          count: 1,
          circular: e.circular,
          isGroupPair: from.startsWith("group:") && to.startsWith("group:"),
        });
      }
    }

    return { renderItems: items, groupFrames: frames, renderEdges: Array.from(edgeMap.values()) };
  }, [graph, filteredNodes, effectiveExpandedGroups, nodeDisplayLabel, viewportSize.width]);

  const itemById = useMemo(() => {
    const m = new Map<string, RenderItem>();
    for (const it of renderItems) m.set(it.id, it);
    return m;
  }, [renderItems]);

  const fitToScreen = useCallback(() => {
    if (renderItems.length === 0) {
      resetView();
      return;
    }
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const it of renderItems) {
      const padX = Math.max(80, Math.ceil(measureTextPx(it.label, 12) / 2) + 20);
      minX = Math.min(minX, it.x - padX);
      maxX = Math.max(maxX, it.x + padX);
      minY = Math.min(minY, it.y - it.r - 18);
      maxY = Math.max(maxY, it.y + it.r + 36);
    }
    for (const fr of groupFrames) {
      minX = Math.min(minX, fr.x - 16);
      maxX = Math.max(maxX, fr.x + fr.w + 16);
      minY = Math.min(minY, fr.y - 16);
      maxY = Math.max(maxY, fr.y + fr.h + 16);
    }
    const vw = viewportSizeRef.current.width || 960;
    const vh = viewportSizeRef.current.height || 640;
    // Reserve bottom clearance for the floating legend + zoom HUD so no node sits behind them
    const topPadPx = 18;
    const bottomHudReservePx = 76;
    const sidePadPx = 24;
    const usableW = Math.max(200, vw - sidePadPx * 2);
    const usableH = Math.max(160, vh - topPadPx - bottomHudReservePx);
    const spanW = Math.max(160, maxX - minX);
    const spanH = Math.max(160, maxY - minY);
    const nextZoom = Math.max(0.25, Math.min(1.5, Math.min(usableW / spanW, usableH / spanH)));
    const viewW = vw / nextZoom;
    const viewH = vh / nextZoom;
    const centerShiftY = (bottomHudReservePx - topPadPx) / (2 * nextZoom);
    const nextPan = {
      x: minX + spanW / 2 - viewW / 2,
      y: minY + spanH / 2 - viewH / 2 + centerShiftY,
    };
    zoomRef.current = nextZoom;
    panRef.current = nextPan;
    setZoom(nextZoom);
    setPan(nextPan);
  }, [renderItems, groupFrames, resetView]);

  const selectFileNode = useCallback(
    (nodeId: string) => {
      const node = graph?.nodes.find((n) => n.id === nodeId);
      if (node) {
        const g = crateOrFolderGroup(node);
        setExpandedGroups((prev) => {
          if (prev.has(g)) return prev;
          const next = new Set(prev);
          next.add(g);
          return next;
        });
      }
      setSelectedId(nodeId);
      setInspectorOpen(true);
    },
    [graph]
  );

  // Fit graph automatically when graph loads, groups expand/collapse, or canvas width changes
  useEffect(() => {
    if (renderItems.length > 0) {
      fitToScreen();
    }
  }, [renderItems.length, groupFrames.length, viewportSize.width, fitToScreen]);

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

  const blastSet = useMemo(() => new Set(selectedNode?.blastRadius ?? []), [selectedNode]);

  const activeId = hoveredId ?? selectedId;

  // Connected item IDs for the currently hovered/selected node (both file and group level)
  const activeConnectedIds = useMemo(() => {
    const out = new Set<string>();
    if (!activeId) return out;
    for (const e of renderEdges) {
      if (e.from === activeId) out.add(e.to);
      if (e.to === activeId) out.add(e.from);
    }
    return out;
  }, [activeId, renderEdges]);

  const cycleLoops = useMemo(
    () => (graph ? findCycleLoops(graph.edges.filter((e) => e.circular)) : []),
    [graph]
  );

  const cycleNodes = useMemo(
    () => (graph?.nodes ?? []).filter((n) => n.inCycle).sort((a, b) => a.id.localeCompare(b.id)),
    [graph]
  );
  const mostDependedOn = useMemo(
    () =>
      [...(graph?.nodes ?? [])]
        .filter((n) => n.dependentsCount > 0)
        .sort((a, b) => b.dependentsCount - a.dependentsCount || a.id.localeCompare(b.id))
        .slice(0, 12),
    [graph]
  );
  const unconnectedNodes = useMemo(
    () =>
      (graph?.nodes ?? [])
        .filter((n) => n.importsCount === 0 && n.dependentsCount === 0)
        .sort((a, b) => a.id.localeCompare(b.id))
        .slice(0, 20),
    [graph]
  );

  const handleOpenInEditor = (relPath: string) => {
    if (onOpenFile) {
      onOpenFile(relPath);
    } else {
      window.dispatchEvent(new CustomEvent("alpha://open-file", { detail: { path: relPath } }));
    }
  };

  // Guarantee labels never render below 11px on screen regardless of zoom
  const svgLabelFontSize = Math.max(11, Math.ceil(11 / Math.max(0.25, zoom)));

  const toggleBtnStyle = (on: boolean): React.CSSProperties => ({
    border: on ? "1px solid var(--accent)" : "1px solid var(--border-hairline)",
    background: on ? "var(--accent-bg)" : "var(--bg-input)",
    color: on ? "var(--text-primary)" : "var(--text-secondary)",
  });

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      <Toolbar
        left={
          <>
            <span className="card-title">Code Map</span>
            {graph && (
              <span className="muted mono" style={{ fontSize: 12, display: "inline-flex", alignItems: "center", gap: 6 }}>
                <span>{graph.nodes.length} files · {graph.edges.length} links ·</span>
                {cycleLoops.length > 0 ? (
                  <button
                    type="button"
                    className="btn-ghost"
                    style={{
                      padding: "1px 6px",
                      borderRadius: 4,
                      fontSize: 12,
                      color: "var(--rose-text)",
                      fontWeight: 600,
                    }}
                    onClick={() => {
                      setSelectedId(null);
                      setInspectorOpen(true);
                      setInspectorSection("cycles");
                    }}
                    title="Inspect cycle loops"
                  >
                    {cycleLoops.length} {cycleLoops.length === 1 ? "cycle" : "cycles"}
                  </button>
                ) : (
                  <span>0 cycles</span>
                )}
              </span>
            )}
          </>
        }
        right={
          <>
            <Input
              noAutocorrect
              placeholder="Filter modules…"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              style={{ width: 150, height: 28, fontSize: 12 }}
            />
            <Button
              size="sm"
              variant="secondary"
              aria-pressed={includeDotFolders}
              style={toggleBtnStyle(includeDotFolders)}
              onClick={() => setIncludeDotFolders((v) => !v)}
              tooltip="Include hidden dot-folders such as .agents/"
            >
              <span
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: "50%",
                  background: includeDotFolders ? "var(--accent)" : "var(--text-disabled)",
                }}
              />
              Dot-folders
            </Button>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                if (effectiveExpandedGroups.size > 0) {
                  setExpandedGroups(new Set());
                } else if (graph) {
                  setExpandedGroups(new Set(graph.nodes.map((n) => crateOrFolderGroup(n))));
                }
              }}
              tooltip="Expand or collapse all folder groups"
            >
              {effectiveExpandedGroups.size > 0 ? "Collapse All" : "Expand All"}
            </Button>
            <Button size="sm" variant="secondary" onClick={fitToScreen} tooltip="Fit graph to screen">
              Fit
            </Button>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void loadGraph(includeDotFolders)}
              disabled={loading}
            >
              {loading ? "Scanning…" : "Rescan"}
            </Button>
            <Button
              size="sm"
              variant="secondary"
              aria-pressed={inspectorOpen}
              style={toggleBtnStyle(inspectorOpen)}
              onClick={() => setInspectorOpen((v) => !v)}
              tooltip="Toggle Inspector panel"
            >
              <span
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: "50%",
                  background: inspectorOpen ? "var(--accent)" : "var(--text-disabled)",
                }}
              />
              Inspector
            </Button>
          </>
        }
      />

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
            if (
              (e.target as HTMLElement).closest("[data-node-id]") ||
              (e.target as HTMLElement).closest("[data-hud]") ||
              (e.target as HTMLElement).closest("[data-group-collapse]")
            ) {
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
            const vw = viewportSizeRef.current.width || rect.width;
            const vh = viewportSizeRef.current.height || rect.height;
            const scaleX = vw / zoomRef.current / rect.width;
            const scaleY = vh / zoomRef.current / rect.height;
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
              !(e.target as HTMLElement).closest("[data-hud]") &&
              !(e.target as HTMLElement).closest("[data-group-collapse]")
            ) {
              setSelectedId(null);
            }
          }}
        >
          {loading && !graph ? (
            <div style={{ padding: 24 }}>
              <EmptyState variant="loading" title="Scanning static imports across workspace…" />
            </div>
          ) : error && !graph ? (
            <div style={{ padding: 24 }}>
              <EmptyState
                variant="error"
                title="Failed to analyze dependencies"
                description={error}
                action={
                  <Button size="sm" variant="secondary" onClick={() => void loadGraph(includeDotFolders)}>
                    Retry
                  </Button>
                }
              />
            </div>
          ) : !graph || graph.nodes.length === 0 ? (
            <div style={{ padding: 24 }}>
              <EmptyState
                title="No supported source files found"
                description="Add .c, .cpp, .h, .hpp, .rs, .ts, .tsx, .js, .jsx, .py, or .go files to visualize module dependencies."
              />
            </div>
          ) : (
            <svg
              width="100%"
              height="100%"
              viewBox={`${pan.x} ${pan.y} ${viewportSize.width / zoom} ${viewportSize.height / zoom}`}
              shapeRendering="geometricPrecision"
              style={{ display: "block", userSelect: "none" }}
            >
              <defs>
                <marker
                  id="arrow-muted"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="var(--svg-edge)" />
                </marker>
                <marker
                  id="arrow-import"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="7"
                  markerHeight="7"
                  orient="auto"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#6366f1" />
                </marker>
                <marker
                  id="arrow-dependent"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="7"
                  markerHeight="7"
                  orient="auto"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#10b981" />
                </marker>
                <marker
                  id="arrow-cycle"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="7"
                  markerHeight="7"
                  orient="auto"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#e11d48" />
                </marker>
              </defs>

              {/* Expanded group titled boxes */}
              <g>
                {groupFrames.map((fr) => {
                  const titleText = `${fr.group} (${fr.count})`;
                  return (
                    <g key={`frame-${fr.group}`}>
                      <rect
                        x={fr.x}
                        y={fr.y}
                        width={fr.w}
                        height={fr.h}
                        rx={10}
                        fill="var(--bg-elevated)"
                        fillOpacity={0.55}
                        stroke="var(--border-strong)"
                        strokeWidth={1.2}
                      />
                      <text
                        x={fr.x + 12}
                        y={fr.y + 20}
                        fill="var(--text-primary)"
                        fontSize={svgLabelFontSize}
                        fontWeight={600}
                        fontFamily="var(--font-mono)"
                      >
                        {titleText}
                      </text>
                      <g
                        data-group-collapse={fr.group}
                        style={{ cursor: "pointer" }}
                        onClick={(e) => {
                          e.stopPropagation();
                          setExpandedGroups((prev) => {
                            const next = new Set(prev);
                            next.delete(fr.group);
                            return next;
                          });
                        }}
                      >
                        <title>Collapse {fr.group}</title>
                        <rect
                          x={fr.x + fr.w - 30}
                          y={fr.y + 6}
                          width={22}
                          height={20}
                          rx={5}
                          fill="var(--bg-input)"
                          stroke="var(--border-hairline)"
                          strokeWidth={1}
                        />
                        <text
                          x={fr.x + fr.w - 19}
                          y={fr.y + 20}
                          textAnchor="middle"
                          fill="var(--text-secondary)"
                          fontSize={13}
                          fontWeight={600}
                        >
                          −
                        </text>
                      </g>
                    </g>
                  );
                })}
              </g>

              {/* Edges */}
              <g>
                {renderEdges.map((edge, idx) => {
                  const isImportOfActive = activeId !== null && edge.from === activeId;
                  const isDependentOfActive = activeId !== null && edge.to === activeId;
                  const isConnected = isImportOfActive || isDependentOfActive;

                  // File-level lines stay hidden until hover or selection
                  if (!edge.isGroupPair && !isConnected) {
                    return null;
                  }

                  const p1 = itemById.get(edge.from);
                  const p2 = itemById.get(edge.to);
                  if (!p1 || !p2) return null;

                  const dx = p2.x - p1.x;
                  const dy = p2.y - p1.y;
                  const dist = Math.hypot(dx, dy) || 1;
                  const ux = dx / dist;
                  const uy = dy / dist;
                  const sx = p1.x + ux * (p1.r + 3);
                  const sy = p1.y + uy * (p1.r + 3);
                  const ex = p2.x - ux * (p2.r + 6);
                  const ey = p2.y - uy * (p2.r + 6);
                  const mx = (sx + ex) / 2 - uy * 16;
                  const my = (sy + ey) / 2 + ux * 16;

                  const dimmed = activeId !== null && !isConnected;
                  const stroke = edge.circular && isConnected
                    ? "#e11d48"
                    : isImportOfActive
                      ? "#6366f1"
                      : isDependentOfActive
                        ? "#10b981"
                        : edge.circular
                          ? "#e11d48"
                          : "var(--svg-edge)";

                  const strokeWidth = isConnected
                    ? 2.1
                    : edge.isGroupPair
                      ? Math.min(5, 1 + Math.log2(edge.count + 1) * 1.05)
                      : 1.2;

                  const strokeOpacity = dimmed
                    ? 0.08
                    : isConnected
                      ? 0.95
                      : edge.circular
                        ? 0.45
                        : 0.22;

                  return (
                    <path
                      key={`${edge.from}->${edge.to}-${idx}`}
                      d={`M ${sx} ${sy} Q ${mx} ${my} ${ex} ${ey}`}
                      fill="none"
                      stroke={stroke}
                      strokeWidth={strokeWidth}
                      strokeOpacity={strokeOpacity}
                      markerEnd={
                        !isConnected
                          ? undefined
                          : edge.circular
                            ? "url(#arrow-cycle)"
                            : isImportOfActive
                              ? "url(#arrow-import)"
                              : "url(#arrow-dependent)"
                      }
                    />
                  );
                })}

                {/* Nodes */}
                {renderItems.map((item) => {
                  const isSelected = item.id === selectedId || item.id === hoveredId;
                  const isNeighbor =
                    activeId !== null &&
                    (activeConnectedIds.has(item.id) ||
                      directImports.has(item.id) ||
                      directDependents.has(item.id) ||
                      blastSet.has(item.id));
                  const dimmed = activeId !== null && !isSelected && !isNeighbor;

                  const pillW = Math.ceil(measureTextPx(item.label, svgLabelFontSize)) + 16;
                  const pillH = svgLabelFontSize + 6;

                  return (
                    <g
                      key={item.id}
                      data-node-id={item.id}
                      transform={`translate(${item.x}, ${item.y})`}
                      style={{ cursor: "pointer", opacity: dimmed ? 0.16 : 1 }}
                      onMouseEnter={() => setHoveredId(item.id)}
                      onMouseLeave={() => setHoveredId((prev) => (prev === item.id ? null : prev))}
                      onClick={(e) => {
                        e.stopPropagation();
                        if (item.kind === "group") {
                          setExpandedGroups((prev) => {
                            const next = new Set(prev);
                            next.add(item.group);
                            return next;
                          });
                        } else {
                          setSelectedId((prev) => (prev === item.id ? null : item.id));
                        }
                      }}
                    >
                      <title>{item.sublabel ?? item.label}</title>
                      {isSelected && (
                        <circle
                          r={item.r + 5}
                          fill="none"
                          stroke="var(--accent)"
                          strokeWidth={1.6}
                          strokeOpacity={0.9}
                        />
                      )}
                      <circle
                        r={item.r}
                        fill={item.kind === "group" ? "var(--bg-elevated)" : item.color}
                        stroke={item.kind === "group" ? item.color : "var(--bg-canvas)"}
                        strokeWidth={item.kind === "group" ? 2 : 1.5}
                      />
                      {item.kind === "group" && item.count !== undefined && (
                        <text
                          y={3.5}
                          textAnchor="middle"
                          fill="var(--text-primary)"
                          fontSize={Math.max(10, svgLabelFontSize - 1)}
                          fontWeight={600}
                          fontFamily="var(--font-mono)"
                        >
                          {item.count}
                        </text>
                      )}
                      <g transform={`translate(0, ${item.r + pillH * 0.72 + 4})`}>
                        <rect
                          x={-pillW / 2}
                          y={-pillH / 2}
                          width={pillW}
                          height={pillH}
                          rx={4}
                          fill="var(--svg-node-bg)"
                          stroke="var(--border-hairline)"
                          strokeWidth={0.85}
                        />
                        <text
                          dominantBaseline="central"
                          textAnchor="middle"
                          fill={isSelected ? "var(--text-primary)" : "var(--svg-label)"}
                          fontSize={svgLabelFontSize}
                          fontFamily="var(--font-mono)"
                        >
                          {item.label}
                        </text>
                      </g>
                    </g>
                  );
                })}
              </g>
            </svg>
          )}

          {/* Legend & Filter Bar */}
          {graph && graph.nodes.length > 0 && (
            <div
              data-hud="true"
              style={{
                position: "absolute",
                left: 14,
                right: 168,
                bottom: 14,
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                gap: "4px 8px",
                padding: "6px 10px",
                borderRadius: "var(--radius-md)",
                background: "var(--bg-elevated)",
                border: "1px solid var(--border-strong)",
                fontSize: 11.5,
                color: "var(--text-secondary)",
                boxShadow: "var(--toast-shadow)",
              }}
            >
              {(
                [
                  { id: "rust", label: "Rust (.rs)", color: "#0284c7" },
                  { id: "ts", label: "TS / React", color: "#059669" },
                  { id: "python", label: "Python (.py)", color: "#6366f1" },
                  { id: "cpp", label: "C / C++", color: "#7c3aed" },
                  { id: "other", label: "Config / Other", color: "#d97706" },
                ] as const
              ).map((item) => {
                const active = legendFilter === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setLegendFilter((prev) => (prev === item.id ? null : item.id))}
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 5,
                      padding: "2px 7px",
                      borderRadius: 4,
                      fontSize: 11.5,
                      background: active ? "var(--accent-bg)" : "transparent",
                      color: active ? "var(--text-primary)" : "var(--text-secondary)",
                      border: active ? "1px solid var(--accent)" : "1px solid transparent",
                    }}
                  >
                    <span style={{ width: 8, height: 8, borderRadius: "50%", background: item.color }} />
                    {item.label}
                  </button>
                );
              })}
              {graph.cycleCount > 0 && (
                <button
                  type="button"
                  aria-pressed={legendFilter === "cycle"}
                  onClick={() => setLegendFilter((prev) => (prev === "cycle" ? null : "cycle"))}
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 5,
                    padding: "2px 7px",
                    borderRadius: 4,
                    fontSize: 11.5,
                    background: legendFilter === "cycle" ? "var(--rose-bg)" : "transparent",
                    color: "var(--rose-text)",
                    border: legendFilter === "cycle" ? "1px solid var(--rose-border)" : "1px solid transparent",
                  }}
                >
                  <span style={{ width: 8, height: 8, borderRadius: "50%", background: "#e11d48" }} />
                  Cycle
                </button>
              )}
              <span style={{ color: "#6366f1", fontSize: 11, fontWeight: 500 }}>→ Imports</span>
              <span style={{ color: "#10b981", fontSize: 11, fontWeight: 500 }}>← Dependents</span>
              <span style={{ color: "var(--text-muted)", fontSize: 11, marginLeft: "auto" }}>
                Hover/select node for file links
              </span>
            </div>
          )}

          {/* Zoom HUD */}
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
                background: "var(--bg-elevated)",
                border: "1px solid var(--border-strong)",
                boxShadow: "var(--toast-shadow)",
              }}
            >
              <Button
                size="sm"
                variant="ghost"
                style={{ width: 26, height: 26, padding: 0 }}
                onClick={() => applyZoom(zoomRef.current / 1.2)}
                tooltip="Zoom Out (⌘-)"
                aria-label="Zoom Out"
              >
                −
              </Button>
              <Button
                size="sm"
                variant="ghost"
                className="mono"
                style={{ minWidth: 48, height: 26, padding: "0 6px", fontSize: 11.5 }}
                onClick={resetView}
                tooltip="Reset Zoom to 100% (⌘0)"
              >
                {Math.round(zoom * 100)}%
              </Button>
              <Button
                size="sm"
                variant="ghost"
                style={{ width: 26, height: 26, padding: 0 }}
                onClick={() => applyZoom(zoomRef.current * 1.2)}
                tooltip="Zoom In (⌘+)"
                aria-label="Zoom In"
              >
                +
              </Button>
            </div>
          )}
        </div>

        {inspectorOpen && (
          <>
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
            <aside
              style={{
                width: inspectorWidth,
                flexShrink: 0,
                borderLeft: "1px solid var(--border-hairline)",
                background: "var(--bg-chrome-solid)",
                display: "flex",
                flexDirection: "column",
                minHeight: 0,
              }}
            >
              <div className="pane-header" style={{ padding: "8px 12px" }}>
                <span className="section-title">Inspector</span>
                <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
                  {selectedNode && (
                    <Button
                      size="sm"
                      variant="ghost"
                      style={{ padding: "2px 6px", height: 24, fontSize: 11.5 }}
                      onClick={() => setSelectedId(null)}
                      tooltip="Clear selection (Esc)"
                    >
                      Overview
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="ghost"
                    style={{ padding: "2px 6px", height: 24 }}
                    onClick={() => setInspectorOpen(false)}
                    tooltip="Collapse Inspector"
                    aria-label="Collapse Inspector"
                  >
                    ×
                  </Button>
                </div>
              </div>
              <div
                style={{
                  flex: 1,
                  minHeight: 0,
                  overflowY: "auto",
                  padding: 12,
                  display: "flex",
                  flexDirection: "column",
                  gap: 14,
                }}
              >
                {!selectedNode ? (
                  <>
                    {(cycleLoops.length > 0 || cycleNodes.length > 0) && (
                      <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                        <div
                          className="field-label"
                          style={{
                            color: inspectorSection === "cycles" ? "var(--rose-text)" : undefined,
                          }}
                        >
                          Cycle Loops ({cycleLoops.length})
                        </div>
                        {cycleLoops.map((loop, lIdx) => (
                          <div
                            key={`loop-${lIdx}`}
                            style={{
                              padding: "6px 8px",
                              borderRadius: 6,
                              background: "var(--rose-bg)",
                              border: "1px solid var(--rose-border)",
                              display: "flex",
                              flexWrap: "wrap",
                              alignItems: "center",
                              gap: 4,
                              fontSize: 11,
                            }}
                          >
                            {loop.map((nid, idx) => {
                              const nObj = graph?.nodes.find((x) => x.id === nid);
                              return (
                                <span key={`${nid}-${idx}`} style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                                  <button
                                    type="button"
                                    className="mono btn-ghost"
                                    style={{ padding: "1px 4px", fontSize: 11, color: "var(--rose-text)", borderRadius: 4 }}
                                    onClick={() => selectFileNode(nid)}
                                    title={nid}
                                  >
                                    {nObj ? nodeDisplayLabel(nObj) : nid}
                                  </button>
                                  <span style={{ color: "var(--text-muted)" }}>→</span>
                                </span>
                              );
                            })}
                            <span className="mono" style={{ fontSize: 11, color: "var(--rose-text)" }}>
                              {(() => {
                                const first = graph?.nodes.find((x) => x.id === loop[0]);
                                return first ? nodeDisplayLabel(first) : loop[0];
                              })()}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}

                    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                      <div className="field-label">Most Depended-On ({mostDependedOn.length})</div>
                      {mostDependedOn.length === 0 ? (
                        <div className="muted" style={{ fontSize: 12 }}>No internal dependencies found.</div>
                      ) : (
                        mostDependedOn.map((n) => (
                          <button
                            key={n.id}
                            type="button"
                            className="compact-row"
                            style={{
                              width: "100%",
                              justifyContent: "space-between",
                              padding: "5px 8px",
                              borderRadius: 6,
                              background: "var(--bg-elevated)",
                              border: "1px solid var(--border-hairline)",
                              textAlign: "left",
                            }}
                            onClick={() => selectFileNode(n.id)}
                            title={`${n.id} — ${n.dependentsCount} direct dependents, ${n.blastRadius.length} transitive dependents`}
                          >
                            <span className="mono truncate" style={{ fontSize: 11.5 }}>
                              {nodeDisplayLabel(n)}
                            </span>
                            <span className="mono shrink-0" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
                              {n.dependentsCount} direct · {n.blastRadius.length} trans.
                            </span>
                          </button>
                        ))
                      )}
                    </div>

                    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                      <div className="field-label">Unconnected Files ({unconnectedNodes.length})</div>
                      {unconnectedNodes.length === 0 ? (
                        <div className="muted" style={{ fontSize: 12 }}>All files are connected.</div>
                      ) : (
                        unconnectedNodes.map((n) => (
                          <button
                            key={n.id}
                            type="button"
                            className="compact-row"
                            style={{
                              width: "100%",
                              justifyContent: "space-between",
                              padding: "5px 8px",
                              borderRadius: 6,
                              background: "var(--bg-elevated)",
                              border: "1px solid var(--border-hairline)",
                              textAlign: "left",
                            }}
                            onClick={() => selectFileNode(n.id)}
                            title={n.id}
                          >
                            <span className="mono truncate" style={{ fontSize: 11.5 }}>
                              {nodeDisplayLabel(n)}
                            </span>
                          </button>
                        ))
                      )}
                    </div>
                  </>
                ) : (
                  <>
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                        <span className="mono truncate" style={{ fontSize: 12.5, fontWeight: 600 }} title={selectedNode.id}>
                          {nodeDisplayLabel(selectedNode)}
                        </span>
                        {selectedNode.inCycle && <span className="pill pill-rose">Cycle</span>}
                      </div>
                      <div className="mono muted truncate" style={{ fontSize: 11 }} title={selectedNode.id}>
                        {selectedNode.id}
                      </div>
                    </div>

                    {/* Focus depth selector */}
                    <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
                      <span className="field-label" style={{ marginRight: "auto" }}>Focus</span>
                      {([0, 1, 2] as const).map((d) => (
                        <Button
                          key={d}
                          size="sm"
                          variant="secondary"
                          aria-pressed={focusDepth === d}
                          style={{
                            height: 24,
                            padding: "0 8px",
                            fontSize: 11,
                            ...toggleBtnStyle(focusDepth === d),
                          }}
                          onClick={() => setFocusDepth(d)}
                        >
                          {d === 0 ? "All" : `${d} level`}
                        </Button>
                      ))}
                    </div>

                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 6 }}>
                      {(
                        [
                          { id: "imports", label: "Imports", count: directImports.size },
                          { id: "direct", label: "Direct Dep.", count: directDependents.size },
                          { id: "blast", label: "Transitive", count: selectedNode.blastRadius.length },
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
                                ? "1px solid var(--accent)"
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
                      <Button
                        variant="primary"
                        size="sm"
                        style={{ flex: 1 }}
                        onClick={() => handleOpenInEditor(selectedNode.id)}
                      >
                        Open in Editor
                      </Button>
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => onCopy(selectedNode.id, "Module Path")}
                      >
                        Copy Path
                      </Button>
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
                            : `Transitive Dependents (${listIds.length})`;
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
                                        ? "1px solid var(--accent)"
                                        : "1px solid var(--border-hairline)",
                                      background: isExpanded ? "var(--accent-bg)" : "var(--bg-elevated)",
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
                                        {depNode ? nodeDisplayLabel(depNode) : depId.split("/").pop() ?? depId}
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
                                          <Button
                                            variant="primary"
                                            size="sm"
                                            style={{ padding: "2px 8px", height: 24, fontSize: 11 }}
                                            onClick={() => selectFileNode(depId)}
                                          >
                                            Focus
                                          </Button>
                                          <Button
                                            variant="secondary"
                                            size="sm"
                                            style={{ padding: "2px 8px", height: 24, fontSize: 11 }}
                                            onClick={() => handleOpenInEditor(depId)}
                                          >
                                            Open
                                          </Button>
                                          <Button
                                            variant="secondary"
                                            size="sm"
                                            style={{ padding: "2px 8px", height: 24, fontSize: 11 }}
                                            onClick={() => onCopy(depId, "Module Path")}
                                          >
                                            Copy
                                          </Button>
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
          </>
        )}
      </div>
    </div>
  );
}
