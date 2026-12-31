import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { alphaApi, normalizeError } from "../api/tauri";
import type { FileTreeNode, RepoStatus } from "../types/alpha";

interface Props {
  status: RepoStatus;
  onCopy: (text: string, label: string) => void;
  onNotify?: (kind: "success" | "warning" | "error", title: string, detail?: string) => void;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function NodeIcon({ kind }: { kind: FileTreeNode["kind"] }) {
  const common = {
    width: 13,
    height: 13,
    viewBox: "0 0 16 16",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.5,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
  };
  if (kind === "dir") {
    return (
      <svg {...common} style={{ color: "#a1a1aa", flexShrink: 0 }}>
        <path d="M2 4.5h4.2l1.3 1.5H14v6.5a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V4.5Z" />
      </svg>
    );
  }
  if (kind === "image") {
    return (
      <svg {...common} style={{ color: "#10b981", flexShrink: 0 }}>
        <rect x="2.5" y="3" width="11" height="10" rx="1.5" />
        <circle cx="5.8" cy="6.2" r="1" />
        <path d="m3.5 11.5 3-3 2 2 2-1.5 2 2.5" />
      </svg>
    );
  }
  if (kind === "doc") {
    return (
      <svg {...common} style={{ color: "#6366f1", flexShrink: 0 }}>
        <path d="M4 2.5h5.5L13 6v7.5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-10a1 1 0 0 1 1-1Z" />
        <path d="M5.5 8.5h5M5.5 11h3.5" />
      </svg>
    );
  }
  return (
    <svg {...common} style={{ color: "#71717a", flexShrink: 0 }}>
      <path d="M4 2.5h5.5L13 6v7.5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-10a1 1 0 0 1 1-1Z" />
    </svg>
  );
}

function filterTreeNodes(nodes: FileTreeNode[], query: string): FileTreeNode[] {
  const q = query.trim().toLowerCase();
  if (!q) return nodes;
  const out: FileTreeNode[] = [];
  for (const n of nodes) {
    if (n.isDir) {
      const children = filterTreeNodes(n.children, q);
      if (n.name.toLowerCase().includes(q) || children.length > 0) {
        out.push({ ...n, children });
      }
    } else if (n.name.toLowerCase().includes(q) || n.path.toLowerCase().includes(q)) {
      out.push(n);
    }
  }
  return out;
}

function mapFileColor(name: string): string {
  const lower = name.toLowerCase();
  if (lower.endsWith(".rs")) return "#0284c7";
  if (lower.endsWith(".ts") || lower.endsWith(".tsx") || lower.endsWith(".js") || lower.endsWith(".jsx")) {
    return "#059669";
  }
  if (lower.endsWith(".py")) return "#6366f1";
  if (
    lower.endsWith(".c") ||
    lower.endsWith(".cpp") ||
    lower.endsWith(".cc") ||
    lower.endsWith(".h") ||
    lower.endsWith(".hpp")
  ) {
    return "#7c3aed";
  }
  return "#d97706";
}

function middleTruncate(name: string, maxLen = 22): string {
  if (name.length <= maxLen) return name;
  const keep = Math.floor((maxLen - 1) / 2);
  return `${name.slice(0, keep)}…${name.slice(-(maxLen - 1 - keep))}`;
}

export function VisualMapView({
  nodes,
  expanded,
  selectedPath,
  onToggleDir,
  onSelect,
  onOpenFile,
}: {
  nodes: FileTreeNode[];
  expanded: Record<string, boolean>;
  selectedPath: string | null;
  onToggleDir: (path: string) => void;
  onSelect: (node: FileTreeNode) => void;
  onOpenFile: (path: string) => void;
}) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragRef = useRef<{ active: boolean; x: number; y: number }>({ active: false, x: 0, y: 0 });

  const { flat, width, height, rootX, rootY } = useMemo(() => {
    const SLOT_H = 26;
    const COL_W = 205;
    const LEFT_PAD = 46;
    const TOP_PAD = 24;

    const countLeaves = (n: FileTreeNode): number => {
      if (!n.isDir || !expanded[n.path] || n.children.length === 0) return 1;
      let total = 0;
      for (const ch of n.children) total += countLeaves(ch);
      return Math.max(1, total);
    };

    const items: { node: FileTreeNode; x: number; y: number; px: number; py: number }[] = [];
    let maxDepth = 1;

    const placeList = (
      list: FileTreeNode[],
      depth: number,
      startSlot: number,
      px: number,
      py: number
    ): number => {
      maxDepth = Math.max(maxDepth, depth);
      let cursor = startSlot;
      for (const n of list) {
        const leaves = countLeaves(n);
        const y = TOP_PAD + (cursor + leaves / 2 - 0.5) * SLOT_H;
        const x = LEFT_PAD + depth * COL_W;
        items.push({ node: n, x, y, px, py });
        if (n.isDir && expanded[n.path] && n.children.length > 0) {
          placeList(n.children, depth + 1, cursor, x, y);
        }
        cursor += leaves;
      }
      return cursor;
    };

    let totalLeaves = 0;
    for (const n of nodes) totalLeaves += countLeaves(n);
    totalLeaves = Math.max(1, totalLeaves);

    const rX = LEFT_PAD;
    const rY = TOP_PAD + (totalLeaves / 2 - 0.5) * SLOT_H;
    placeList(nodes, 1, 0, rX, rY);

    return {
      flat: items,
      width: Math.max(640, LEFT_PAD + (maxDepth + 1) * COL_W + 60),
      height: Math.max(360, TOP_PAD * 2 + totalLeaves * SLOT_H),
      rootX: rX,
      rootY: rY,
    };
  }, [nodes, expanded]);

  return (
    <div
      style={{
        position: "relative",
        width: "100%",
        height: "100%",
        minHeight: 280,
        overflow: "hidden",
        cursor: dragRef.current.active ? "grabbing" : "grab",
      }}
      onWheel={(e) => {
        e.preventDefault();
        const factor = e.deltaY < 0 ? 1.1 : 0.9;
        setZoom((z) => Math.max(0.35, Math.min(2.6, Number((z * factor).toFixed(2)))));
      }}
      onMouseDown={(e) => {
        if ((e.target as HTMLElement).closest("[data-map-node]")) return;
        dragRef.current = { active: true, x: e.clientX - pan.x, y: e.clientY - pan.y };
      }}
      onMouseMove={(e) => {
        if (!dragRef.current.active) return;
        setPan({ x: e.clientX - dragRef.current.x, y: e.clientY - dragRef.current.y });
      }}
      onMouseUp={() => {
        dragRef.current.active = false;
      }}
      onMouseLeave={() => {
        dragRef.current.active = false;
      }}
    >
      <button
        type="button"
        className="btn btn-secondary"
        style={{ position: "absolute", right: 10, top: 10, zIndex: 2, padding: "3px 9px", fontSize: 11 }}
        onClick={() => {
          setZoom(1);
          setPan({ x: 0, y: 0 });
        }}
      >
        Reset View
      </button>
      <svg
        width="100%"
        height="100%"
        viewBox={`0 0 ${width} ${height}`}
        style={{ display: "block", userSelect: "none" }}
      >
        <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
          <circle cx={rootX} cy={rootY} r={5.5} fill="var(--accent)" />
          <text
            x={rootX}
            y={rootY + 15}
            textAnchor="middle"
            fill="var(--svg-label)"
            fontSize={10}
            fontFamily="var(--font-mono)"
          >
            root
          </text>
          {flat.map((item) => (
            <path
              key={`edge-${item.node.path}`}
              d={`M ${item.px} ${item.py} C ${(item.px + item.x) / 2} ${item.py}, ${(item.px + item.x) / 2} ${item.y}, ${item.x} ${item.y}`}
              fill="none"
              stroke="var(--svg-edge)"
              strokeWidth={1.1}
            />
          ))}
          {flat.map((item) => {
            const active = selectedPath === item.node.path;
            const isOpen = !!expanded[item.node.path];
            const hasChildrenOut = item.node.isDir && isOpen && item.node.children.length > 0;
            const label = middleTruncate(item.node.name, 22);
            const fullLabel = item.node.isDir ? `${isOpen ? "▾ " : "▸ "}${label}` : label;
            const nodeFill = item.node.isDir
              ? isOpen
                ? "var(--accent)"
                : "var(--text-secondary)"
              : mapFileColor(item.node.name);
            return (
              <g
                key={item.node.path}
                data-map-node={item.node.path}
                transform={`translate(${item.x}, ${item.y})`}
                style={{ cursor: "pointer" }}
                onClick={(e) => {
                  e.stopPropagation();
                  if (item.node.isDir) {
                    onToggleDir(item.node.path);
                  } else {
                    onSelect(item.node);
                  }
                }}
                onDoubleClick={(e) => {
                  e.stopPropagation();
                  if (!item.node.isDir) onOpenFile(item.node.path);
                }}
              >
                <title>{item.node.path}</title>
                <circle
                  r={active ? 5.5 : 4.2}
                  fill={nodeFill}
                  stroke={active ? "var(--accent)" : "var(--bg-canvas)"}
                  strokeWidth={1.5}
                />
                {hasChildrenOut ? (
                  <g transform="translate(0, -11)">
                    <rect
                      x={-(fullLabel.length * 3.3 + 5)}
                      y={-9}
                      width={fullLabel.length * 6.6 + 10}
                      height={14}
                      rx={3}
                      fill="var(--svg-node-bg)"
                      stroke="var(--border-hairline)"
                      strokeWidth={0.75}
                    />
                    <text
                      y={1.5}
                      textAnchor="middle"
                      fill={active ? "var(--text-primary)" : "var(--svg-label)"}
                      fontSize={10.5}
                      fontFamily="var(--font-mono)"
                    >
                      {fullLabel}
                    </text>
                  </g>
                ) : (
                  <text
                    x={9}
                    y={3.5}
                    fill={active ? "var(--text-primary)" : "var(--svg-label)"}
                    fontSize={10.5}
                    fontFamily="var(--font-mono)"
                  >
                    {fullLabel}
                  </text>
                )}
              </g>
            );
          })}
        </g>
      </svg>
    </div>
  );
}

function FileTreeBranch({
  nodes,
  depth,
  expanded,
  selectedPath,
  onToggleDir,
  onSelectFile,
  onOpenFile,
  onRevealFile,
}: {
  nodes: FileTreeNode[];
  depth: number;
  expanded: Record<string, boolean>;
  selectedPath: string | null;
  onToggleDir: (path: string) => void;
  onSelectFile: (node: FileTreeNode) => void;
  onOpenFile: (path: string) => void;
  onRevealFile: (path: string) => void;
}) {
  return (
    <>
      {nodes.map((node) => {
        const isOpen = !!expanded[node.path];
        const isSelected = selectedPath === node.path;
        return (
          <div key={node.path}>
            <div
              className="compact-row"
              style={{
                width: "100%",
                height: 28,
                paddingLeft: 12 + depth * 16,
                paddingRight: 10,
                background: isSelected ? "rgba(99, 102, 241, 0.12)" : undefined,
                cursor: "pointer",
              }}
              onClick={() => (node.isDir ? onToggleDir(node.path) : onSelectFile(node))}
              onDoubleClick={() => {
                if (!node.isDir) onOpenFile(node.path);
              }}
              title={node.path}
            >
              <span style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
                {node.isDir ? (
                  <span className="mono" style={{ fontSize: 10, color: "var(--text-muted)", width: 10 }}>
                    {isOpen ? "▾" : "▸"}
                  </span>
                ) : (
                  <span style={{ width: 10 }} />
                )}
                <NodeIcon kind={node.kind} />
                <span className="truncate" style={{ fontSize: 12 }}>
                  {node.name}
                </span>
              </span>
              {!node.isDir && (
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                  <span className="row-actions">
                    <button
                      type="button"
                      className="btn-ghost"
                      style={{ fontSize: 10, padding: "1px 5px", borderRadius: 4 }}
                      onClick={(e) => {
                        e.stopPropagation();
                        onOpenFile(node.path);
                      }}
                    >
                      Open
                    </button>
                    <button
                      type="button"
                      className="btn-ghost"
                      style={{ fontSize: 10, padding: "1px 5px", borderRadius: 4 }}
                      onClick={(e) => {
                        e.stopPropagation();
                        onRevealFile(node.path);
                      }}
                    >
                      Reveal
                    </button>
                  </span>
                  <span
                    className="mono shrink-0"
                    style={{
                      fontSize: 11,
                      color: "var(--text-muted)",
                      fontVariantNumeric: "tabular-nums",
                    }}
                  >
                    {formatBytes(node.size)}
                  </span>
                </div>
              )}
            </div>
            {node.isDir && isOpen && node.children.length > 0 && (
              <FileTreeBranch
                nodes={node.children}
                depth={depth + 1}
                expanded={expanded}
                selectedPath={selectedPath}
                onToggleDir={onToggleDir}
                onSelectFile={onSelectFile}
                onOpenFile={onOpenFile}
                onRevealFile={onRevealFile}
              />
            )}
          </div>
        );
      })}
    </>
  );
}

export function ExplorerView({ status, onCopy, onNotify }: Props) {
  const [tree, setTree] = useState<FileTreeNode[]>([]);
  const [loading, setLoading] = useState(true);
  const [treeError, setTreeError] = useState<string | null>(null);
  const [expandedDirs, setExpandedDirs] = useState<Record<string, boolean>>({});
  const [fileFilter, setFileFilter] = useState("");
  const [filesViewMode, setFilesViewMode] = useState<"tree" | "map">("tree");
  const [selectedFile, setSelectedFile] = useState<FileTreeNode | null>(null);

  const loadTree = useCallback(async () => {
    setLoading(true);
    setTreeError(null);
    try {
      const nodes = await alphaApi.repoListTree();
      setTree(nodes);
    } catch (err) {
      const msg = normalizeError(err).message;
      setTreeError(msg);
      if (onNotify) {
        onNotify("error", "Could not load file tree", msg);
      }
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    void loadTree();
  }, [loadTree, status.headHash, status.changes.length]);

  const filteredTree = useMemo(() => filterTreeNodes(tree, fileFilter), [tree, fileFilter]);

  const handleOpenFile = async (relPath: string) => {
    try {
      const res = await alphaApi.repoOpenFile(relPath);
      if (!res.opened && onNotify) {
        onNotify("warning", res.message, relPath);
      }
    } catch (err) {
      if (onNotify) {
        onNotify("error", "Could not open file", normalizeError(err).message);
      }
    }
  };

  const handleRevealFile = async (relPath: string) => {
    try {
      const res = await alphaApi.repoRevealFile(relPath);
      if (!res.opened && onNotify) {
        onNotify("warning", res.message, relPath);
      }
    } catch (err) {
      if (onNotify) {
        onNotify("error", "Could not reveal file", normalizeError(err).message);
      }
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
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
          <span className="section-title">File Explorer</span>
          <span className="muted mono" style={{ fontSize: 11 }}>
            {tree.length} root item{tree.length === 1 ? "" : "s"}
          </span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <input
            className="input"
            placeholder="Filter files…"
            value={fileFilter}
            onChange={(e) => setFileFilter(e.target.value)}
            autoCorrect="off"
            autoCapitalize="off"
            autoComplete="off"
            spellCheck={false}
            style={{ width: 200, height: 28, fontSize: 12, padding: "4px 8px" }}
          />
          <div className="segmented" style={{ width: 150, gridTemplateColumns: "1fr 1fr" }}>
            <button
              type="button"
              className={filesViewMode === "tree" ? "active" : ""}
              onClick={() => setFilesViewMode("tree")}
            >
              Tree
            </button>
            <button
              type="button"
              className={filesViewMode === "map" ? "active" : ""}
              onClick={() => setFilesViewMode("map")}
            >
              Visual Map
            </button>
          </div>
          <button
            type="button"
            className="btn btn-secondary shrink-0"
            onClick={() => void loadTree()}
            disabled={loading}
            style={{ padding: "4px 10px", fontSize: 12 }}
          >
            {loading ? "Loading…" : "Refresh"}
          </button>
        </div>
      </div>

      <div style={{ flex: 1, minHeight: 0, display: "flex" }}>
        <div style={{ flex: 1, minWidth: 0, minHeight: 0, overflowY: "auto" }}>
          {treeError && tree.length > 0 && (
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 12,
                padding: "8px 16px",
                background: "var(--status-red-bg)",
                borderBottom: "1px solid var(--status-red-border)",
                fontSize: 12,
                color: "var(--status-red)",
              }}
            >
              <span className="truncate">{treeError}</span>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => void loadTree()}>
                Retry
              </button>
            </div>
          )}
          {loading && tree.length === 0 ? (
            <div className="empty-state" style={{ height: "100%" }}>
              Loading repository files…
            </div>
          ) : treeError && tree.length === 0 ? (
            <div className="empty-state" style={{ height: "100%" }}>
              <div style={{ color: "var(--status-red)", fontWeight: 500 }}>Could not load files</div>
              <div className="muted" style={{ fontSize: 12, maxWidth: 420 }}>{treeError}</div>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => void loadTree()}>
                Retry
              </button>
            </div>
          ) : filteredTree.length === 0 ? (
            <div style={{ padding: 28, fontSize: 12, color: "var(--text-muted)", textAlign: "center" }}>
              {fileFilter ? "No matching files." : "No files in working directory."}
            </div>
          ) : filesViewMode === "tree" ? (
            <FileTreeBranch
              nodes={filteredTree}
              depth={0}
              expanded={expandedDirs}
              selectedPath={selectedFile?.path ?? null}
              onToggleDir={(p) => setExpandedDirs((prev) => ({ ...prev, [p]: !prev[p] }))}
              onSelectFile={(n) => setSelectedFile(n)}
              onOpenFile={(p) => void handleOpenFile(p)}
              onRevealFile={(p) => void handleRevealFile(p)}
            />
          ) : (
            <VisualMapView
              nodes={filteredTree}
              expanded={expandedDirs}
              selectedPath={selectedFile?.path ?? null}
              onToggleDir={(p) => setExpandedDirs((prev) => ({ ...prev, [p]: !prev[p] }))}
              onSelect={(n) => setSelectedFile(n)}
              onOpenFile={(p) => void handleOpenFile(p)}
            />
          )}
        </div>

        {selectedFile && !selectedFile.isDir && (
          <aside
            style={{
              width: 240,
              flexShrink: 0,
              borderLeft: "1px solid var(--border-hairline)",
              background: "var(--bg-chrome)",
              padding: 12,
              display: "flex",
              flexDirection: "column",
              gap: 10,
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="field-label">Details</span>
              <button
                type="button"
                className="btn-ghost"
                style={{ fontSize: 11, padding: "0 4px" }}
                onClick={() => setSelectedFile(null)}
              >
                ✕
              </button>
            </div>
            <div className="mono truncate" style={{ fontSize: 12, fontWeight: 600 }} title={selectedFile.path}>
              {selectedFile.name}
            </div>
            <div className="mono muted truncate" style={{ fontSize: 11 }} title={selectedFile.path}>
              {selectedFile.path}
            </div>
            <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
              Type: <span className="mono">{selectedFile.kind}</span> ·{" "}
              <span className="mono">{formatBytes(selectedFile.size)}</span>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              style={{ padding: "5px 10px", fontSize: 12 }}
              onClick={() => void handleOpenFile(selectedFile.path)}
            >
              Open File
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              style={{ padding: "5px 10px", fontSize: 12 }}
              onClick={() => void handleRevealFile(selectedFile.path)}
            >
              Reveal in Finder
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              style={{ padding: "5px 10px", fontSize: 12 }}
              onClick={() => onCopy(selectedFile.path, "Relative Path")}
            >
              Copy Path
            </button>
          </aside>
        )}
      </div>
    </div>
  );
}
