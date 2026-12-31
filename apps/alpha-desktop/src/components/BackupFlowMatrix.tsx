import { useMemo, useState } from "react";
import type { BackupTopologyNode, BackupTopologyStatus } from "../types/alpha";
import { Button, Panel } from "./ui";

interface Props {
  topology: BackupTopologyStatus | null;
  loading: boolean;
  onRefresh: () => void;
  onCheckBackups: () => void;
  onCopy: (text: string, label: string) => void;
}

const ROLE_GROUPS: Array<{
  id: BackupTopologyNode["roleGroup"];
  title: string;
  desc: string;
  color: string;
}> = [
  {
    id: "authority",
    title: "Authority / Active",
    desc: "Primary sequencing & local signed vault",
    color: "var(--emerald-text)",
  },
  {
    id: "replication",
    title: "Replication / Working",
    desc: "Active non-owner local collaborator node",
    color: "var(--indigo-soft)",
  },
  {
    id: "storage",
    title: "Storage / Replica",
    desc: "Verified encrypted chunk peers",
    color: "var(--emerald-text)",
  },
  {
    id: "degraded",
    title: "Degraded / Offline",
    desc: "Under-replicated or failing checks",
    color: "var(--rose-text)",
  },
  {
    id: "unknown",
    title: "Unknown / Stale",
    desc: "Missing or expired heartbeat receipt",
    color: "var(--amber-text)",
  },
];

function formatBytes(bytes: number | null): string {
  if (bytes === null) return "Unknown";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatHeartbeat(node: BackupTopologyNode, generatedMs: number): string {
  if (node.heartbeatState === "unknown" || node.lastSeenMs === null) {
    return "Unknown (no receipt)";
  }
  const deltaSecs = Math.max(0, Math.round((generatedMs - node.lastSeenMs) / 1000));
  if (node.heartbeatState === "stale") {
    return deltaSecs >= 60
      ? `Stale (${Math.round(deltaSecs / 60)}m ago)`
      : `Stale (${deltaSecs}s ago)`;
  }
  if (deltaSecs < 5) return "Live · now";
  if (deltaSecs < 60) return `Live · ${deltaSecs}s ago`;
  return `Live · ${Math.round(deltaSecs / 60)}m ago`;
}

function healthPillClass(health: BackupTopologyNode["health"]): string {
  if (health === "healthy") return "pill-emerald";
  if (health === "degraded" || health === "offline") return "pill-rose";
  return "pill-amber";
}

export function BackupFlowMatrix({
  topology,
  loading,
  onRefresh,
  onCheckBackups,
  onCopy,
}: Props) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [hoveredSegment, setHoveredSegment] = useState<string | null>(null);

  const nodes = topology?.nodes ?? [];
  const selectedNode = useMemo(
    () => nodes.find((n) => n.nodeId === selectedNodeId) ?? nodes[0] ?? null,
    [nodes, selectedNodeId]
  );

  const healthBreakdown = useMemo(() => {
    const total = Math.max(1, nodes.length);
    const liveCount = nodes.filter((n) => n.heartbeatState === "live").length;
    const staleCount = nodes.filter((n) => n.heartbeatState === "stale").length;
    const unknownCount = nodes.filter((n) => n.heartbeatState === "unknown").length;
    const segments = [
      {
        id: "live",
        label: "Live verified",
        count: liveCount,
        pct: Math.round((liveCount / total) * 100),
        color: "var(--emerald-text)",
      },
      {
        id: "stale",
        label: "Stale heartbeat",
        count: staleCount,
        pct: Math.round((staleCount / total) * 100),
        color: "var(--amber-text)",
      },
      {
        id: "unknown",
        label: "Unknown / Unverified",
        count: unknownCount,
        pct: Math.max(0, 100 - Math.round((liveCount / total) * 100) - Math.round((staleCount / total) * 100)),
        color: "var(--text-muted)",
      },
    ].filter((s) => s.count > 0);
    return { segments, liveCount, staleCount, unknownCount };
  }, [nodes]);

  if (!topology) {
    return (
      <Panel
        title="Node Flow Matrix"
        subtitle={loading ? "Reading local vault telemetry…" : "Topology status unavailable"}
        actions={
          <Button size="sm" variant="secondary" disabled={loading} onClick={onRefresh}>
            {loading ? "Loading…" : "Retry"}
          </Button>
        }
      >
        <div className="empty-state">
          {loading ? "Gathering verified vault counters and peer receipts…" : "Click Retry to inspect backup topology."}
        </div>
      </Panel>
    );
  }

  let runningBarY = 4;
  const svgHeight = 180;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <Panel
        title="Node Flow Matrix"
        subtitle={`${nodes.length} node(s) · ${topology.snapshotCount} snapshot(s) · ${topology.objectCount} objects · ${topology.chunkCount} chunks · Local vault ${formatBytes(topology.localVaultBytes)}`}
        actions={
          <>
            <Button size="sm" variant="secondary" disabled={loading} onClick={onRefresh}>
              {loading ? "Refreshing…" : "Refresh Matrix"}
            </Button>
            <Button size="sm" variant="primary" disabled={loading} onClick={onCheckBackups}>
              Check Backups
            </Button>
          </>
        }
      >
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "minmax(200px, 1fr) minmax(190px, 0.85fr) minmax(260px, 1.35fr)",
            gap: 14,
            alignItems: "start",
          }}
        >
          {/* Left column: Roles & Health */}
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <span className="nav-section" style={{ padding: 0 }}>
              1. Roles &amp; Health
            </span>
            {ROLE_GROUPS.map((grp) => {
              const groupNodes = nodes.filter((n) => n.roleGroup === grp.id);
              const active = selectedNode?.roleGroup === grp.id;
              return (
                <button
                  key={grp.id}
                  type="button"
                  onClick={() => {
                    if (groupNodes[0]) setSelectedNodeId(groupNodes[0].nodeId);
                  }}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 10,
                    padding: "9px 11px",
                    borderRadius: "var(--radius-md)",
                    border: active
                      ? "1px solid var(--ring-active)"
                      : "1px solid var(--border-hairline)",
                    background: active ? "var(--accent-bg)" : "var(--bg-input)",
                    textAlign: "left",
                    cursor: groupNodes.length > 0 ? "pointer" : "default",
                    color: "var(--text-primary)",
                  }}
                >
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 7, fontSize: 12.5, fontWeight: 600 }}>
                      <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
                        <circle
                          cx="5"
                          cy="5"
                          r="4"
                          fill={groupNodes.length > 0 ? grp.color : "var(--text-dim)"}
                        />
                      </svg>
                      <span className="truncate">{grp.title}</span>
                    </div>
                    <div className="truncate" style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 2 }}>
                      {grp.desc}
                    </div>
                  </div>
                  <span className="mono pill" style={{ fontSize: 11 }}>
                    {groupNodes.length}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Center column: Vertical Cluster Distribution Bar */}
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <span className="nav-section" style={{ padding: 0 }}>
              2. Cluster Distribution
            </span>
            <div
              style={{
                padding: 12,
                borderRadius: "var(--radius-md)",
                border: "1px solid var(--border-hairline)",
                background: "var(--bg-input)",
                display: "flex",
                flexDirection: "column",
                gap: 10,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
                <svg
                  width="54"
                  height={svgHeight + 8}
                  viewBox={`0 0 54 ${svgHeight + 8}`}
                  role="img"
                  aria-label="Cluster node health distribution bar"
                >
                  <rect
                    x="12"
                    y="4"
                    width="30"
                    height={svgHeight}
                    rx="7"
                    fill="var(--bg-canvas)"
                    stroke="var(--border-hairline)"
                  />
                  {healthBreakdown.segments.map((seg) => {
                    const h = Math.max(10, Math.round((seg.count / Math.max(1, nodes.length)) * svgHeight));
                    const y = runningBarY;
                    runningBarY += h + 2;
                    const clampedH = Math.min(h, svgHeight + 4 - y);
                    const isHover = hoveredSegment === seg.id;
                    return (
                      <rect
                        key={seg.id}
                        x="14"
                        y={y}
                        width="26"
                        height={Math.max(4, clampedH)}
                        rx="5"
                        fill={seg.color}
                        opacity={isHover ? 1 : 0.84}
                        style={{ cursor: "pointer" }}
                        onMouseEnter={() => setHoveredSegment(seg.id)}
                        onMouseLeave={() => setHoveredSegment(null)}
                      >
                        <title>{`${seg.label}: ${seg.count} node(s) (${seg.pct}%)`}</title>
                      </rect>
                    );
                  })}
                </svg>
                <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 8 }}>
                  {healthBreakdown.segments.map((seg) => (
                    <div
                      key={seg.id}
                      onMouseEnter={() => setHoveredSegment(seg.id)}
                      onMouseLeave={() => setHoveredSegment(null)}
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 2,
                        padding: "4px 6px",
                        borderRadius: "var(--radius-sm)",
                        background: hoveredSegment === seg.id ? "var(--bg-hover)" : "transparent",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", fontSize: 12 }}>
                        <span style={{ color: "var(--text-primary)", fontWeight: 500 }}>{seg.label}</span>
                        <span className="mono" style={{ color: "var(--text-secondary)" }}>
                          {seg.count}
                        </span>
                      </div>
                      <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                        {seg.pct}% of peers
                      </span>
                    </div>
                  ))}
                  <div style={{ fontSize: 11, color: "var(--text-muted)", borderTop: "1px solid var(--border-hairline)", paddingTop: 6 }}>
                    Remote disk capacity: Unknown (zero-knowledge storage)
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Right column: Node Tiles */}
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <span className="nav-section" style={{ padding: 0 }}>
              3. Node Tiles
            </span>
            <div className="list-stack">
              {nodes.map((n) => {
                const isSelected = selectedNode?.nodeId === n.nodeId;
                return (
                  <button
                    key={n.nodeId}
                    type="button"
                    onClick={() => setSelectedNodeId(n.nodeId)}
                    className="list-row"
                    style={{
                      flexDirection: "column",
                      alignItems: "stretch",
                      gap: 6,
                      padding: "10px 12px",
                      textAlign: "left",
                      borderColor: isSelected ? "var(--ring-active)" : undefined,
                      background: isSelected ? "var(--accent-bg)" : undefined,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                      <div style={{ minWidth: 0, display: "flex", alignItems: "center", gap: 6 }}>
                        <span style={{ fontWeight: 600, fontSize: 13 }} className="truncate">
                          {n.label}
                        </span>
                        {n.pinned && (
                          <span className="pill" style={{ fontSize: 10.5, padding: "1px 6px" }}>
                            Pinned
                          </span>
                        )}
                      </div>
                      <span className={`pill ${healthPillClass(n.health)}`} style={{ fontSize: 11 }}>
                        {n.health}
                      </span>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, fontSize: 11.5, color: "var(--text-secondary)" }}>
                      <span className="mono truncate">{n.nodeId} · {n.failureDomain}</span>
                      <span className="mono shrink-0">{formatHeartbeat(n, topology.generatedMs)}</span>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", fontSize: 11, color: "var(--text-muted)" }}>
                      <span>Used: <span className="mono">{formatBytes(n.usedBytes)}</span></span>
                      <span>Capacity: <span className="mono">{formatBytes(n.capacityBytes)}</span></span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </Panel>

      {selectedNode && (
        <Panel
          title={`Node Inspector · ${selectedNode.label}`}
          subtitle={`Role group: ${selectedNode.roleGroup} · Failure domain: ${selectedNode.failureDomain}`}
          actions={
            <Button
              size="sm"
              variant="secondary"
              onClick={() => onCopy(selectedNode.nodeId, "Node ID")}
            >
              Copy Node ID
            </Button>
          }
        >
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: 10 }}>
            <div className="list-row" style={{ flexDirection: "column", alignItems: "flex-start" }}>
              <span className="field-label">Heartbeat</span>
              <span className="mono" style={{ fontSize: 12 }}>
                {formatHeartbeat(selectedNode, topology.generatedMs)}
              </span>
            </div>
            <div className="list-row" style={{ flexDirection: "column", alignItems: "flex-start" }}>
              <span className="field-label">Used Storage</span>
              <span className="mono" style={{ fontSize: 12 }}>
                {formatBytes(selectedNode.usedBytes)}
              </span>
            </div>
            <div className="list-row" style={{ flexDirection: "column", alignItems: "flex-start" }}>
              <span className="field-label">Coverage</span>
              <span className="mono" style={{ fontSize: 12 }}>
                {selectedNode.coveragePct !== null ? `${selectedNode.coveragePct}%` : "Unknown"}
              </span>
            </div>
            <div className="list-row" style={{ flexDirection: "column", alignItems: "flex-start" }}>
              <span className="field-label">Failover / Pinned</span>
              <span className="mono" style={{ fontSize: 12 }}>
                {selectedNode.pinned ? "Primary pinned" : selectedNode.hasUrl ? "Remote failover" : "Unverified"}
              </span>
            </div>
          </div>
        </Panel>
      )}
    </div>
  );
}
