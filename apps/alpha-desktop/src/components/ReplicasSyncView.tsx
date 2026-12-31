import { Suspense, lazy, useCallback, useEffect, useState } from "react";
import { alphaApi } from "../api/tauri";
import type {
  BackupTopologyStatus,
  DurabilityInfo,
  P2pTicketInfo,
  StorageNodeItem,
  SyncResult,
} from "../types/alpha";
import { Button, EmptyState, Input, Panel, Tabs } from "./ui";

const BackupFlowMatrix = lazy(() =>
  import("./BackupFlowMatrix").then((m) => ({ default: m.BackupFlowMatrix }))
);

interface Props {
  durability: DurabilityInfo;
  nodes: StorageNodeItem[];
  lastSync: SyncResult | null;
  p2pTicket: P2pTicketInfo | null;
  busy: boolean;
  initialViewMode?: "list" | "topology";
  topologyOverride?: BackupTopologyStatus | null;
  onAddReplica: (nodeId: string, failureDomain: string, url?: string) => Promise<void>;
  onVerifyReplicas: () => Promise<void>;
  onPush: () => Promise<void>;
  onPull: () => Promise<void>;
  onReconcile: () => Promise<void>;
  onCopy: (text: string, label: string) => void;
}

export function ReplicasSyncView({
  durability,
  nodes,
  lastSync,
  p2pTicket,
  busy,
  initialViewMode = "list",
  topologyOverride,
  onAddReplica,
  onVerifyReplicas,
  onPush,
  onPull,
  onReconcile,
  onCopy,
}: Props) {
  const [viewMode, setViewMode] = useState<"list" | "topology">(initialViewMode);
  const [topology, setTopology] = useState<BackupTopologyStatus | null>(
    topologyOverride ?? null
  );
  const [topologyLoading, setTopologyLoading] = useState(false);
  const [nodeId, setNodeId] = useState("node-eu-1");
  const [domain, setDomain] = useState("eu-west-1");
  const [remoteUrl, setRemoteUrl] = useState("");

  const loadTopology = useCallback(async () => {
    if (topologyOverride !== undefined) {
      setTopology(topologyOverride);
      return;
    }
    setTopologyLoading(true);
    try {
      const next = await alphaApi.backupTopologyStatus();
      setTopology(next);
    } catch {
      setTopology(null);
    } finally {
      setTopologyLoading(false);
    }
  }, [topologyOverride]);

  useEffect(() => {
    if (viewMode === "topology") {
      void loadTopology();
    }
  }, [viewMode, nodes.length, lastSync?.seq, durability.state, loadTopology]);

  const hasServers = nodes.length > 0;
  const pct = hasServers
    ? Math.min(100, Math.round((durability.eligibleReplicas / Math.max(1, durability.rMin)) * 100))
    : 0;
  const isHealthy = hasServers && durability.state === "Healthy" && durability.eligibleReplicas > 0;
  const isRed = durability.state === "AtRisk";
  const barColor = isHealthy ? "var(--emerald-text)" : isRed ? "var(--rose-text)" : "var(--amber-text)";
  const badgeLabel = !hasServers
    ? "Local Only"
    : isHealthy
      ? "Protected"
      : isRed
        ? "At Risk"
        : durability.label.includes("Simulated")
          ? "Simulated"
          : "Single Copy";

  const submitNode = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nodeId.trim() || !domain.trim() || busy) return;
    await onAddReplica(nodeId.trim(), domain.trim(), remoteUrl.trim() || undefined);
    setNodeId(`node-${nodes.length + 2}`);
    setDomain(`region-${nodes.length + 2}`);
    setRemoteUrl("");
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
      <Panel
        title={
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            <span>Backup Health &amp; Sync</span>
            <span
              className={`pill ${isHealthy ? "pill-emerald" : isRed ? "pill-rose" : "pill-amber"}`}
              style={{ fontSize: 11 }}
            >
              {badgeLabel}
            </span>
          </span>
        }
        subtitle={
          !hasServers
            ? `0 servers configured — stored on this device only (target: ${durability.rMin})`
            : `${durability.eligibleReplicas} of ${durability.rMin} remote backup(s) verified`
        }
        actions={
          <>
            <Tabs
              value={viewMode}
              onChange={setViewMode}
              aria-label="Backups view mode"
              options={[
                { id: "list", label: "List" },
                { id: "topology", label: "Topology / Flow" },
              ]}
            />
            <Button size="sm" variant="secondary" disabled={busy} onClick={onVerifyReplicas}>
              Check Backups
            </Button>
            <Button size="sm" variant="secondary" disabled={busy} onClick={onPull}>
              Pull
            </Button>
            <Button size="sm" variant="secondary" disabled={busy} onClick={onReconcile}>
              Repair
            </Button>
            <Button size="sm" variant="primary" disabled={busy} onClick={onPush}>
              Sync Now
            </Button>
          </>
        }
      >

        <div className="progress-track">
          <div className="progress-fill" style={{ width: `${pct}%`, background: barColor }} />
        </div>

        {lastSync && (
          <div className="list-row">
            <span className="truncate" style={{ fontSize: 12 }} title={lastSync.summary}>
              {lastSync.summary}
            </span>
            <span className="pill pill-emerald mono shrink-0">seq {lastSync.seq}</span>
          </div>
        )}

        {p2pTicket && (
          <details style={{ fontSize: 12, color: "var(--text-secondary)" }}>
            <summary style={{ cursor: "pointer", userSelect: "none", padding: "2px 0" }}>
              Advanced (offline / LAN ticket)
            </summary>
            <div className="list-row" style={{ marginTop: 8 }}>
              <span
                className="mono truncate"
                style={{ fontSize: 11, color: "var(--text-muted)" }}
                title={p2pTicket.ticket}
              >
                {p2pTicket.ticket}
              </span>
              <Button
                size="sm"
                variant="secondary"
                className="shrink-0"
                onClick={() => onCopy(p2pTicket.ticket, "Offline Ticket")}
              >
                Copy Ticket
              </Button>
            </div>
          </details>
        )}
      </Panel>

      {!isHealthy && (
        <div
          role="alert"
          style={{
            padding: "8px 12px",
            borderRadius: "var(--radius-sm)",
            border: `1px solid ${isRed ? "var(--rose-border)" : "var(--border-hairline)"}`,
            background: isRed ? "var(--rose-bg)" : "var(--bg-elevated)",
            color: isRed ? "var(--rose-text)" : "var(--text-secondary)",
            fontSize: 12.5,
            display: "flex",
            alignItems: "center",
            gap: 8,
          }}
        >
          <span
            style={{
              width: 7,
              height: 7,
              borderRadius: "50%",
              background: barColor,
              flexShrink: 0,
            }}
          />
          <span>
            {isRed
              ? "Under-replicated: Main branch updates are paused below minimum redundancy. Add a backup server below."
              : "Local only: Encrypted snapshots live only on this Mac. Add a backup server below for redundancy."}
          </span>
        </div>
      )}

      {viewMode === "topology" ? (
        <Suspense fallback={<div className="view-loading" role="status">Loading topology…</div>}>
          <BackupFlowMatrix
            topology={topology}
            loading={topologyLoading || busy}
            onRefresh={() => void loadTopology()}
            onCheckBackups={() => void onVerifyReplicas()}
            onCopy={onCopy}
          />
        </Suspense>
      ) : (
      <div className="grid-2" style={{ alignItems: "stretch" }}>
        <Panel
          title="Backup Servers"
          subtitle="Servers store encrypted chunks only — never plaintext code"
          actions={
            <span className="mono shrink-0" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              {nodes.length} server{nodes.length === 1 ? "" : "s"}
            </span>
          }
        >
          <div className="list-stack">
            {nodes.length === 0 ? (
              <EmptyState
                title="No backup servers added yet"
                description="Add a peer Device ID or server address on the right."
              />
            ) : (
              nodes.map((n) => (
                <div key={n.nodeId} className="list-row">
                  <div className="truncate">
                    <div className="truncate" style={{ fontWeight: 500 }} title={n.nodeIdShort}>
                      {n.nodeIdShort}
                    </div>
                    <div
                      className="mono truncate"
                      style={{ fontSize: 11, color: "var(--text-muted)" }}
                      title={n.url ?? n.nodeId}
                    >
                      {n.failureDomain} · {n.nodeId}
                      {n.url ? ` · ${n.url}` : ""}
                    </div>
                  </div>
                  <span className="pill pill-emerald shrink-0">{n.status}</span>
                </div>
              ))
            )}
          </div>
        </Panel>

        <Panel
          title="Add a Backup Server"
          subtitle="Connect another Mac or relay server as an encrypted replica"
        >
          <form onSubmit={submitNode} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="field">
              <label className="field-label" htmlFor="node-id-input">
                Server Name
              </label>
              <Input
                id="node-id-input"
                noAutocorrect
                className="mono"
                value={nodeId}
                onChange={(e) => setNodeId(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="remote-url-input">
                Peer ID or Server Address
              </label>
              <Input
                id="remote-url-input"
                noAutocorrect
                className="mono"
                placeholder="alpha-id:..., alpha-iroh-v1:..., or https://..."
                value={remoteUrl}
                onChange={(e) => setRemoteUrl(e.target.value)}
              />
            </div>
            <details style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              <summary style={{ cursor: "pointer", userSelect: "none", padding: "2px 0" }}>
                Advanced (failure domain)
              </summary>
              <div className="field" style={{ marginTop: 8 }}>
                <label className="field-label" htmlFor="domain-input">
                  Failure Domain (Region / Operator)
                </label>
                <Input
                  id="domain-input"
                  noAutocorrect
                  className="mono"
                  value={domain}
                  onChange={(e) => setDomain(e.target.value)}
                  required
                />
              </div>
            </details>
            <Button type="submit" variant="secondary" disabled={busy}>
              Add Backup Server
            </Button>
          </form>
        </Panel>
      </div>
      )}
    </div>
  );
}
