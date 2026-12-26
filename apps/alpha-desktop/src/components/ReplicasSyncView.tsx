import { useState } from "react";
import type {
  DurabilityInfo,
  IdentityStatus,
  P2pTicketInfo,
  StorageNodeItem,
  SyncResult,
} from "../types/alpha";

interface Props {
  durability: DurabilityInfo;
  nodes: StorageNodeItem[];
  lastSync: SyncResult | null;
  identity: IdentityStatus;
  p2pTicket: P2pTicketInfo | null;
  busy: boolean;
  onAddReplica: (nodeId: string, failureDomain: string, url?: string) => Promise<void>;
  onVerifyReplicas: () => Promise<void>;
  onPush: () => Promise<void>;
  onPull: () => Promise<void>;
  onReconcile: () => Promise<void>;
  onCreateIdentity: (optionalKeyHex?: string) => Promise<void>;
  onExportRecoveryKey: () => Promise<void>;
  onCopy: (text: string, label: string) => void;
}

export function ReplicasSyncView({
  durability,
  nodes,
  lastSync,
  identity,
  p2pTicket,
  busy,
  onAddReplica,
  onVerifyReplicas,
  onPush,
  onPull,
  onReconcile,
  onCreateIdentity,
  onExportRecoveryKey,
  onCopy,
}: Props) {
  const [nodeId, setNodeId] = useState("node-eu-1");
  const [domain, setDomain] = useState("eu-west-1");
  const [remoteUrl, setRemoteUrl] = useState("");
  const [showFullTicket, setShowFullTicket] = useState(false);
  const [importKey, setImportKey] = useState("");
  const [showImport, setShowImport] = useState(false);

  const hasServers = nodes.length > 0;
  const pct = hasServers
    ? Math.min(100, Math.round((durability.eligibleReplicas / Math.max(1, durability.rMin)) * 100))
    : 0;
  const isHealthy = hasServers && durability.state === "Healthy" && durability.eligibleReplicas > 0;
  const isRed = durability.state === "AtRisk";
  const barColor = isHealthy ? "var(--emerald-text)" : isRed ? "#ef4444" : "var(--amber-text)";
  const badgeLabel = !hasServers
    ? "Local Only"
    : isHealthy
      ? "Protected"
      : isRed
        ? "At risk, Under-Replicated"
        : durability.label.includes("Simulated")
          ? "Simulated"
          : "Single copy";

  const submitNode = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nodeId.trim() || !domain.trim() || busy) return;
    await onAddReplica(nodeId.trim(), domain.trim(), remoteUrl.trim() || undefined);
    setNodeId(`node-${nodes.length + 2}`);
    setDomain(`region-${nodes.length + 2}`);
    setRemoteUrl("");
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 24 }}>
      <section className="card">
        <div className="card-header">
          <div className="truncate">
            <h2 className="card-title">Your Device ID</h2>
            <p className="card-subtitle truncate">
              {identity.hasIdentity
                ? "Share your Device ID so peers can connect directly via encrypted sync"
                : "Optional for local-only repos. Create or import a Device ID to enable peer sync."}
            </p>
          </div>
          {identity.hasIdentity ? (
            <div style={{ display: "flex", gap: 8 }} className="shrink-0">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => void onExportRecoveryKey()}
              >
                Backup Key
              </button>
              {identity.nodeId && (
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => onCopy(identity.nodeId!, "Node ID")}
                >
                  Copy ID
                </button>
              )}
            </div>
          ) : (
            <div style={{ display: "flex", gap: 8 }} className="shrink-0">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setShowImport((v) => !v)}
              >
                Import Key
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={() => void onCreateIdentity()}
              >
                Create Identity
              </button>
            </div>
          )}
        </div>

        {!identity.hasIdentity && showImport && (
          <div style={{ display: "flex", gap: 8 }}>
            <input
              className="input mono"
              placeholder="Paste 64-char hex recovery key"
              value={importKey}
              onChange={(e) => setImportKey(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-primary shrink-0"
              disabled={busy || !importKey.trim()}
              onClick={() => void onCreateIdentity(importKey.trim())}
            >
              Import
            </button>
          </div>
        )}

        {identity.hasIdentity && identity.nodeId && (
          <div className="list-stack">
            <div className="list-row">
              <span className="mono truncate" style={{ fontSize: 12 }} title={identity.nodeId}>
                {identity.nodeId}
              </span>
              {p2pTicket && (
                <button
                  type="button"
                  className="lock-btn shrink-0"
                  onClick={() => setShowFullTicket((v) => !v)}
                >
                  {showFullTicket ? "Hide Fallback Ticket" : "LAN / Offline Ticket"}
                </button>
              )}
            </div>
            {showFullTicket && p2pTicket && (
              <div className="list-row">
                <span className="mono truncate" style={{ fontSize: 11, color: "var(--text-muted)" }} title={p2pTicket.ticket}>
                  {p2pTicket.ticket}
                </span>
                <button
                  type="button"
                  className="btn btn-secondary shrink-0"
                  onClick={() => onCopy(p2pTicket.ticket, "Offline Ticket")}
                >
                  Copy Ticket
                </button>
              </div>
            )}
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-header">
          <div className="truncate">
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <h2 className="card-title">Backup Status</h2>
              <span
                style={{
                  fontSize: 11,
                  fontWeight: 600,
                  padding: "2px 8px",
                  borderRadius: 999,
                  background: isHealthy
                    ? "rgba(16,185,129,0.14)"
                    : isRed
                    ? "rgba(239,68,68,0.16)"
                    : "rgba(245,158,11,0.14)",
                  color: barColor,
                }}
              >
                {badgeLabel}
              </span>
            </div>
            <p className="card-subtitle truncate">
              {!hasServers
                ? `0 servers configured — stored on this device only (target: ${durability.rMin})`
                : `${durability.eligibleReplicas} of ${durability.rMin} remote failure-domain replicas verified`}
            </p>
          </div>
          <div style={{ display: "flex", gap: 8 }} className="shrink-0">
              <button type="button" className="btn btn-secondary" disabled={busy} onClick={onVerifyReplicas}>
                Check Backups
              </button>
              <button type="button" className="btn btn-secondary" disabled={busy} onClick={onPull}>
                Pull
              </button>
              <button type="button" className="btn btn-secondary" disabled={busy} onClick={onReconcile}>
                Repair Backups
              </button>
              <button type="button" className="btn btn-primary" disabled={busy} onClick={onPush}>
                Sync Now
              </button>
          </div>
        </div>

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
      </section>

      {!isHealthy && (
        <div
          role="alert"
          style={{
            padding: "10px 14px",
            borderRadius: 8,
            border: `1px solid ${isRed ? "rgba(239,68,68,0.45)" : "rgba(245,158,11,0.45)"}`,
            background: isRed ? "rgba(239,68,68,0.10)" : "rgba(245,158,11,0.08)",
            color: barColor,
            fontSize: 12,
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 12,
          }}
        >
          <span>
            {isRed
              ? "At risk, Under-Replicated: Main branch updates are refused below r_min. Add a replica below to restore protection."
              : "Single copy: no redundancy yet. Add a storage replica below to reach Protected durability."}
          </span>
        </div>
      )}

      <div className="grid-2">
        <section className="card">
          <div className="card-header">
            <div className="truncate">
              <h2 className="card-title">Backup Servers</h2>
              <p className="card-subtitle truncate">
                Encrypted backup servers holding blinded chunks — no code read/write access.
              </p>
            </div>
            <span className="mono shrink-0" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              {nodes.length} nodes
            </span>
          </div>

          <div className="list-stack">
            {nodes.length === 0 ? (
              <div className="empty-state">
                No storage replicas configured yet. Add peer Node IDs or remote relay URLs on the right.
              </div>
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
                      domain:{n.failureDomain} · id:{n.nodeId}
                      {n.url ? ` · ${n.url}` : ""}
                    </div>
                  </div>
                  <span className="pill pill-emerald shrink-0">{n.status}</span>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="card">
            <div>
              <h2 className="card-title">Add Backup Server</h2>
              <p className="card-subtitle">Encrypted backup servers holding blinded chunks — no code read/write access.</p>
            </div>
          <form onSubmit={submitNode} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div className="field">
              <label className="field-label" htmlFor="node-id-input">
                Server Label / Name
              </label>
              <input
                id="node-id-input"
                className="input mono"
                value={nodeId}
                onChange={(e) => setNodeId(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="domain-input">
                Failure Domain (Region / Operator)
              </label>
              <input
                id="domain-input"
                className="input mono"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="remote-url-input">
                Server / Relay Address (Optional)
              </label>
              <input
                id="remote-url-input"
                className="input mono"
                placeholder="alpha-id:..., alpha-iroh-v1:..., or https://..."
                value={remoteUrl}
                onChange={(e) => setRemoteUrl(e.target.value)}
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              Add Backup Server
            </button>
          </form>
        </section>
      </div>
    </div>
  );
}
