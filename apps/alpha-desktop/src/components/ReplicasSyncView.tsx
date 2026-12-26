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
  const [importKey, setImportKey] = useState("");
  const [showImport, setShowImport] = useState(false);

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
      <section className="card">
        <div className="card-header">
          <div className="truncate">
            <h2 className="card-title">1. Your Device Identity</h2>
            <p className="card-subtitle truncate">
              {identity.hasIdentity
                ? "Share this Device ID with peers or servers to sync encrypted snapshots"
                : "Create or import a Device ID when you're ready to sync with other devices"}
            </p>
          </div>
          {identity.hasIdentity ? (
            <div style={{ display: "flex", gap: 8 }} className="shrink-0">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void onExportRecoveryKey()}
              >
                Backup Key
              </button>
              {identity.nodeId && (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => onCopy(identity.nodeId!, "Device ID")}
                >
                  Copy ID
                </button>
              )}
            </div>
          ) : (
            <div style={{ display: "flex", gap: 8 }} className="shrink-0">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setShowImport((v) => !v)}
              >
                Import Key
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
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
            </div>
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
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm shrink-0"
                    onClick={() => onCopy(p2pTicket.ticket, "Offline Ticket")}
                  >
                    Copy Ticket
                  </button>
                </div>
              </details>
            )}
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-header">
          <div className="truncate">
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <h2 className="card-title">2. Backup Health &amp; Sync</h2>
              <span
                className={`pill ${isHealthy ? "pill-emerald" : isRed ? "pill-rose" : "pill-amber"}`}
                style={{ fontSize: 11 }}
              >
                {badgeLabel}
              </span>
            </div>
            <p className="card-subtitle truncate">
              {!hasServers
                ? `0 servers configured — stored on this device only (target: ${durability.rMin})`
                : `${durability.eligibleReplicas} of ${durability.rMin} remote backup(s) verified`}
            </p>
          </div>
          <div style={{ display: "flex", gap: 8 }} className="shrink-0">
            <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={onVerifyReplicas}>
              Check Backups
            </button>
            <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={onPull}>
              Pull
            </button>
            <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={onReconcile}>
              Repair
            </button>
            <button type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={onPush}>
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
            borderRadius: "var(--radius-md)",
            border: `1px solid ${isRed ? "var(--rose-border)" : "var(--amber-border)"}`,
            background: isRed ? "var(--rose-bg)" : "var(--amber-bg)",
            color: barColor,
            fontSize: 12.5,
          }}
        >
          {isRed
            ? "Under-replicated: Main branch updates are paused below minimum redundancy. Add a backup server below."
            : "Local only: Your encrypted snapshots live only on this Mac. Add a backup server below for redundancy."}
        </div>
      )}

      <div className="grid-2">
        <section className="card">
          <div className="card-header">
            <div className="truncate">
              <h2 className="card-title">3. Backup Servers</h2>
              <p className="card-subtitle truncate">
                Servers store encrypted chunks only — never plaintext code
              </p>
            </div>
            <span className="mono shrink-0" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              {nodes.length} server{nodes.length === 1 ? "" : "s"}
            </span>
          </div>

          <div className="list-stack">
            {nodes.length === 0 ? (
              <div className="empty-state">
                No backup servers added yet. Add a peer Device ID or server address on the right.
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
                      {n.failureDomain} · {n.nodeId}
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
            <h2 className="card-title">Add a Backup Server</h2>
            <p className="card-subtitle">Connect another Mac or relay server as an encrypted replica</p>
          </div>
          <form onSubmit={submitNode} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="field">
              <label className="field-label" htmlFor="node-id-input">
                Server Name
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
              <label className="field-label" htmlFor="remote-url-input">
                Peer ID or Server Address
              </label>
              <input
                id="remote-url-input"
                className="input mono"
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
                <input
                  id="domain-input"
                  className="input mono"
                  value={domain}
                  onChange={(e) => setDomain(e.target.value)}
                  required
                />
              </div>
            </details>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              Add Backup Server
            </button>
          </form>
        </section>
      </div>
    </div>
  );
}
