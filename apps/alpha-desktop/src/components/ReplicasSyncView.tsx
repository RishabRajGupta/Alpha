import { useState } from "react";
import type { DurabilityInfo, StorageNodeItem, SyncResult } from "../types/alpha";

interface Props {
  durability: DurabilityInfo;
  nodes: StorageNodeItem[];
  lastSync: SyncResult | null;
  busy: boolean;
  onAddReplica: (nodeId: string, failureDomain: string, url?: string) => Promise<void>;
  onVerifyReplicas: () => Promise<void>;
  onPush: () => Promise<void>;
  onPull: () => Promise<void>;
  onReconcile: () => Promise<void>;
}

export function ReplicasSyncView({
  durability,
  nodes,
  lastSync,
  busy,
  onAddReplica,
  onVerifyReplicas,
  onPush,
  onPull,
  onReconcile,
}: Props) {
  const [nodeId, setNodeId] = useState("node-eu-1");
  const [domain, setDomain] = useState("eu-west-1");
  const [remoteUrl, setRemoteUrl] = useState("");

  const pct = Math.min(100, Math.round((durability.eligibleReplicas / Math.max(1, durability.rMin)) * 100));
  const isHealthy = durability.state === "Healthy";
  const barColor = isHealthy ? "var(--emerald-text)" : "var(--amber-text)";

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
          <div>
            <h2 className="card-title">Durability & Replication Health (ADR-0004)</h2>
            <p className="card-subtitle">
              {durability.eligibleReplicas} of {durability.rMin} distinct failure-domain replicas verified
            </p>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button type="button" className="btn btn-secondary" disabled={busy} onClick={onVerifyReplicas}>
              Verify Replicas
            </button>
            <button type="button" className="btn btn-secondary" disabled={busy} onClick={onPull}>
              Pull
            </button>
            <button type="button" className="btn btn-secondary" disabled={busy} onClick={onReconcile}>
              Reconcile
            </button>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={onPush}>
              Push Encrypted DAG
            </button>
          </div>
        </div>

        <div className="progress-track">
          <div className="progress-fill" style={{ width: `${pct}%`, background: barColor }} />
        </div>

        {lastSync && (
          <div className="list-row">
            <span style={{ fontSize: 12 }}>{lastSync.summary}</span>
            <span className="pill pill-emerald mono">seq {lastSync.seq}</span>
          </div>
        )}
      </section>

      <div className="grid-2">
        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Storage Replica Nodes (ADR-0008)</h2>
              <p className="card-subtitle">Blinded ALP1 chunk holders across independent failure domains</p>
            </div>
            <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              {nodes.length} nodes
            </span>
          </div>

          <div className="list-stack">
            {nodes.length === 0 ? (
              <div className="empty-state">
                No storage replicas configured yet. Add {durability.rMin} distinct failure-domain nodes
                to promote durability from Amber to Healthy.
              </div>
            ) : (
              nodes.map((n) => (
                <div key={n.nodeId} className="list-row">
                  <div>
                    <div style={{ fontWeight: 500 }}>{n.nodeIdShort}</div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      domain:{n.failureDomain} · id:{n.nodeId}
                      {n.url ? ` · ${n.url}` : ""}
                    </div>
                  </div>
                  <span className="pill pill-emerald">{n.status}</span>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="card">
          <div>
            <h2 className="card-title">Add Storage Replica</h2>
            <p className="card-subtitle">Register a storage node in an independent failure domain</p>
          </div>
          <form onSubmit={submitNode} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div className="field">
              <label className="field-label" htmlFor="node-id-input">
                Node Label / Identifier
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
                Remote Relay URL (Optional http:// or https://)
              </label>
              <input
                id="remote-url-input"
                className="input mono"
                placeholder="https://relay.example.com or http://127.0.0.1:8787"
                value={remoteUrl}
                onChange={(e) => setRemoteUrl(e.target.value)}
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              Add Storage Replica
            </button>
          </form>
        </section>
      </div>
    </div>
  );
}
