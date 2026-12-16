import { useState } from "react";
import type { AuditReport, BranchItem, CrItem } from "../types/alpha";

interface Props {
  crs: CrItem[];
  branches: BranchItem[];
  audit: AuditReport | null;
  busy: boolean;
  onCreateCr: (title: string, branch: string) => Promise<void>;
  onApproveCr: (crId: string) => Promise<void>;
  onMergeCheckCr: (crId: string) => Promise<void>;
  onVerifyAudit: () => Promise<void>;
}

export function GovernanceAuditView({
  crs,
  branches,
  audit,
  busy,
  onCreateCr,
  onApproveCr,
  onMergeCheckCr,
  onVerifyAudit,
}: Props) {
  const [title, setTitle] = useState("");
  const [branch, setBranch] = useState(branches[0]?.name ?? "main");

  const submitCr = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || busy) return;
    await onCreateCr(title.trim(), branch);
    setTitle("");
  };

  return (
    <div className="grid-2">
      <section className="card">
        <div>
          <h2 className="card-title">Change Request Quorums</h2>
          <p className="card-subtitle">Ed25519 maintainer approvals & branch policy verification</p>
        </div>

        <form onSubmit={submitCr} style={{ display: "flex", gap: 8 }}>
          <input
            className="input"
            placeholder="Change request title..."
            value={title}
            onChange={(e) => setTitle(e.target.value)}
          />
          <select
            className="branch-select mono"
            style={{ maxWidth: 120 }}
            value={branch}
            onChange={(e) => setBranch(e.target.value)}
          >
            {branches.map((b) => (
              <option key={b.refIdHex} value={b.name}>
                {b.name}
              </option>
            ))}
          </select>
          <button type="submit" className="btn btn-primary" disabled={busy || !title.trim()}>
            Create CR
          </button>
        </form>

        <div className="list-stack">
          {crs.length === 0 ? (
            <div className="empty-state">No change requests yet. Create one above to collect approvals.</div>
          ) : (
            crs.map((cr) => {
              const pct = Math.min(
                100,
                Math.round((cr.approvalsCount / Math.max(1, cr.requiredApprovals)) * 100)
              );
              return (
                <div
                  key={cr.id}
                  className="list-row"
                  style={{ flexDirection: "column", alignItems: "stretch", gap: 10 }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div>
                      <span className="mono" style={{ color: "var(--text-muted)", marginRight: 8 }}>
                        {cr.id}
                      </span>
                      <span style={{ fontWeight: 600 }}>{cr.title}</span>
                    </div>
                    <span className={`pill ${cr.readyToMerge ? "pill-emerald" : "pill-amber"} mono`}>
                      {cr.approvalsCount}/{cr.requiredApprovals} approvals
                    </span>
                  </div>
                  <div className="progress-track">
                    <div
                      className="progress-fill"
                      style={{
                        width: `${pct}%`,
                        background: cr.readyToMerge ? "var(--emerald-text)" : "var(--accent)",
                      }}
                    />
                  </div>
                  <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      disabled={busy}
                      onClick={() => onApproveCr(cr.id)}
                    >
                      Sign Approval
                    </button>
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={busy}
                      onClick={() => onMergeCheckCr(cr.id)}
                    >
                      Verify Merge Readiness
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </section>

      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Hash-Chained Audit Log</h2>
            <p className="card-subtitle">BLAKE3-linked, Ed25519-signed immutable security trail</p>
          </div>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={onVerifyAudit}>
            Verify Chain
          </button>
        </div>

        {audit && (
          <div className="list-row">
            <span style={{ fontSize: 12 }}>
              {audit.recordCount} signed audit record(s) verified
            </span>
            <span className={`pill ${audit.verified ? "pill-emerald" : "pill-rose"}`}>
              {audit.verified ? "Chain Intact" : "Chain Broken"}
            </span>
          </div>
        )}

        <div className="list-stack" style={{ maxHeight: 380, overflowY: "auto" }}>
          {!audit || audit.records.length === 0 ? (
            <div className="empty-state">
              Click Verify Chain after committing snapshots or signing approvals to inspect records.
            </div>
          ) : (
            audit.records.map((r) => (
              <div key={r.seq} className="list-row">
                <div>
                  <div style={{ fontWeight: 500 }}>
                    <span className="mono" style={{ color: "var(--text-muted)", marginRight: 8 }}>
                      #{r.seq}
                    </span>
                    {r.eventKind}
                  </div>
                  <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                    actor:{r.actorShort} · target:{r.targetShort} · prev:{r.prevHashShort}
                  </div>
                </div>
                <span className="mono" style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                  {new Date(r.timestampMs).toLocaleTimeString()}
                </span>
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  );
}
