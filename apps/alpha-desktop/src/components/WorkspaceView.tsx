import { useState } from "react";
import type { RepoStatus, SnapshotItem } from "../types/alpha";

interface Props {
  status: RepoStatus;
  snapshots: SnapshotItem[];
  busy: boolean;
  onCommitSnapshot: (message: string) => Promise<void>;
  onRefresh: () => void;
  onCopy: (text: string, label: string) => void;
}

export function WorkspaceView({
  status,
  snapshots,
  busy,
  onCommitSnapshot,
  onRefresh,
  onCopy,
}: Props) {
  const [message, setMessage] = useState("");

  const submit = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!message.trim() || busy) return;
    await onCommitSnapshot(message.trim());
    setMessage("");
  };

  return (
    <div className="grid-2">
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Working Tree Changes</h2>
            <p className="card-subtitle">
              {status.changes.length === 0
                ? "Working tree matches encrypted snapshot"
                : `${status.changes.length} pending change(s) ready to seal`}
            </p>
          </div>
          <button type="button" className="btn btn-secondary" onClick={onRefresh}>
            Refresh
          </button>
        </div>

        <div className="list-stack" style={{ maxHeight: 260, overflowY: "auto" }}>
          {status.changes.length === 0 ? (
            <div className="empty-state">
              No modified files detected. Edit files in <span className="mono">{status.repoName}</span>{" "}
              and click Refresh.
            </div>
          ) : (
            status.changes.map((c) => (
              <div key={c.path} className="list-row">
                <span className="mono" style={{ fontSize: 12, overflow: "hidden", textOverflow: "ellipsis" }}>
                  {c.path}
                </span>
                <span className={`badge-status badge-${c.status}`}>{c.status}</span>
              </div>
            ))
          )}
        </div>

        <form onSubmit={submit} className="field">
          <label className="field-label" htmlFor="snapshot-msg">
            Encrypted Snapshot Message
          </label>
          <textarea
            id="snapshot-msg"
            className="textarea"
            placeholder="Describe what this encrypted snapshot seals..."
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                e.preventDefault();
                void submit();
              }
            }}
          />
          <button type="submit" className="btn btn-primary" disabled={busy || !message.trim()}>
            {busy ? "Sealing Snapshot..." : "Commit Encrypted Snapshot"}
            <span className="kbd" style={{ color: "#e0e7ff", borderColor: "rgba(255,255,255,0.25)" }}>
              ⌘Enter
            </span>
          </button>
        </form>
      </section>

      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Encrypted Snapshot History</h2>
            <p className="card-subtitle">
              Signed Merkle-DAG timeline on <span className="mono">{status.activeBranch}</span>
            </p>
          </div>
          <span className="pill pill-emerald mono">{snapshots.length} commits</span>
        </div>

        <div className="list-stack" style={{ maxHeight: 440, overflowY: "auto" }}>
          {snapshots.length === 0 ? (
            <div className="empty-state">
              No snapshots yet. Commit your first encrypted snapshot on the left.
            </div>
          ) : (
            snapshots.map((snap) => (
              <div key={snap.id} className="list-row" style={{ alignItems: "flex-start" }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
                  <div style={{ fontWeight: 500 }}>{snap.message}</div>
                  <div style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 11, color: "var(--text-muted)" }}>
                    <span className="mono">author:{snap.authorShort}</span>
                    {snap.parents.length > 0 && (
                      <span className="mono">parent:{snap.parents.join(",")}</span>
                    )}
                    <span>{new Date(snap.timestampMs).toLocaleTimeString()}</span>
                  </div>
                </div>
                <button
                  type="button"
                  className="lock-btn mono"
                  onClick={() => onCopy(snap.id, "Snapshot ID")}
                  title="Copy full Snapshot ObjectId"
                >
                  {snap.shortId}
                </button>
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  );
}
