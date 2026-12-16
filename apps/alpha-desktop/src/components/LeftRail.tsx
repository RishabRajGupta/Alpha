import { useState } from "react";
import type { BranchItem, RepoStatus, TabId } from "../types/alpha";

interface Props {
  status: RepoStatus;
  branches: BranchItem[];
  activeTab: TabId;
  verifying: boolean;
  onSelectTab: (tab: TabId) => void;
  onLock: () => void;
  onSwitchBranch: (name: string) => void;
  onCreateBranch: (name: string) => Promise<void>;
  onRunVerify: () => void;
}

const NAV_ITEMS: { id: TabId; label: string; kbd: string }[] = [
  { id: "workspace", label: "Workspace", kbd: "⌘1" },
  { id: "replicas", label: "Replicas & Sync", kbd: "⌘2" },
  { id: "inbox", label: "Inbox & Grants", kbd: "⌘3" },
  { id: "governance", label: "Governance & Audit", kbd: "⌘4" },
];

export function LeftRail({
  status,
  branches,
  activeTab,
  verifying,
  onSelectTab,
  onLock,
  onSwitchBranch,
  onCreateBranch,
  onRunVerify,
}: Props) {
  const [creating, setCreating] = useState(false);
  const [newBranch, setNewBranch] = useState("");

  const submitBranch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newBranch.trim()) return;
    await onCreateBranch(newBranch.trim());
    setNewBranch("");
    setCreating(false);
  };

  return (
    <aside className="left-rail">
      <div className="vault-card">
        <div className="vault-card-head">
          <div className="vault-title" title={status.repoPath}>
            {status.repoName}
          </div>
          <button type="button" className="lock-btn" onClick={onLock} title="Lock Vault (⌘L)">
            Lock <span className="kbd">⌘L</span>
          </button>
        </div>
        <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
          ID {status.projectIdHex.slice(0, 12)}
        </div>
      </div>

      <div className="field">
        <span className="field-label">Branch</span>
        <div className="branch-box">
          <select
            className="branch-select mono"
            value={status.activeBranch}
            onChange={(e) => onSwitchBranch(e.target.value)}
            aria-label="Active branch"
          >
            {branches.map((b) => (
              <option key={b.refIdHex} value={b.name}>
                {b.name}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="icon-btn"
            onClick={() => setCreating((v) => !v)}
            title="New Branch"
            aria-label="New Branch"
          >
            +
          </button>
        </div>
        {creating && (
          <form onSubmit={submitBranch} style={{ display: "flex", gap: 6, marginTop: 4 }}>
            <input
              autoFocus
              className="input mono"
              placeholder="feat/name"
              value={newBranch}
              onChange={(e) => setNewBranch(e.target.value)}
              style={{ padding: "5px 8px", fontSize: 12 }}
            />
            <button type="submit" className="btn btn-primary" style={{ padding: "5px 10px" }}>
              Add
            </button>
          </form>
        )}
      </div>

      <nav className="nav-list" aria-label="Primary">
        {NAV_ITEMS.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`nav-item ${activeTab === item.id ? "active" : ""}`}
            onClick={() => onSelectTab(item.id)}
          >
            <span>{item.label}</span>
            <span className="kbd">{item.kbd}</span>
          </button>
        ))}
      </nav>

      <div className="integrity-widget">
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <span style={{ fontSize: 11, fontWeight: 600, color: "var(--text-secondary)" }}>
            Integrity
          </span>
          {status.lastVerifiedOk === true ? (
            <span className="pill pill-emerald">Verified</span>
          ) : status.lastVerifiedOk === false ? (
            <span className="pill pill-rose">Alert</span>
          ) : (
            <span className="pill pill-amber">Unchecked</span>
          )}
        </div>
        <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
          {status.objectCount} objects · {status.chunkCount} chunks
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={verifying}
          onClick={onRunVerify}
          style={{ width: "100%", padding: "6px 10px" }}
        >
          {verifying ? "Verifying..." : "Run Audit"}
        </button>
      </div>
    </aside>
  );
}
