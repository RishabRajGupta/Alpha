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
  onOpenIdentityModal: () => void;
}

function NavIcon({ id }: { id: TabId }) {
  const common = {
    width: 14,
    height: 14,
    viewBox: "0 0 16 16",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.5,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
  };
  if (id === "explorer") {
    return (
      <svg {...common}>
        <path d="M2 4.5h4.2l1.3 1.5H14v6.5a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V4.5Z" />
      </svg>
    );
  }
  if (id === "workspace") {
    return (
      <svg {...common}>
        <rect x="2.5" y="2.5" width="11" height="11" rx="2" />
        <path d="M5.5 6.5h5M5.5 9.5h3.5" />
      </svg>
    );
  }
  if (id === "replicas") {
    return (
      <svg {...common}>
        <circle cx="4.5" cy="4.5" r="2" />
        <circle cx="11.5" cy="11.5" r="2" />
        <path d="M6.5 4.5h3a2 2 0 0 1 2 2v3" />
      </svg>
    );
  }
  if (id === "inbox") {
    return (
      <svg {...common}>
        <path d="M2.5 5.5 8 9.2l5.5-3.7" />
        <rect x="2.5" y="3.5" width="11" height="9" rx="1.5" />
      </svg>
    );
  }
  if (id === "dependencies") {
    return (
      <svg {...common}>
        <circle cx="4" cy="4" r="1.75" />
        <circle cx="12" cy="4.5" r="1.75" />
        <circle cx="8" cy="12.2" r="1.75" />
        <path d="M5.5 5 7 10.6M10.8 5.8 8.9 10.6M5.7 4h4.6" />
      </svg>
    );
  }
  return (
    <svg {...common}>
      <path d="M8 2.2 13 4.5v3.7c0 3-2.1 4.9-5 5.6-2.9-.7-5-2.6-5-5.6V4.5L8 2.2Z" />
    </svg>
  );
}

const NAV_ITEMS: { id: TabId; label: string; kbd: string }[] = [
  { id: "explorer", label: "File Explorer", kbd: "⌘1" },
  { id: "workspace", label: "Workspace", kbd: "⌘2" },
  { id: "replicas", label: "Replicas & Sync", kbd: "⌘3" },
  { id: "inbox", label: "Inbox & Grants", kbd: "⌘4" },
  { id: "governance", label: "Governance", kbd: "⌘5" },
  { id: "dependencies", label: "Dependencies", kbd: "⌘6" },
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
  onOpenIdentityModal,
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
          <div className="vault-title truncate" title={status.repoPath}>
            {status.repoName}
          </div>
          <button type="button" className="lock-btn shrink-0" onClick={onLock} title="Lock Vault (⌘L)" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <span>Lock</span>
            <span className="kbd" style={{ minWidth: "auto" }}>⌘L</span>
          </button>
        </div>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
              {status.projectIdHex.slice(0, 12)}
            </span>
            <span
              className="pill pill-emerald"
              style={{ fontSize: 10, padding: "1px 6px", lineHeight: 1.3 }}
              title={`Your role in ${status.repoName}: ${status.myRole}`}
            >
              {status.myRole}
            </span>
          </div>
          <button
            type="button"
            className="lock-btn shrink-0"
            onClick={onOpenIdentityModal}
            title="Device Identity & 24-Word Backup"
          >
            Identity
          </button>
        </div>
      </div>

      <div className="field" style={{ padding: "0 2px" }}>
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
            className="icon-btn shrink-0"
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
              placeholder="feat/branch"
              value={newBranch}
              onChange={(e) => setNewBranch(e.target.value)}
              style={{ padding: "5px 8px", fontSize: 12 }}
            />
            <button type="submit" className="btn btn-primary shrink-0" style={{ padding: "5px 10px" }}>
              Add
            </button>
          </form>
        )}
      </div>

      <nav className="nav-group" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`nav-item ${activeTab === item.id ? "active" : ""}`}
            onClick={() => onSelectTab(item.id)}
          >
            <NavIcon id={item.id} />
            <span
              style={{
                flex: 1,
                minWidth: 0,
                textAlign: "left",
                whiteSpace: "nowrap",
                overflow: "hidden",
                textOverflow: "ellipsis",
              }}
            >
              {item.label}
            </span>
            <span className="kbd">{item.kbd}</span>
          </button>
        ))}
      </nav>

      <div
        style={{
          marginTop: "auto",
          borderTop: "1px solid var(--border-hairline)",
          padding: "10px 6px 2px",
          display: "flex",
          flexDirection: "column",
          gap: 8,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span className="field-label">Integrity</span>
          <span
            className={`pill ${
              status.lastVerifiedOk === true
                ? "pill-emerald"
                : status.lastVerifiedOk === false
                  ? "pill-rose"
                  : "pill-amber"
            }`}
          >
            {status.lastVerifiedOk === true
              ? "Verified"
              : status.lastVerifiedOk === false
                ? "Alert"
                : "Pending"}
          </span>
        </div>
        <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
          {status.objectCount} obj · {status.chunkCount} chk
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={verifying}
          onClick={onRunVerify}
          style={{ width: "100%", padding: "6px 10px" }}
        >
          {verifying ? "Auditing…" : "Run Audit"}
        </button>
      </div>
    </aside>
  );
}
