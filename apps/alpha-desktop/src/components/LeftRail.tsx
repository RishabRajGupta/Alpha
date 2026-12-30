import { useEffect, useState } from "react";
import type { BranchItem, RepoStatus, TabId } from "../types/alpha";

export type SidebarMode = "full" | "icons" | "hidden";

interface Props {
  status: RepoStatus;
  branches: BranchItem[];
  activeTab: TabId;
  verifying: boolean;
  mode: SidebarMode;
  width: number;
  onChangeMode: (mode: SidebarMode) => void;
  onResizeWidth: (width: number) => void;
  onSelectTab: (tab: TabId) => void;
  onLock: () => void;
  onSwitchBranch: (name: string) => void;
  onCreateBranch: (name: string) => Promise<void>;
  onRunVerify: () => void;
  onOpenIdentityModal: () => void;
}

function NavIcon({ id }: { id: TabId }) {
  const common = {
    width: 18,
    height: 18,
    viewBox: "0 0 16 16",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.5,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
  };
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
  { id: "workspace", label: "Code", kbd: "⌘1" },
  { id: "replicas", label: "Backups", kbd: "⌘2" },
  { id: "inbox", label: "Share", kbd: "⌘3" },
  { id: "governance", label: "Team", kbd: "⌘4" },
  { id: "dependencies", label: "Code Map", kbd: "⌘5" },
];

export function LeftRail({
  status,
  branches,
  activeTab,
  verifying,
  mode,
  width,
  onChangeMode,
  onResizeWidth,
  onSelectTab,
  onLock,
  onSwitchBranch,
  onCreateBranch,
  onRunVerify,
  onOpenIdentityModal,
}: Props) {
  const [creating, setCreating] = useState(false);
  const [newBranch, setNewBranch] = useState("");
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    if (!dragging) return;
    const prevUserSelect = document.body.style.userSelect;
    document.body.style.userSelect = "none";
    document.documentElement.classList.add("is-resizing");
    window.getSelection()?.removeAllRanges();
    const onMove = (e: MouseEvent) => {
      if (e.clientX < 110) {
        onChangeMode("icons");
      } else {
        if (mode !== "full") onChangeMode("full");
        onResizeWidth(Math.max(190, Math.min(380, Math.round(e.clientX))));
      }
    };
    const onUp = () => setDragging(false);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      document.body.style.userSelect = prevUserSelect;
      document.documentElement.classList.remove("is-resizing");
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [dragging, mode, onChangeMode, onResizeWidth]);

  if (mode === "hidden") {
    return null;
  }

  if (mode === "icons") {
    return (
      <aside
        className="left-rail"
        style={{
          width: 64,
          minWidth: 64,
          padding: "14px 8px",
          alignItems: "center",
          position: "relative",
        }}
      >
        <button
          type="button"
          className="lock-btn"
          title="Expand Sidebar (⌘B)"
          onClick={() => onChangeMode("full")}
          style={{ width: 40, height: 34, padding: 0, display: "grid", placeItems: "center" }}
        >
          »
        </button>
        <nav className="nav-group" aria-label="Primary navigation" style={{ alignItems: "center", width: "100%" }}>
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              title={`${item.label} (${item.kbd})`}
              className={`nav-item ${activeTab === item.id ? "active" : ""}`}
              onClick={() => onSelectTab(item.id)}
              style={{ justifyContent: "center", padding: "10px 0", width: 44 }}
            >
              <NavIcon id={item.id} />
            </button>
          ))}
        </nav>
        <div style={{ marginTop: "auto", display: "flex", flexDirection: "column", gap: 8, alignItems: "center" }}>
          <button
            type="button"
            className="lock-btn"
            title="Device Identity"
            onClick={onOpenIdentityModal}
            style={{ width: 40, padding: "6px 0", textAlign: "center", fontSize: 11 }}
          >
            ID
          </button>
          <button
            type="button"
            className="lock-btn"
            title="Lock Vault (⌘L)"
            onClick={onLock}
            style={{ width: 40, padding: "6px 0", textAlign: "center", fontSize: 11 }}
          >
            ⌘L
          </button>
        </div>
        <div
          role="separator"
          aria-orientation="vertical"
          title="Drag to resize sidebar"
          onMouseDown={(e) => {
            e.preventDefault();
            window.getSelection()?.removeAllRanges();
            setDragging(true);
          }}
          style={{
            position: "absolute",
            top: 0,
            right: -3,
            width: 6,
            height: "100%",
            cursor: "col-resize",
            zIndex: 10,
          }}
        />
      </aside>
    );
  }

  const submitBranch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newBranch.trim()) return;
    await onCreateBranch(newBranch.trim());
    setNewBranch("");
    setCreating(false);
  };

  return (
    <aside
      className="left-rail"
      style={{ width, minWidth: width, position: "relative" }}
    >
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
          <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
            {status.projectIdHex.slice(0, 12)}
          </span>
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
        <span className="field-label" style={{ padding: "0 4px 2px" }}>
          Workspace
        </span>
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
          padding: "14px 6px 4px",
          display: "flex",
          flexDirection: "column",
          gap: 12,
        }}
      >
        <div
          style={{
            background: "rgba(255, 255, 255, 0.025)",
            border: "1px solid var(--border-hairline)",
            borderRadius: "var(--radius-md)",
            padding: "10px 12px",
            display: "flex",
            flexDirection: "column",
            gap: 6,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 12, gap: 8 }}>
            <span className="truncate" style={{ color: "var(--text-secondary)" }}>Backups</span>
            <span
              className="shrink-0"
              style={{
                fontWeight: 600,
                whiteSpace: "nowrap",
                color:
                  status.durability.state === "Healthy"
                    ? "var(--emerald-text)"
                    : status.durability.state === "AtRisk"
                      ? "var(--rose-text)"
                      : "var(--amber-text)",
              }}
            >
              {status.durability.state === "Healthy"
                ? "Protected"
                : status.durability.state === "AtRisk"
                  ? "At risk"
                  : "Single copy"}
            </span>
          </div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 12, gap: 8 }}>
            <span className="truncate" style={{ color: "var(--text-secondary)" }}>Uncommitted</span>
            <span className="mono shrink-0" style={{ color: "var(--text-primary)", whiteSpace: "nowrap" }}>
              {status.changes.length} file{status.changes.length === 1 ? "" : "s"}
            </span>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, minWidth: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
            <span
              title={
                status.lastVerifiedOk === true
                  ? "Integrity verified"
                  : status.lastVerifiedOk === false
                    ? "Integrity alert"
                    : "Verification pending"
              }
              style={{
                width: 8,
                height: 8,
                borderRadius: "50%",
                flexShrink: 0,
                background:
                  status.lastVerifiedOk === true
                    ? "var(--emerald-text)"
                    : status.lastVerifiedOk === false
                      ? "var(--rose-text)"
                      : "var(--amber-text)",
                boxShadow:
                  status.lastVerifiedOk === true
                    ? "0 0 6px rgba(16,185,129,0.5)"
                    : status.lastVerifiedOk === false
                      ? "0 0 6px rgba(244,63,94,0.5)"
                      : "0 0 6px rgba(245,158,11,0.5)",
              }}
            />
            <span
              className="mono truncate"
              style={{ fontSize: 12, color: "var(--text-secondary)" }}
              title={`${status.objectCount} objects · ${status.chunkCount} chunks`}
            >
              {status.objectCount} obj · {status.chunkCount} chk
            </span>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={verifying}
            onClick={onRunVerify}
          >
            {verifying ? "…" : "Audit"}
          </button>
        </div>
      </div>
      <div
        role="separator"
        aria-orientation="vertical"
        title="Drag to resize sidebar"
        onMouseDown={(e) => {
          e.preventDefault();
          window.getSelection()?.removeAllRanges();
          setDragging(true);
        }}
        style={{
          position: "absolute",
          top: 0,
          right: -3,
          width: 6,
          height: "100%",
          cursor: "col-resize",
          zIndex: 10,
          background: dragging ? "rgba(99, 102, 241, 0.35)" : "transparent",
        }}
      />
    </aside>
  );
}
