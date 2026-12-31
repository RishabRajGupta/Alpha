import { useEffect, useState } from "react";
import { AlphaVersionLoopIcon } from "./AlphaLogo";
import type { BranchItem, RepoStatus, TabId } from "../types/alpha";

export type SidebarMode = "full" | "icons" | "hidden";

interface Props {
  status: RepoStatus;
  branches: BranchItem[];
  activeTab: TabId;
  mode: SidebarMode;
  width: number;
  logoVariant?: "dark" | "light";
  onChangeMode: (mode: SidebarMode) => void;
  onResizeWidth: (width: number) => void;
  onSelectTab: (tab: TabId) => void;
  onLock: () => void;
  onSwitchBranch: (name: string) => void;
  onCreateBranch: (name: string) => Promise<void>;
  onOpenSettings: () => void;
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
  if (id === "extensions") {
    return (
      <svg {...common}>
        <rect x="2.5" y="2.5" width="4.5" height="4.5" rx="1" />
        <rect x="9" y="2.5" width="4.5" height="4.5" rx="1" />
        <rect x="2.5" y="9" width="4.5" height="4.5" rx="1" />
        <path d="M9 11.2h4.5M11.2 9v4.5" />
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
  { id: "extensions", label: "Extensions", kbd: "⌘7" },
];

export function LeftRail({
  status,
  branches,
  activeTab,
  mode,
  width,
  logoVariant: _logoVariant = "dark",
  onChangeMode,
  onResizeWidth,
  onSelectTab,
  onLock,
  onSwitchBranch,
  onCreateBranch,
  onOpenSettings,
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
            title="Lock Vault (⌘L)"
            onClick={onLock}
            style={{ width: 40, padding: "6px 0", textAlign: "center", fontSize: 11 }}
          >
            ⌘L
          </button>
          <button
            type="button"
            className="lock-btn"
            title="Settings (⌘,)"
            onClick={onOpenSettings}
            style={{ width: 40, padding: "6px 0", textAlign: "center", fontSize: 14 }}
          >
            ⚙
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
      <div className="vault-card" style={{ padding: "8px 10px" }}>
        <div className="vault-card-head" style={{ alignItems: "center", gap: 8 }}>
          <div
            className="vault-title"
            title={`${status.repoName} — ${status.repoPath}`}
            style={{ display: "flex", alignItems: "center", gap: 9, fontSize: 15, fontWeight: 600, letterSpacing: "-0.02em", minWidth: 0, flex: 1 }}
          >
            <span className="shrink-0" style={{ display: "inline-flex", alignItems: "center" }}>
              <AlphaVersionLoopIcon size={28} />
            </span>
            <span className="truncate">{status.repoName || "Repository"}</span>
          </div>
          <button
            type="button"
            className="btn-ghost shrink-0"
            onClick={onLock}
            title="Lock Vault (⌘L)"
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 5,
              padding: "4px 8px",
              borderRadius: "var(--radius-sm)",
              fontSize: 12,
              cursor: "pointer",
            }}
          >
            <span>Lock</span>
            <span className="kbd" style={{ minWidth: "auto" }}>⌘L</span>
          </button>
        </div>
      </div>

      <div className="field" style={{ padding: "0 2px" }}>
        <span className="field-label">Branch</span>
        <div className="branch-box" style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <select
            className="branch-select mono"
            style={{ height: 32, lineHeight: "32px", padding: "0 10px", flex: 1, minWidth: 0 }}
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
            style={{ height: 32, width: 32, display: "grid", placeItems: "center", padding: 0 }}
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
              autoCorrect="off"
              autoCapitalize="off"
              autoComplete="off"
              spellCheck={false}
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
          padding: "10px 4px 2px",
          display: "flex",
          flexDirection: "column",
          gap: 8,
        }}
      >
        <div
          className="truncate"
          style={{ fontSize: 12, color: "var(--text-secondary)", padding: "0 4px" }}
          title={`${
            status.durability.state === "Healthy"
              ? "Protected"
              : status.durability.state === "AtRisk"
                ? "At risk"
                : "Single copy"
          } · ${status.changes.length} uncommitted`}
        >
          <span
            style={{
              fontWeight: 500,
              color:
                status.durability.state === "Healthy"
                  ? "var(--emerald-text)"
                  : status.durability.state === "AtRisk"
                    ? "var(--rose-text)"
                    : status.changes.length > 0
                      ? "var(--amber-text)"
                      : "var(--text-secondary)",
            }}
          >
            {status.durability.state === "Healthy"
              ? "Protected"
              : status.durability.state === "AtRisk"
                ? "At risk"
                : "Single copy"}
          </span>
          <span style={{ color: "var(--text-muted)" }}> · </span>
          <span>{status.changes.length} uncommitted</span>
        </div>

        <button
          type="button"
          className="nav-item"
          style={{ padding: "7px 8px", fontSize: 13 }}
          onClick={onOpenSettings}
          title="Settings (⌘,)"
        >
          <svg
            width="16"
            height="16"
            viewBox="0 0 16 16"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <circle cx="8" cy="8" r="2.2" />
            <path d="M8 1.8v1.4M8 12.8v1.4M3.6 3.6l1 1M11.4 11.4l1 1M1.8 8h1.4M12.8 8h1.4M3.6 12.4l1-1M11.4 4.6l1-1" />
          </svg>
          <span className="nav-label">Settings</span>
          <span className="kbd">⌘,</span>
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
          background: dragging ? "rgba(99, 102, 241, 0.35)" : "transparent",
        }}
      />
    </aside>
  );
}
