import type { RepoStatus, SyncStatusEvent, TabId } from "../types/alpha";
import type { SidebarMode } from "./LeftRail";

interface Props {
  status: RepoStatus;
  activeTab: TabId;
  syncStatus: SyncStatusEvent;
  sidebarMode?: SidebarMode;
  onCycleSidebar?: () => void;
  onAddReplica: () => void;
  onOpenPalette: () => void;
}

export function TopBar({
  status,
  activeTab,
  syncStatus,
  sidebarMode,
  onCycleSidebar,
  onAddReplica,
  onOpenPalette,
}: Props) {
  const isHealthy = status.durability.state === "Healthy";
  const isActive =
    syncStatus.state === "pulling" ||
    syncStatus.state === "pushing" ||
    syncStatus.state === "committing" ||
    syncStatus.state === "verifying";

  let dotColor = "#10b981";
  let syncLabel = syncStatus.lastSyncedAt ? "Synced · just now" : status.durability.label;
  if (syncStatus.state === "pulling") {
    dotColor = "#6366f1";
    syncLabel = `Pulling ${syncStatus.progressPct}%`;
  } else if (syncStatus.state === "pushing") {
    dotColor = "#6366f1";
    syncLabel = `Pushing ${syncStatus.progressPct}%`;
  } else if (syncStatus.state === "committing") {
    dotColor = "#6366f1";
    syncLabel = `Committing ${syncStatus.progressPct}%`;
  } else if (syncStatus.state === "verifying") {
    dotColor = "#6366f1";
    syncLabel = `Auditing ${syncStatus.progressPct}%`;
  } else if (syncStatus.state === "update_available") {
    dotColor = "#f59e0b";
    syncLabel = `${syncStatus.behindCount} update(s) available`;
  } else if (syncStatus.state === "offline") {
    dotColor = isHealthy ? "#10b981" : "#71717a";
    syncLabel = syncStatus.lastSyncedAt ? "Offline" : status.durability.label;
  }

  return (
    <header className="top-bar" data-tauri-drag-region>
      <div className="breadcrumb truncate" style={{ minWidth: 0, flex: 1 }}>
        {onCycleSidebar && (
          <button
            type="button"
            className="btn btn-secondary btn-sm shrink-0"
            title={`Toggle Sidebar (⌘B) — current: ${sidebarMode ?? "full"}`}
            onClick={onCycleSidebar}
            style={{ padding: "3px 7px", marginRight: 4 }}
          >
            ☰
          </button>
        )}
        <span className="truncate" style={{ fontWeight: 600 }}>
          {status.repoName}
        </span>
        <span className="breadcrumb-muted">/</span>
        <span className="mono truncate" style={{ color: "var(--text-secondary)" }}>
          {status.activeBranch}
        </span>
        <span className="mono shrink-0" style={{ fontSize: 11, color: "var(--text-muted)" }}>
          @{status.headShort}
        </span>
        <span
          className="pill pill-emerald shrink-0"
          style={{ fontSize: 10, padding: "1px 7px", marginLeft: 4 }}
          title={`Your RBAC role: ${status.myRole}`}
        >
          {status.myRole}
        </span>
      </div>

      <div className="top-actions shrink-0">
        <div
          className="shrink-0"
          title={syncStatus.error ?? syncLabel}
          style={{
            position: "relative",
            overflow: "hidden",
            display: "inline-flex",
            alignItems: "center",
            gap: 6,
            fontSize: 11,
            color: "var(--text-secondary)",
            whiteSpace: "nowrap",
            padding: "3px 9px",
            borderRadius: 999,
            border: "1px solid var(--border-hairline)",
            background: "rgba(255,255,255,0.02)",
          }}
        >
          {isActive && (
            <span
              style={{
                position: "absolute",
                left: 0,
                bottom: 0,
                height: 2,
                width: `${syncStatus.progressPct}%`,
                background: "var(--accent)",
                transition: "width 180ms ease-out",
              }}
            />
          )}
          <span
            style={{
              width: 6,
              height: 6,
              borderRadius: "50%",
              background: dotColor,
              flexShrink: 0,
              animation: isActive ? "livePulse 1.4s ease-in-out infinite" : undefined,
            }}
          />
          <span className="mono">{syncLabel}</span>
        </div>
        {activeTab === "replicas" && !isHealthy && (
          <button
            type="button"
            className="btn btn-secondary shrink-0"
            onClick={onAddReplica}
            style={{ padding: "4px 10px", whiteSpace: "nowrap" }}
          >
            Add Replica
          </button>
        )}
        <button
          type="button"
          className="btn btn-secondary shrink-0"
          onClick={onOpenPalette}
          style={{ padding: "4px 10px", whiteSpace: "nowrap", display: "inline-flex", alignItems: "center", gap: 8 }}
        >
          <span>Commands</span>
          <span className="kbd" style={{ minWidth: "auto" }}>⌘K</span>
        </button>
      </div>
    </header>
  );
}
