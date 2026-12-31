import type { AgentStatusInfo, RepoStatus, SyncStatusEvent } from "../types/alpha";
import type { SidebarMode } from "./LeftRail";
import { Button } from "./ui";

interface Props {
  status: RepoStatus;
  syncStatus: SyncStatusEvent;
  sidebarMode?: SidebarMode;
  agents?: AgentStatusInfo[];
  agentsOpen?: boolean;
  onCycleSidebar?: () => void;
  onOpenSearch: () => void;
  onToggleAgents?: () => void;
}

export function TopBar({
  status,
  syncStatus,
  sidebarMode,
  agents = [],
  agentsOpen = false,
  onCycleSidebar,
  onOpenSearch,
  onToggleAgents,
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
      <div className="breadcrumb truncate" style={{ minWidth: 0, flex: "0 1 auto" }}>
        {onCycleSidebar && (
          <button
            type="button"
            className="btn btn-secondary btn-sm shrink-0"
            title={`Toggle Sidebar (⌘B) — current: ${sidebarMode ?? "full"}`}
            onClick={onCycleSidebar}
            style={{ padding: "0 10px", marginRight: 4 }}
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
      </div>

      {/* Global Search Bar */}
      <button
        type="button"
        onClick={onOpenSearch}
        title="Search files, code, commands, and settings (⌘P or ⌘K)"
        style={{
          flex: 1,
          maxWidth: 420,
          minWidth: 160,
          height: 30,
          margin: "0 12px",
          padding: "0 12px",
          borderRadius: "var(--radius-md)",
          border: "1px solid var(--border-hairline)",
          background: "var(--bg-input)",
          color: "var(--text-secondary)",
          display: "flex",
          alignItems: "center",
          gap: 8,
          cursor: "pointer",
          fontSize: 12.5,
        }}
      >
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" style={{ flexShrink: 0 }}>
          <circle cx="7" cy="7" r="4.5" />
          <path d="m10.4 10.4 3.4 3.4" />
        </svg>
        <span className="truncate" style={{ flex: 1, textAlign: "left" }}>
          Search files, code, commands, settings…
        </span>
        <span className="kbd" style={{ minWidth: "auto", fontSize: 11 }}>⌘P</span>
      </button>

      <div className="top-actions shrink-0">
        {onToggleAgents && (
          <Button
            size="sm"
            variant={agentsOpen ? "primary" : "secondary"}
            aria-pressed={agentsOpen}
            onClick={onToggleAgents}
            tooltip="Open Agents & Diff Review Panel"
          >
            Agents
            {agents.filter((a) => a.installed).length > 0 && (
              <span
                className="mono"
                style={{
                  marginLeft: 6,
                  fontSize: 11,
                  opacity: 0.85,
                }}
              >
                {agents.filter((a) => a.installed).length}
              </span>
            )}
          </Button>
        )}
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
            background: "var(--bg-elevated)",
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
      </div>
    </header>
  );
}
