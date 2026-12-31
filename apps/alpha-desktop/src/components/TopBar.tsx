import type { AgentStatusInfo, RepoStatus, SyncStatusEvent } from "../types/alpha";
import type { SidebarMode } from "./LeftRail";
import { Button, Menu } from "./ui";

interface Props {
  status: RepoStatus;
  syncStatus: SyncStatusEvent;
  sidebarMode?: SidebarMode;
  agents?: AgentStatusInfo[];
  onCycleSidebar?: () => void;
  onOpenSearch: () => void;
  onLaunchAgent?: (agent: AgentStatusInfo) => void;
  onToggleTerminal?: () => void;
  onReviewDiff?: () => void;
  onOpenAgentSettings?: () => void;
}

export function TopBar({
  status,
  syncStatus,
  sidebarMode,
  agents = [],
  onCycleSidebar,
  onOpenSearch,
  onLaunchAgent,
  onToggleTerminal,
  onReviewDiff,
  onOpenAgentSettings,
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
        {onLaunchAgent && (
          <Menu
            trigger={({ toggle }) => (
              <Button size="sm" variant="secondary" onClick={toggle} tooltip="Coding Agents & Terminal">
                Agents ▾
              </Button>
            )}
            items={[
              ...(agents.length > 0
                ? agents
                : [
                    {
                      id: "claude",
                      name: "Claude Code",
                      command: "claude",
                      args: [],
                      installed: false,
                      resolvedPath: null,
                      installHint: "Install Claude Code CLI and sign in.",
                      builtin: true,
                    },
                    {
                      id: "agy",
                      name: "Antigravity CLI",
                      command: "agy",
                      args: [],
                      installed: false,
                      resolvedPath: null,
                      installHint: "Install Antigravity CLI and sign in.",
                      builtin: true,
                    },
                  ]
              ).map((ag) => ({
                id: `agent-${ag.id}`,
                label: ag.name,
                hint: ag.installed ? "Ready" : "Install…",
                onSelect: () => onLaunchAgent(ag),
              })),
              ...(onToggleTerminal
                ? [
                    {
                      id: "term-toggle",
                      label: "Toggle Terminal",
                      hint: "⌃`",
                      onSelect: onToggleTerminal,
                    },
                  ]
                : []),
              ...(onReviewDiff
                ? [
                    {
                      id: "agent-diff",
                      label: "Review Changes (Diff)",
                      hint: status.changes.length > 0 ? `${status.changes.length}` : undefined,
                      onSelect: onReviewDiff,
                    },
                  ]
                : []),
              ...(onOpenAgentSettings
                ? [
                    {
                      id: "agent-settings",
                      label: "Configure Custom Agents…",
                      onSelect: onOpenAgentSettings,
                    },
                  ]
                : []),
            ]}
          />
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
