import { useCallback, useEffect, useState } from "react";
import { alphaApi } from "../api/tauri";
import type {
  AgentStatusInfo,
  RepoStatus,
  TerminalSessionInfo,
  WorkingDiff,
} from "../types/alpha";
import { Button, EmptyState, Input, Tabs } from "./ui";

export type AgentsDrawerTab = "agents" | "review";

interface Props {
  open: boolean;
  tab: AgentsDrawerTab;
  status: RepoStatus;
  agents: AgentStatusInfo[];
  terminalMode?: "system" | "builtin";
  busy: boolean;
  onChangeTab: (tab: AgentsDrawerTab) => void;
  onClose: () => void;
  onRescanAgents: () => Promise<void>;
  onLaunchAgent: (agent: AgentStatusInfo) => void;
  onOpenSystemTerminal?: () => void;
  onToggleTerminal: () => void;
  onOpenAgentSettings: () => void;
  onOpenFile: (path: string) => void;
  onCommitSnapshot: (message: string) => Promise<void>;
  onError: (title: string, err: unknown) => void;
}

export function AgentsDrawer({
  open,
  tab,
  status,
  agents,
  terminalMode = "system",
  busy,
  onChangeTab,
  onClose,
  onRescanAgents,
  onLaunchAgent,
  onOpenSystemTerminal,
  onToggleTerminal,
  onOpenAgentSettings,
  onOpenFile,
  onCommitSnapshot,
  onError,
}: Props) {
  const [rescanning, setRescanning] = useState(false);
  const [sessions, setSessions] = useState<TerminalSessionInfo[]>([]);
  const [workingDiff, setWorkingDiff] = useState<WorkingDiff | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [collapsedFiles, setCollapsedFiles] = useState<Record<string, boolean>>({});
  const [commitMessage, setCommitMessage] = useState("");
  const [committing, setCommitting] = useState(false);

  const loadRunningSessions = useCallback(async () => {
    try {
      const list = await alphaApi.terminalListRunning();
      setSessions(list);
    } catch {
      setSessions([]);
    }
  }, []);

  const loadWorkingDiff = useCallback(async () => {
    setDiffLoading(true);
    try {
      const diff = await alphaApi.repoWorkingDiff();
      setWorkingDiff(diff);
    } catch (err) {
      onError("Failed to load working diff", err);
    } finally {
      setDiffLoading(false);
    }
  }, [onError]);

  useEffect(() => {
    if (!open) return;
    void loadRunningSessions();
    void loadWorkingDiff();
  }, [open, status.repoPath, status.headHash, status.changes.length, loadRunningSessions, loadWorkingDiff]);

  useEffect(() => {
    if (!open) return;
    const onFsChanged = () => {
      void loadWorkingDiff();
      void loadRunningSessions();
    };
    window.addEventListener("alpha://repo-fs-changed", onFsChanged);
    return () => window.removeEventListener("alpha://repo-fs-changed", onFsChanged);
  }, [open, loadWorkingDiff, loadRunningSessions]);

  if (!open) return null;

  const detectedCount = agents.filter((a) => a.installed).length;
  const changedCount = workingDiff?.files.length ?? status.changes.length;

  const toggleFile = (path: string) => {
    setCollapsedFiles((prev) => ({ ...prev, [path]: !prev[path] }));
  };

  const handleCommit = async () => {
    const trimmed = commitMessage.trim();
    if (!trimmed || changedCount === 0 || !status.canCommitActiveBranch) return;
    setCommitting(true);
    try {
      await onCommitSnapshot(trimmed);
      setCommitMessage("");
      await loadWorkingDiff();
    } finally {
      setCommitting(false);
    }
  };

  return (
    <aside className="agents-drawer" role="complementary" aria-label="Coding Agents & Review">
      <div className="pane-header">
        <div className="truncate" style={{ minWidth: 0 }}>
          <h2 className="card-title">Agents</h2>
          <p className="card-subtitle truncate">
            {detectedCount > 0
              ? `${detectedCount} detected on system`
              : "Auto-scans PATH & user bin"}
          </p>
        </div>
        <div style={{ display: "flex", gap: 6 }} className="shrink-0">
          <Button
            size="sm"
            variant="secondary"
            disabled={rescanning}
            onClick={() => {
              setRescanning(true);
              void onRescanAgents().finally(() => setRescanning(false));
              void loadRunningSessions();
              if (tab === "review") void loadWorkingDiff();
            }}
            tooltip="Rescan system PATH & custom agents"
          >
            {rescanning ? "Scanning…" : "Rescan"}
          </Button>
          <Button
            size="sm"
            variant="secondary"
            onClick={onClose}
            tooltip="Close Agents Panel (Esc)"
            aria-label="Close Agents Panel"
          >
            ✕
          </Button>
        </div>
      </div>

      <div
        style={{
          padding: "8px 16px",
          borderBottom: "1px solid var(--border-hairline)",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
        }}
      >
        <Tabs
          value={tab}
          onChange={onChangeTab}
          aria-label="Agents drawer sections"
          options={[
            {
              id: "agents",
              label: detectedCount > 0 ? `Agents (${agents.length})` : "Agents",
            },
            {
              id: "review",
              label: changedCount > 0 ? `Review (${changedCount})` : "Review",
            },
          ]}
        />
        <div style={{ display: "flex", alignItems: "center", gap: 4 }} className="shrink-0">
          {onOpenSystemTerminal && (
            <Button
              size="sm"
              variant="ghost"
              onClick={onOpenSystemTerminal}
              tooltip="Open macOS/System Default Terminal in repository root"
            >
              System ↗
            </Button>
          )}
          <Button
            size="sm"
            variant="ghost"
            onClick={onToggleTerminal}
            tooltip={
              terminalMode === "system"
                ? "Toggle Built-in In-App Terminal"
                : "Toggle Terminal (⌃`)"
            }
          >
            In-App
          </Button>
        </div>
      </div>

      <div className="pane-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        {tab === "agents" ? (
          <>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                }}
              >
                <span className="nav-section" style={{ padding: 0 }}>
                  Detected Agents
                </span>
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={onOpenAgentSettings}
                  style={{ fontSize: 12, padding: "2px 6px", color: "var(--accent-soft)" }}
                >
                  + Custom
                </button>
              </div>

              {agents.length === 0 ? (
                <EmptyState
                  title="No coding agents found"
                  description="Alpha checks your system PATH and user bin folders automatically without adding preset launchers."
                  action={
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap", justifyContent: "center" }}>
                      {onOpenSystemTerminal && terminalMode === "system" ? (
                        <Button size="sm" variant="primary" onClick={onOpenSystemTerminal}>
                          Open System Terminal ⌃`
                        </Button>
                      ) : (
                        <Button size="sm" variant="primary" onClick={onToggleTerminal}>
                          Open Terminal ⌃`
                        </Button>
                      )}
                      <Button size="sm" variant="secondary" onClick={onOpenAgentSettings}>
                        Add Custom Agent
                      </Button>
                    </div>
                  }
                />
              ) : (
                <div className="list-stack">
                  {agents.map((ag) => (
                    <div
                      key={ag.id}
                      className="list-row"
                      style={{
                        alignItems: "center",
                        gap: 10,
                        padding: "10px 12px",
                      }}
                    >
                      <div style={{ minWidth: 0, flex: 1, display: "flex", flexDirection: "column", gap: 3 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <span style={{ fontWeight: 600, fontSize: 13, color: "var(--text-primary)" }}>
                            {ag.name}
                          </span>
                          <span className={`pill ${ag.installed ? "pill-emerald" : "pill-amber"}`}>
                            {ag.installed ? "Ready" : "Missing"}
                          </span>
                        </div>
                        <span
                          className="mono truncate"
                          style={{ fontSize: 11.5, color: "var(--text-muted)" }}
                          title={ag.resolvedPath ?? ag.command}
                        >
                          {ag.resolvedPath ?? ag.command}
                        </span>
                      </div>
                      <Button
                        size="sm"
                        variant={ag.installed ? "primary" : "secondary"}
                        onClick={() => onLaunchAgent(ag)}
                      >
                        {ag.installed ? "Launch" : "Details"}
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <span className="nav-section" style={{ padding: 0 }}>
                Running Terminal Sessions
              </span>
              {sessions.length === 0 ? (
                <div
                  className="list-row"
                  style={{
                    fontSize: 12.5,
                    color: "var(--text-muted)",
                    justifyContent: "space-between",
                  }}
                >
                  <span>No active terminal sessions</span>
                  <Button size="sm" variant="secondary" onClick={onToggleTerminal}>
                    New Shell
                  </Button>
                </div>
              ) : (
                <div className="list-stack">
                  {sessions.map((s) => (
                    <div key={s.id} className="list-row" style={{ gap: 8 }}>
                      <div style={{ minWidth: 0, flex: 1, display: "flex", alignItems: "center", gap: 8 }}>
                        <span
                          style={{
                            width: 7,
                            height: 7,
                            borderRadius: "50%",
                            background: s.running ? "#10b981" : "#71717a",
                            flexShrink: 0,
                          }}
                        />
                        <span className="truncate" style={{ fontSize: 12.5, fontWeight: 500 }}>
                          {s.title}
                        </span>
                      </div>
                      <Button size="sm" variant="secondary" onClick={onToggleTerminal}>
                        Focus
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        ) : (
          <>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12.5 }}>
                <span style={{ fontWeight: 600, color: "var(--text-primary)" }}>
                  {changedCount} {changedCount === 1 ? "file" : "files"}
                </span>
                {workingDiff && (
                  <span className="mono" style={{ fontSize: 12 }}>
                    <span style={{ color: "var(--emerald-text)" }}>
                      +{workingDiff.totalAdditions}
                    </span>{" "}
                    <span style={{ color: "var(--rose-text)" }}>
                      -{workingDiff.totalDeletions}
                    </span>
                  </span>
                )}
              </div>
              <Button
                size="sm"
                variant="secondary"
                disabled={diffLoading}
                onClick={() => void loadWorkingDiff()}
              >
                {diffLoading ? "Loading…" : "Refresh Diff"}
              </Button>
            </div>

            {!workingDiff || workingDiff.files.length === 0 ? (
              <EmptyState
                title="Working tree clean"
                description="Edits made by coding agents or in the editor appear here with line-by-line diffs for review."
              />
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {workingDiff.files.map((file, idx) => {
                  const defaultCollapsed = workingDiff.files.length > 8 && idx >= 3;
                  const collapsed = collapsedFiles[file.path] ?? defaultCollapsed;
                  const badgeCode =
                    file.status === "added" ? "A" : file.status === "deleted" ? "D" : "M";
                  const badgeClass =
                    file.status === "added"
                      ? "pill-emerald"
                      : file.status === "deleted"
                        ? "pill-rose"
                        : "pill-indigo";

                  return (
                    <div
                      key={file.path}
                      style={{
                        borderRadius: "var(--radius-md)",
                        border: "1px solid var(--border-hairline)",
                        background: "var(--bg-surface)",
                        overflow: "hidden",
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 8,
                          padding: "8px 10px",
                          background: "var(--bg-elevated)",
                          borderBottom: collapsed ? undefined : "1px solid var(--border-hairline)",
                        }}
                      >
                        <button
                          type="button"
                          onClick={() => toggleFile(file.path)}
                          style={{
                            flex: 1,
                            minWidth: 0,
                            display: "flex",
                            alignItems: "center",
                            gap: 8,
                            background: "transparent",
                            border: "none",
                            padding: 0,
                            textAlign: "left",
                            color: "inherit",
                            cursor: "pointer",
                          }}
                        >
                          <span style={{ fontSize: 11, color: "var(--text-muted)", width: 12 }}>
                            {collapsed ? "▸" : "▾"}
                          </span>
                          <span className={`pill ${badgeClass}`} style={{ padding: "1px 6px", fontSize: 10.5 }}>
                            {badgeCode}
                          </span>
                          <span
                            className="mono truncate"
                            style={{ fontSize: 12, color: "var(--text-primary)", flex: 1 }}
                            title={file.path}
                          >
                            {file.path}
                          </span>
                          <span className="mono shrink-0" style={{ fontSize: 11 }}>
                            <span style={{ color: "var(--emerald-text)" }}>+{file.additions}</span>{" "}
                            <span style={{ color: "var(--rose-text)" }}>-{file.deletions}</span>
                          </span>
                        </button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => onOpenFile(file.path)}
                          tooltip="Open file in Code editor"
                        >
                          Open
                        </Button>
                      </div>

                      {!collapsed && (
                        <div
                          className="mono"
                          style={{
                            maxHeight: 260,
                            overflow: "auto",
                            fontSize: 11.5,
                            lineHeight: 1.5,
                          }}
                        >
                          {file.lines.length === 0 ? (
                            <div style={{ padding: "8px 12px", color: "var(--text-muted)" }}>
                              Diff too large or binary file — open file to inspect.
                            </div>
                          ) : (
                            file.lines.slice(0, 220).map((line, lIdx) => {
                              const prefix =
                                line.kind === "add" ? "+" : line.kind === "del" ? "-" : " ";
                              const bg =
                                line.kind === "add"
                                  ? "rgba(16, 185, 129, 0.12)"
                                  : line.kind === "del"
                                    ? "rgba(244, 63, 94, 0.12)"
                                    : "transparent";
                              const color =
                                line.kind === "add"
                                  ? "var(--emerald-text)"
                                  : line.kind === "del"
                                    ? "var(--rose-text)"
                                    : "var(--text-secondary)";
                              return (
                                <div
                                  key={`${lIdx}-${line.oldLine ?? ""}-${line.newLine ?? ""}`}
                                  style={{
                                    display: "flex",
                                    gap: 8,
                                    padding: "0 10px",
                                    background: bg,
                                    color,
                                    whiteSpace: "pre",
                                  }}
                                >
                                  <span
                                    style={{
                                      width: 28,
                                      textAlign: "right",
                                      color: "var(--text-dim)",
                                      userSelect: "none",
                                      flexShrink: 0,
                                    }}
                                  >
                                    {line.newLine ?? line.oldLine ?? ""}
                                  </span>
                                  <span style={{ userSelect: "none", width: 10, flexShrink: 0 }}>
                                    {prefix}
                                  </span>
                                  <span>{line.text}</span>
                                </div>
                              );
                            })
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </>
        )}
      </div>

      {tab === "review" && changedCount > 0 && (
        <div
          style={{
            padding: "12px 16px",
            borderTop: "1px solid var(--border-hairline)",
            background: "var(--bg-elevated)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          {!status.canCommitActiveBranch && status.commitBlockReason && (
            <div style={{ fontSize: 11.5, color: "var(--amber-text)" }}>
              {status.commitBlockReason}
            </div>
          )}
          <div style={{ display: "flex", gap: 8 }}>
            <Input
              value={commitMessage}
              onChange={(e) => setCommitMessage(e.target.value)}
              placeholder={`Commit ${changedCount} file(s) on ${status.activeBranch}…`}
              autoCorrect="off"
              autoCapitalize="off"
              autoComplete="off"
              spellCheck={false}
              onKeyDown={(e) => {
                if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
                  e.preventDefault();
                  void handleCommit();
                }
              }}
            />
            <Button
              size="sm"
              variant="primary"
              disabled={
                busy ||
                committing ||
                !commitMessage.trim() ||
                !status.canCommitActiveBranch
              }
              onClick={() => void handleCommit()}
            >
              {committing ? "Committing…" : "Commit"}
            </Button>
          </div>
        </div>
      )}
    </aside>
  );
}
