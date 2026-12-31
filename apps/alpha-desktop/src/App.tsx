import { listen } from "@tauri-apps/api/event";
import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { alphaApi, normalizeError } from "./api/tauri";
import { CommandPalette, type PaletteAction } from "./components/CommandPalette";
import {
  COMMAND_DEFS,
  eventToCombo,
  formatComboDisplay,
  getEffectiveKey,
  loadKeybindingOverrides,
  normalizeCombo,
  saveKeybindingOverrides,
} from "./commands/commandRegistry";
import { AlphaLogo } from "./components/AlphaLogo";
const DependenciesView = lazy(() => import("./components/DependenciesView").then((m) => ({ default: m.DependenciesView })));
const ExtensionsView = lazy(() => import("./components/extensions/ExtensionsView").then((m) => ({ default: m.ExtensionsView })));
const GovernanceAuditView = lazy(() => import("./components/GovernanceAuditView").then((m) => ({ default: m.GovernanceAuditView })));
const InboxGrantsView = lazy(() => import("./components/InboxGrantsView").then((m) => ({ default: m.InboxGrantsView })));
import { LeftRail, type SidebarMode } from "./components/LeftRail";
const ReplicasSyncView = lazy(() => import("./components/ReplicasSyncView").then((m) => ({ default: m.ReplicasSyncView })));
const SettingsPage = lazy(() => import("./components/SettingsPage").then((m) => ({ default: m.SettingsPage })));
import { ToastStack } from "./components/ToastStack";
import { TopBar } from "./components/TopBar";
import { UnlockScreen } from "./components/UnlockScreen";
const WorkspaceView = lazy(() => import("./components/WorkspaceView").then((m) => ({ default: m.WorkspaceView })));
const AgentsDrawer = lazy(() => import("./components/AgentsDrawer").then((m) => ({ default: m.AgentsDrawer })));
import type { AgentsDrawerTab } from "./components/AgentsDrawer";
const TerminalPanel = lazy(() => import("./components/TerminalPanel").then((m) => ({ default: m.TerminalPanel })));
import type { TerminalLaunchRequest } from "./components/TerminalPanel";
import { Button, Modal } from "./components/ui";
import {
  applySettingsToDocument,
  loadSettings,
  resolveTheme,
  saveSettings,
  type AlphaSettings,
  type SettingsSection,
} from "./settings/useSettings";
import type {
  ActiveContributions,
  AgentStatusInfo,
  AuditReport,
  BranchItem,
  CrItem,
  GrantItem,
  IdentityShow,
  IdentityStatus,
  P2pTicketInfo,
  PolicyInfo,
  ProjectIndexItem,
  RepoStatus,
  SnapshotItem,
  StorageNodeItem,
  SyncResult,
  SyncStatusEvent,
  TabId,
  TerminalSessionInfo,
  ToastMessage,
} from "./types/alpha";

const RECENT_KEY = "alpha_desktop_recent_paths";

function loadRecentPaths(): string[] {
  try {
    const raw = localStorage.getItem(RECENT_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function saveRecentPath(path: string): string[] {
  const next = [path, ...loadRecentPaths().filter((p) => p !== path)].slice(0, 5);
  try {
    localStorage.setItem(RECENT_KEY, JSON.stringify(next));
  } catch {
    // ignore storage errors
  }
  return next;
}

function removeRecentPath(path: string): string[] {
  const next = loadRecentPaths().filter((p) => p !== path);
  try {
    localStorage.setItem(RECENT_KEY, JSON.stringify(next));
  } catch {
    // ignore storage errors
  }
  return next;
}

export function App() {
  const [recentPaths, setRecentPaths] = useState<string[]>(loadRecentPaths);
  const [status, setStatus] = useState<RepoStatus | null>(null);
  const [terminalOpen, setTerminalOpen] = useState(false);
  const [pendingTerminalLaunch, setPendingTerminalLaunch] =
    useState<TerminalLaunchRequest | null>(null);
  const [lockConfirmSessions, setLockConfirmSessions] = useState<TerminalSessionInfo[] | null>(null);
  const [agents, setAgents] = useState<AgentStatusInfo[]>([]);
  const [agentsDrawerOpen, setAgentsDrawerOpen] = useState(false);
  const [agentsDrawerTab, setAgentsDrawerTab] = useState<AgentsDrawerTab>("agents");
  const [agentModalTarget, setAgentModalTarget] = useState<AgentStatusInfo | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>("workspace");
  const [sidebarMode, setSidebarMode] = useState<SidebarMode>(() => {
    try {
      const raw = localStorage.getItem("alpha.sidebarMode");
      if (raw === "full" || raw === "icons" || raw === "hidden") return raw;
    } catch {
      // ignore
    }
    return "full";
  });
  const [sidebarWidth, setSidebarWidth] = useState<number>(() => {
    try {
      const n = Number(localStorage.getItem("alpha.sidebarWidth"));
      if (Number.isFinite(n) && n >= 190 && n <= 380) return n;
    } catch {
      // ignore
    }
    return 242;
  });

  useEffect(() => {
    try {
      localStorage.setItem("alpha.sidebarMode", sidebarMode);
    } catch {
      // ignore
    }
  }, [sidebarMode]);

  useEffect(() => {
    try {
      localStorage.setItem("alpha.sidebarWidth", String(sidebarWidth));
    } catch {
      // ignore
    }
  }, [sidebarWidth]);

  // Auto-collapse sidebar to compact icons on smaller windows (>= 1024x640).
  useEffect(() => {
    const onResize = () => {
      if (window.innerWidth < 1120) {
        setSidebarMode((prev) => (prev === "full" ? "icons" : prev));
      }
    };
    onResize();
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  const cycleSidebarMode = useCallback(() => {
    setSidebarMode((prev) =>
      prev === "full" ? "icons" : prev === "icons" ? "hidden" : "full"
    );
  }, []);
  const [branches, setBranches] = useState<BranchItem[]>([]);
  const [snapshots, setSnapshots] = useState<SnapshotItem[]>([]);
  const [nodes, setNodes] = useState<StorageNodeItem[]>([]);
  const [lastSync, setLastSync] = useState<SyncResult | null>(null);
  const [inboxPubkey, setInboxPubkey] = useState("");
  const [grants, setGrants] = useState<GrantItem[]>([]);
  const [crs, setCrs] = useState<CrItem[]>([]);
  const [audit, setAudit] = useState<AuditReport | null>(null);
  const [policy, setPolicy] = useState<PolicyInfo | null>(null);
  const [p2pTicket, setP2pTicket] = useState<P2pTicketInfo | null>(null);
  const [identity, setIdentity] = useState<IdentityStatus>({ hasIdentity: false, nodeId: null });
  const [identityShow, setIdentityShow] = useState<IdentityShow>({ nodeId: null, exists: false });
  const [projects, setProjects] = useState<ProjectIndexItem[]>([]);
  const [syncStatus, setSyncStatus] = useState<SyncStatusEvent>({
    state: "offline",
    phase: "offline",
    progressPct: 0,
    lastSyncedAt: null,
    behindCount: 0,
    updated: false,
  });
  const isUnlockedRef = useRef(false);
  isUnlockedRef.current = status !== null;

  const [busy, setBusy] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteInitialQuery, setPaletteInitialQuery] = useState("");
  const [paletteFiles, setPaletteFiles] = useState<string[]>([]);
  const [contributions, setContributions] = useState<ActiveContributions | null>(null);
  const [extGithubOpen, setExtGithubOpen] = useState(false);
  const [activeExtThemeKey, setActiveExtThemeKey] = useState<string | null>(() => {
    try {
      return localStorage.getItem("alpha.activeExtensionTheme.v1");
    } catch {
      return null;
    }
  });

  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsSection, setSettingsSection] = useState<SettingsSection>("general");
  const [settings, setSettings] = useState<AlphaSettings>(() => loadSettings());
  const [keybindings, setKeybindings] = useState<Record<string, string>>(() => loadKeybindingOverrides());

  const handleSetActiveExtThemeKey = useCallback((key: string | null) => {
    setActiveExtThemeKey(key);
    try {
      if (key) localStorage.setItem("alpha.activeExtensionTheme.v1", key);
      else localStorage.removeItem("alpha.activeExtensionTheme.v1");
    } catch {
      // ignore storage errors
    }
  }, []);

  const refreshContributions = useCallback(async () => {
    if (!status) {
      setContributions(null);
      return;
    }
    try {
      const builtinKeys = COMMAND_DEFS.flatMap((d) =>
        [getEffectiveKey(d, keybindings), d.altKey].filter((k): k is string => Boolean(k))
      );
      const next = await alphaApi.getActiveContributions(builtinKeys);
      setContributions(next);
      if (
        activeExtThemeKey &&
        !next.themes.some((t) => `${t.extensionId}:${t.theme.id}` === activeExtThemeKey)
      ) {
        handleSetActiveExtThemeKey(null);
      }
    } catch {
      // ignore if vault locked
    }
  }, [activeExtThemeKey, handleSetActiveExtThemeKey, keybindings, status]);

  useEffect(() => {
    void refreshContributions();
  }, [refreshContributions]);

  const resolvedExtTheme = useMemo(() => {
    if (!activeExtThemeKey || !contributions) return null;
    return (
      contributions.themes.find(
        (t) => `${t.extensionId}:${t.theme.id}` === activeExtThemeKey
      )?.theme ?? null
    );
  }, [activeExtThemeKey, contributions]);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [commitCelebration, setCommitCelebration] = useState<{
    shortId: string;
    message: string;
    branch: string;
  } | null>(null);
  const [unlockCelebration, setUnlockCelebration] = useState<{
    repoName: string;
    branch: string;
  } | null>(null);
  const [splashState, setSplashState] = useState<"visible" | "fading" | "done">("visible");

  useEffect(() => {
    const t1 = window.setTimeout(() => setSplashState("fading"), 900);
    const t2 = window.setTimeout(() => setSplashState("done"), 1240);
    return () => {
      window.clearTimeout(t1);
      window.clearTimeout(t2);
    };
  }, []);

  // Inactive OS window focus dimming
  useEffect(() => {
    const syncFocus = () => {
      document.documentElement.classList.toggle("window-inactive", !document.hasFocus());
    };
    const onBlur = () => document.documentElement.classList.add("window-inactive");
    const onFocus = () => document.documentElement.classList.remove("window-inactive");
    syncFocus();
    window.addEventListener("blur", onBlur);
    window.addEventListener("focus", onFocus);
    return () => {
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("focus", onFocus);
      document.documentElement.classList.remove("window-inactive");
    };
  }, []);

  const pushToast = useCallback(
    (toast: Omit<ToastMessage, "id">) => {
      const id = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
      setToasts((prev) => [...prev.slice(-3), { ...toast, id }]);
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4500);
    },
    []
  );

  const handleError = useCallback(
    (title: string, err: unknown) => {
      const e = normalizeError(err);
      pushToast({
        kind: "error",
        title,
        code: e.code,
        detail: e.message,
      });
    },
    [pushToast]
  );

  const copyText = useCallback(
    (text: string, label: string) => {
      void navigator.clipboard?.writeText(text);
      pushToast({ kind: "success", title: `Copied ${label}`, detail: text.slice(0, 32) });
    },
    [pushToast]
  );

  const refreshAll = useCallback(async () => {
    const [st, brs, logs, stNodes, pk, crList] = await Promise.all([
      alphaApi.repoStatus(),
      alphaApi.repoBranchList(),
      alphaApi.repoLog(50),
      alphaApi.storageList(),
      alphaApi.inboxPubkey(),
      alphaApi.crList(),
    ]);
    setStatus(st);
    setBranches(brs);
    setSnapshots(logs);
    setNodes(stNodes);
    setInboxPubkey(pk);
    setCrs(crList);
    try {
      setP2pTicket(await alphaApi.getP2pTicket());
    } catch {
      setP2pTicket(null);
    }
  }, []);

  const refreshStatus = useCallback(() => {
    void alphaApi.repoStatus().then(setStatus).catch(() => {});
  }, []);

  const refreshIdentity = useCallback(async () => {
    try {
      const [idStatus, idShow, projList] = await Promise.all([
        alphaApi.getIdentityStatus(),
        alphaApi.identityShow(),
        alphaApi.projectsList(),
      ]);
      setIdentity(idStatus);
      setIdentityShow(idShow);
      setProjects(projList);
    } catch {
      // ignore outside Tauri
    }
  }, []);

  useEffect(() => {
    void refreshIdentity();
  }, [refreshIdentity]);

  useEffect(() => {
    let unlistenSync: (() => void) | undefined;
    let unlistenUpdate: (() => void) | undefined;
    listen<SyncStatusEvent>("alpha://sync-status", (event) => {
      setSyncStatus(event.payload);
      if (event.payload.state === "synced" && event.payload.updated && isUnlockedRef.current) {
        void refreshAll().catch(() => {});
      }
    })
      .then((fn) => {
        unlistenSync = fn;
      })
      .catch(() => {});
    listen<SyncStatusEvent>("alpha://update-available", (event) => {
      setSyncStatus(event.payload);
    })
      .then((fn) => {
        unlistenUpdate = fn;
      })
      .catch(() => {});
    return () => {
      if (unlistenSync) unlistenSync();
      if (unlistenUpdate) unlistenUpdate();
    };
  }, [refreshAll]);

  const handleCreateIdentity = async (optionalKeyHex?: string) => {
    setBusy(true);
    try {
      const created = await alphaApi.createOrImportIdentity(optionalKeyHex);
      await refreshIdentity();
      if (status) {
        try {
          setP2pTicket(await alphaApi.getP2pTicket());
        } catch {
          // ignore
        }
      }
      pushToast({
        kind: "success",
        title: "P2P Node Identity Ready",
        detail: created.nodeId,
      });
    } catch (err) {
      handleError("Identity setup failed", err);
    } finally {
      setBusy(false);
    }
  };

  const unlockInFlightRef = useRef(false);
  const handleUnlock = async (path: string, passphrase: string) => {
    if (unlockInFlightRef.current) return;
    unlockInFlightRef.current = true;
    setBusy(true);
    try {
      const st = await alphaApi.repoUnlock(path, passphrase, settings.useTouchId);
      if (!st?.unlocked) {
        throw new Error("ALPHA-E-AUTH-002: Repository unlock failed verification");
      }
      setRecentPaths(saveRecentPath(st.repoPath));
      setStatus(st);
      await refreshAll();
      setUnlockCelebration({ repoName: st.repoName, branch: st.activeBranch });
      window.setTimeout(() => {
        setUnlockCelebration((cur) => (cur?.repoName === st.repoName ? null : cur));
      }, 1300);
    } catch (err) {
      handleError("Failed to unlock vault", err);
    } finally {
      unlockInFlightRef.current = false;
      setBusy(false);
    }
  };

  const handleInit = async (
    path: string,
    passphrase: string,
    rMin: number,
    acceptSingleCopy: boolean
  ) => {
    setBusy(true);
    try {
      const st = await alphaApi.repoInit(path, passphrase, rMin, acceptSingleCopy);
      setRecentPaths(saveRecentPath(st.repoPath));
      setStatus(st);
      await refreshAll();
      setUnlockCelebration({ repoName: st.repoName, branch: st.activeBranch });
      window.setTimeout(() => {
        setUnlockCelebration((cur) => (cur?.repoName === st.repoName ? null : cur));
      }, 1300);
    } catch (err) {
      handleError("Failed to initialize repository", err);
    } finally {
      setBusy(false);
    }
  };

  const handleJoin = async (ticket: string, targetDir: string, passphrase: string) => {
    setBusy(true);
    try {
      const st = await alphaApi.joinRepoByTicket(ticket, targetDir, passphrase);
      setRecentPaths(saveRecentPath(st.repoPath));
      setStatus(st);
      await refreshAll();
      setUnlockCelebration({ repoName: st.repoName, branch: st.activeBranch });
      window.setTimeout(() => {
        setUnlockCelebration((cur) => (cur?.repoName === st.repoName ? null : cur));
      }, 1300);
    } catch (err) {
      handleError("Failed to join shared repository", err);
    } finally {
      setBusy(false);
    }
  };

  const executeLockNow = useCallback(async () => {
    try {
      await alphaApi.terminalCloseAll().catch(() => {});
      await alphaApi.repoLock();
    } finally {
      setLockConfirmSessions(null);
      setTerminalOpen(false);
      setAgentsDrawerOpen(false);
      setStatus(null);
      setBranches([]);
      setSnapshots([]);
      setNodes([]);
      setGrants([]);
      setCrs([]);
      setAudit(null);
      setPolicy(null);
      setLastSync(null);
      setP2pTicket(null);
      setPaletteOpen(false);
      pushToast({ kind: "success", title: "Vault locked & memory zeroized" });
    }
  }, [pushToast]);

  const handleRemoveProjectFromWelcome = useCallback(
    async (targetPath: string, name: string, deleteVault: boolean) => {
      setBusy(true);
      try {
        const rep = await alphaApi.projectsRemove(targetPath, deleteVault);
        setRecentPaths(removeRecentPath(targetPath));
        await refreshIdentity();
        pushToast({
          kind: "success",
          title: `Removed ${name} from Alpha projects`,
          detail: rep.vaultDeleted ? "Deleted local .alpha vault data (source files kept)." : undefined,
        });
      } catch (err) {
        handleError("Failed to remove project", err);
      } finally {
        setBusy(false);
      }
    },
    [handleError, pushToast, refreshIdentity]
  );

  const handleLeaveAndRemoveRepo = useCallback(
    async (removeFromProject: boolean, deleteVault: boolean) => {
      const repoPath = status?.repoPath;
      const repoName = status?.repoName ?? "repository";
      setBusy(true);
      try {
        const rep = await alphaApi.repoLeaveAndRemove(removeFromProject, deleteVault);
        if (repoPath && removeFromProject) {
          setRecentPaths(removeRecentPath(repoPath));
        }
        setLockConfirmSessions(null);
        setTerminalOpen(false);
        setAgentsDrawerOpen(false);
        setSettingsOpen(false);
        setPaletteOpen(false);
        setStatus(null);
        setBranches([]);
        setSnapshots([]);
        setNodes([]);
        setGrants([]);
        setCrs([]);
        setAudit(null);
        setPolicy(null);
        setLastSync(null);
        setP2pTicket(null);
        await refreshIdentity();
        pushToast({
          kind: "success",
          title: `Left & removed ${repoName}`,
          detail:
            rep.note ??
            (rep.vaultDeleted
              ? "Deleted local .alpha vault data and project entry (source files kept)."
              : rep.removedFromPolicy
                ? "Removed yourself from policy and Alpha projects."
                : "Removed from Alpha projects."),
        });
      } catch (err) {
        handleError("Failed to remove repository", err);
      } finally {
        setBusy(false);
      }
    },
    [handleError, pushToast, refreshIdentity, status?.repoName, status?.repoPath]
  );

  const handleLock = useCallback(
    async (force = false) => {
      if (!force) {
        try {
          const sessions = await alphaApi.terminalListRunning();
          const running = sessions.filter((s) => s.running);
          if (running.length > 0) {
            setLockConfirmSessions(running);
            return;
          }
        } catch {
          // ignore if terminal manager unavailable
        }
      }
      await executeLockNow();
    },
    [executeLockNow]
  );

  const handleSettingsChange = useCallback((next: AlphaSettings) => {
    saveSettings(next);
    applySettingsToDocument(next);
    setSettings(next);
  }, []);

  useEffect(() => {
    applySettingsToDocument(settings);
    saveSettings(settings);
    if (settings.theme !== "system" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = () => applySettingsToDocument(settings);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, [settings]);

  const autoOpenedRef = useRef(false);
  useEffect(() => {
    if (autoOpenedRef.current) return;
    autoOpenedRef.current = true;
    // Never auto-open on launch while Touch ID / device auth confirmation is enabled:
    // fingerprint must only be requested when the user explicitly presses "Open Repository".
    if (!settings.openLastProject || settings.useTouchId || status || recentPaths.length === 0) return;
    const lastPath = recentPaths[0];
    if (!lastPath) return;
    void alphaApi
      .repoUnlock(lastPath, "", false)
      .then(async (st) => {
        setStatus(st);
        await refreshAll();
      })
      .catch(() => {
        // Ignore auto-open errors (e.g., passphrase-protected or moved repo)
      });
  }, [settings.openLastProject, settings.useTouchId, status, recentPaths, refreshAll]);

  // Idle auto-lock and window-blur/sleep lock
  useEffect(() => {
    if (!status) return;
    const mins = settings.autoLockMinutes;
    let idleTimer: number | undefined;
    const resetTimer = () => {
      if (idleTimer) window.clearTimeout(idleTimer);
      if (mins > 0) {
        idleTimer = window.setTimeout(() => {
          void handleLock();
        }, mins * 60_000);
      }
    };
    resetTimer();
    const events = ["mousedown", "keydown", "mousemove"] as const;
    for (const ev of events) window.addEventListener(ev, resetTimer, { passive: true });
    const onVis = () => {
      if (settings.lockOnWindowHide && document.hidden) {
        void handleLock();
      }
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      if (idleTimer) window.clearTimeout(idleTimer);
      for (const ev of events) window.removeEventListener(ev, resetTimer);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [status, settings.autoLockMinutes, settings.lockOnWindowHide, handleLock]);

  const handleRunVerify = useCallback(async () => {
    try {
      const rep = await alphaApi.repoVerify();
      await refreshAll();
      pushToast({
        kind: "success",
        title: "Cryptographic integrity verified",
        detail: `${rep.snapshotsVerified} snapshot(s), ${rep.reflogEntries} ref-log entries`,
      });
    } catch (err) {
      handleError("Integrity audit failed", err);
    }
  }, [handleError, pushToast, refreshAll]);

  const openSystemTerminal = useCallback(
    (command?: string, args?: string[]) => {
      void alphaApi.terminalOpenSystem(command, args).catch((err) => {
        handleError("Failed to open system terminal", err);
      });
    },
    [handleError]
  );

  const executeCommand = useCallback(
    (id: string) => {
      switch (id) {
        case "workbench.action.showCommands":
          setPaletteOpen((v) => !v);
          break;
        case "workbench.action.openSettings":
          setSettingsSection("general");
          setSettingsOpen(true);
          break;
        case "settings.general":
        case "settings.appearance":
        case "settings.editor":
        case "settings.files":
        case "settings.vcs":
        case "settings.identity":
        case "settings.security":
        case "settings.sync":
        case "settings.notifications":
        case "settings.shortcuts":
        case "settings.advanced":
          setSettingsSection(id.slice("settings.".length) as SettingsSection);
          setSettingsOpen(true);
          break;
        case "workbench.action.toggleSidebar":
          cycleSidebarMode();
          break;
        case "workbench.action.toggleTerminal":
          if (settings.terminalMode === "system" && !terminalOpen) {
            openSystemTerminal();
          } else {
            setTerminalOpen((v) => !v);
          }
          break;
        case "agents.openPanel":
          setAgentsDrawerTab("agents");
          setAgentsDrawerOpen((v) => !v);
          break;
        case "agents.reviewDiff":
          setAgentsDrawerTab("review");
          setAgentsDrawerOpen(true);
          break;
        case "nav.code":
          setActiveTab("workspace");
          break;
        case "nav.backups":
          setActiveTab("replicas");
          break;
        case "nav.share":
          setActiveTab("inbox");
          break;
        case "nav.team":
          setActiveTab("governance");
          break;
        case "nav.codemap":
          setActiveTab("dependencies");
          break;
        case "nav.extensions":
          setActiveTab("extensions");
          break;
        case "extensions.importGithub":
          setActiveTab("extensions");
          setExtGithubOpen(true);
          break;
        case "workbench.view.explorer":
        case "workbench.view.changes":
        case "workbench.action.findInFiles":
        case "workbench.action.quickOpen":
        case "editor.toggleLivePreview":
        case "runner.run":
        case "runner.toggleOutput":
          setActiveTab("workspace");
          window.dispatchEvent(new CustomEvent("alpha://command", { detail: { id } }));
          break;
        case "vcs.push":
          setActiveTab("replicas");
          void alphaApi
            .syncPush()
            .then((r) => {
              pushToast({ kind: "success", title: "Push complete", detail: r.summary });
              return refreshAll();
            })
            .catch((err) => handleError("Push failed", err));
          break;
        case "vcs.pull":
          setActiveTab("replicas");
          void alphaApi
            .syncPull()
            .then((r) => {
              pushToast({ kind: "success", title: "Pull complete", detail: r.summary });
              return refreshAll();
            })
            .catch((err) => handleError("Pull failed", err));
          break;
        case "vcs.refresh":
          void refreshAll();
          break;
        case "vcs.switchBranch":
          setPaletteOpen(true);
          break;
        case "vcs.newBranch":
          setActiveTab("workspace");
          setSidebarMode("full");
          break;
        case "vault.lock":
          void handleLock();
          break;
        case "vault.audit":
          void handleRunVerify();
          break;
        case "vault.identity":
          setSettingsSection("identity");
          setSettingsOpen(true);
          break;
        default:
          window.dispatchEvent(new CustomEvent("alpha://command", { detail: { id } }));
          break;
      }
    },
    [
      cycleSidebarMode,
      handleError,
      handleLock,
      handleRunVerify,
      openSystemTerminal,
      pushToast,
      refreshAll,
      settings.terminalMode,
      terminalOpen,
    ]
  );

  const rescanAgents = useCallback(async () => {
    try {
      const list = await alphaApi.agentsDetect(settings.customAgents);
      setAgents(list);
    } catch {
      // ignore detection errors
    }
  }, [settings.customAgents]);

  useEffect(() => {
    if (!status) return;
    let cancelled = false;
    void alphaApi
      .agentsDetect(settings.customAgents)
      .then((list) => {
        if (!cancelled) setAgents(list);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [status?.repoPath, settings.customAgents]);

  const launchDetectedAgent = useCallback(
    (ag: AgentStatusInfo) => {
      if (!ag.installed) {
        setAgentModalTarget(ag);
        return;
      }
      let disclosed: Record<string, boolean> = {};
      try {
        const raw = localStorage.getItem("alpha.agentDisclosed.v1");
        if (raw) disclosed = JSON.parse(raw) as Record<string, boolean>;
      } catch {
        disclosed = {};
      }
      if (!disclosed[ag.id]) {
        setAgentModalTarget(ag);
        return;
      }
      if (settings.terminalMode === "system") {
        openSystemTerminal(ag.resolvedPath ?? ag.command, ag.args);
        return;
      }
      setTerminalOpen(true);
      setPendingTerminalLaunch({
        title: ag.name,
        command: ag.command,
        args: ag.args,
        nonce: Date.now() + Math.random(),
      });
    },
    [openSystemTerminal, settings.terminalMode]
  );

  const confirmAndLaunchAgent = useCallback(
    (ag: AgentStatusInfo) => {
      try {
        const raw = localStorage.getItem("alpha.agentDisclosed.v1");
        const disclosed = raw ? (JSON.parse(raw) as Record<string, boolean>) : {};
        disclosed[ag.id] = true;
        localStorage.setItem("alpha.agentDisclosed.v1", JSON.stringify(disclosed));
      } catch {
        // ignore
      }
      setAgentModalTarget(null);
      if (settings.terminalMode === "system") {
        openSystemTerminal(ag.resolvedPath ?? ag.command, ag.args);
        return;
      }
      setTerminalOpen(true);
      setPendingTerminalLaunch({
        title: ag.name,
        command: ag.command,
        args: ag.args,
        nonce: Date.now() + Math.random(),
      });
    },
    [openSystemTerminal, settings.terminalMode]
  );

  // Open Command Palette with optional initial query (e.g., "" or ">")
  useEffect(() => {
    const onOpenPalette = (e: Event) => {
      const q = (e as CustomEvent<{ query?: string }>).detail?.query ?? "";
      setPaletteInitialQuery(q);
      setPaletteOpen(true);
    };
    window.addEventListener("alpha://open-palette", onOpenPalette);
    const onOpenTerminal = (e: Event) => {
      const detail = (e as CustomEvent<{ title?: string; command?: string; args?: string[] }>)
        .detail;
      if (settings.terminalMode === "system") {
        openSystemTerminal(detail?.command, detail?.args);
        return;
      }
      setTerminalOpen(true);
      if (detail?.command) {
        setPendingTerminalLaunch({
          title: detail.title,
          command: detail.command,
          args: detail.args,
          nonce: Date.now() + Math.random(),
        });
      }
    };
    window.addEventListener("alpha://open-terminal", onOpenTerminal);
    return () => {
      window.removeEventListener("alpha://open-palette", onOpenPalette);
      window.removeEventListener("alpha://open-terminal", onOpenTerminal);
    };
  }, [openSystemTerminal, settings.terminalMode]);

  // Listen for native macOS menu events (Close Tab ⌘W, Settings ⌘,)
  useEffect(() => {
    const unlistenPromise = listen<string>("alpha://menu-action", (event) => {
      if (event.payload === "close-tab") {
        executeCommand("workbench.action.closeActiveTab");
      } else if (event.payload === "open-settings") {
        executeCommand("workbench.action.openSettings");
      }
    });
    return () => {
      void unlistenPromise.then((fn) => fn());
    };
  }, [executeCommand]);

  // Global capture-phase Escape & Terminal toggle (⌃`)
  useEffect(() => {
    const onCaptureKey = (e: KeyboardEvent) => {
      if (status && e.ctrlKey && !e.metaKey && !e.altKey && (e.key === "`" || e.code === "Backquote")) {
        e.preventDefault();
        e.stopPropagation();
        if (settings.terminalMode === "system" && !terminalOpen) {
          openSystemTerminal();
        } else {
          setTerminalOpen((v) => !v);
        }
        return;
      }
      if (e.key !== "Escape") return;
      if (settingsOpen) {
        e.preventDefault();
        e.stopPropagation();
        setSettingsOpen(false);
      } else if (paletteOpen) {
        e.preventDefault();
        e.stopPropagation();
        setPaletteOpen(false);
      } else if (agentModalTarget) {
        e.preventDefault();
        e.stopPropagation();
        setAgentModalTarget(null);
      } else if (agentsDrawerOpen) {
        e.preventDefault();
        e.stopPropagation();
        setAgentsDrawerOpen(false);
      }
    };
    window.addEventListener("keydown", onCaptureKey, { capture: true });
    return () => window.removeEventListener("keydown", onCaptureKey, { capture: true });
  }, [settingsOpen, paletteOpen, agentModalTarget, agentsDrawerOpen, status, settings.terminalMode, terminalOpen, openSystemTerminal]);

  // Unified Command Registry keyboard dispatcher
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") return;
      if (
        settingsOpen ||
        paletteOpen ||
        agentModalTarget !== null ||
        lockConfirmSessions !== null ||
        document.querySelector('[role="dialog"], .ui-modal-backdrop, .modal-backdrop, .palette-backdrop') !== null
      ) {
        return;
      }
      const combo = eventToCombo(e);
      if (!combo) return;
      const activeEl = document.activeElement as HTMLElement | null;
      const inText =
        activeEl?.tagName === "INPUT" ||
        activeEl?.tagName === "TEXTAREA" ||
        activeEl?.tagName === "SELECT" ||
        Boolean(activeEl?.closest(".cm-editor")) ||
        Boolean(activeEl?.isContentEditable);
      const inEditor = Boolean(activeEl?.closest(".cm-editor"));

      for (const def of COMMAND_DEFS) {
        const key = normalizeCombo(getEffectiveKey(def, keybindings));
        const alt = def.altKey ? normalizeCombo(def.altKey) : "";
        if (combo !== key && (!alt || combo !== alt)) continue;

        if (def.when === "unlocked" && !status) continue;
        if (def.when === "editor" && (!status || !inEditor)) continue;
        if (def.when === "explorer" && (!status || inText)) continue;
        if (def.when === "noTextFocus" && (!status || inText)) continue;
        if (def.id === "workbench.action.quickOpen" && combo === "T" && inText) continue;

        e.preventDefault();
        e.stopPropagation();
        executeCommand(def.id);
        return;
      }

      // Extension keybindings (never override built-in shortcuts)
      if (status && contributions) {
        const runAction = (action: string) => {
          switch (action) {
            case "view.code":
            case "view.explorer":
            case "view.changes":
              setActiveTab("workspace");
              break;
            case "view.backups":
              setActiveTab("replicas");
              break;
            case "view.share":
              setActiveTab("inbox");
              break;
            case "view.team":
              setActiveTab("governance");
              break;
            case "view.codemap":
              setActiveTab("dependencies");
              break;
            case "view.extensions":
              setActiveTab("extensions");
              break;
            case "palette.open":
            case "palette.commands":
              setPaletteInitialQuery(action === "palette.commands" ? ">" : "");
              setPaletteOpen(true);
              break;
            case "quickOpen.open":
              setPaletteInitialQuery("");
              setPaletteOpen(true);
              break;
          }
        };
        for (const kb of contributions.keybindings) {
          if (normalizeCombo(kb.binding.key) === combo) {
            const cmd = contributions.commands.find((c) => c.command.id === kb.binding.command);
            if (cmd) {
              e.preventDefault();
              e.stopPropagation();
              runAction(cmd.command.action);
              return;
            }
          }
        }
      }
    };
    window.addEventListener("keydown", onKeyDown, { capture: true });
    return () => window.removeEventListener("keydown", onKeyDown, { capture: true });
  }, [
    contributions,
    executeCommand,
    keybindings,
    status,
    settingsOpen,
    paletteOpen,
    agentModalTarget,
    lockConfirmSessions,
  ]);

  useEffect(() => {
    if (!paletteOpen || !status) return;
    void alphaApi
      .repoListTree()
      .then((nodes) => {
        const flat: string[] = [];
        const walk = (arr: typeof nodes) => {
          for (const n of arr) {
            if (n.isDir) walk(n.children);
            else flat.push(n.path);
          }
        };
        walk(nodes);
        setPaletteFiles(flat);
      })
      .catch(() => {});
  }, [paletteOpen, status]);

  const paletteActions = useMemo<PaletteAction[]>(() => {
    const base: PaletteAction[] = COMMAND_DEFS.map((def) => ({
      id: def.id,
      label: def.title,
      category: def.category,
      shortcut: formatComboDisplay(getEffectiveKey(def, keybindings)),
      enabled: def.when === "always" || Boolean(status),
      run: () => executeCommand(def.id),
    }));
    for (const c of contributions?.commands ?? []) {
      const bound = contributions?.keybindings.find((k) => k.binding.command === c.command.id);
      base.push({
        id: `ext-${c.extensionId}-${c.command.id}`,
        label: c.command.title,
        category: "Extensions",
        shortcut: bound ? formatComboDisplay(bound.binding.key) : undefined,
        enabled: Boolean(status),
        run: () => {
          switch (c.command.action) {
            case "view.code":
            case "view.explorer":
            case "view.changes":
              setActiveTab("workspace");
              break;
            case "view.backups":
              setActiveTab("replicas");
              break;
            case "view.share":
              setActiveTab("inbox");
              break;
            case "view.team":
              setActiveTab("governance");
              break;
            case "view.codemap":
              setActiveTab("dependencies");
              break;
            case "view.extensions":
              setActiveTab("extensions");
              break;
            case "palette.open":
            case "palette.commands":
              setPaletteInitialQuery(c.command.action === "palette.commands" ? ">" : "");
              setPaletteOpen(true);
              break;
            case "quickOpen.open":
              setPaletteInitialQuery("");
              setPaletteOpen(true);
              break;
          }
        },
      });
    }
    for (const b of branches) {
      if (!b.active) {
        base.push({
          id: `switch-${b.refIdHex}`,
          label: `Switch Branch → ${b.name}`,
          category: "Version Control",
          run: () => {
            void alphaApi
              .repoCheckout(b.name)
              .then(() => refreshAll())
              .catch((err) => handleError("Checkout failed", err));
          },
        });
      }
    }
    return base;
  }, [branches, executeCommand, handleError, keybindings, refreshAll, status]);

  if (!status) {
    return (
      <>
        <UnlockScreen
          recentPaths={recentPaths}
          projects={projects}
          identity={identity}
          busy={busy}
          logoVariant={resolveTheme(settings.theme) === "light" ? "light" : "dark"}
          onUnlock={handleUnlock}
          onInit={handleInit}
          onJoin={handleJoin}
          onCreateIdentity={handleCreateIdentity}
          onOpenIdentitySettings={() => {
            setSettingsSection("identity");
            setSettingsOpen(true);
          }}
          onOpenSettings={() => {
            setSettingsSection("general");
            setSettingsOpen(true);
          }}
          onRemoveProject={handleRemoveProjectFromWelcome}
        />
        <Suspense fallback={null}>
        <SettingsPage
          open={settingsOpen}
          initialSection={settingsSection}
          settings={settings}
          keybindings={keybindings}
          sidebarMode={sidebarMode}
          status={null}
          identity={identityShow}
          onChange={handleSettingsChange}
          onChangeKeybindings={(next) => {
            setKeybindings(next);
            saveKeybindingOverrides(next);
          }}
          onChangeSidebarMode={setSidebarMode}
          onIdentityChanged={refreshIdentity}
          onCopy={copyText}
          onClose={() => setSettingsOpen(false)}
        />
        </Suspense>
        <ToastStack
          toasts={toasts}
          onDismiss={(id) => setToasts((p) => p.filter((t) => t.id !== id))}
          onCopyCode={(code) => copyText(code, "Error Code")}
        />
        {splashState !== "done" && (
          <div className={`splash-overlay ${splashState === "fading" ? "fading" : ""}`} aria-hidden="true">
            <AlphaLogo size={68} variant={resolveTheme(settings.theme) === "light" ? "light" : "dark"} />
            <div className="splash-title">Alpha</div>
            <div className="splash-bar-track">
              <div className="splash-bar-fill" />
            </div>
          </div>
        )}
      </>
    );
  }

  return (
    <div className="app-shell">
      <LeftRail
        status={status}
        branches={branches}
        activeTab={activeTab}
        mode={sidebarMode}
        width={sidebarWidth}
        logoVariant={resolveTheme(settings.theme) === "light" ? "light" : "dark"}
        onChangeMode={setSidebarMode}
        onResizeWidth={setSidebarWidth}
        onSelectTab={setActiveTab}
        onLock={() => void handleLock()}
        onSwitchBranch={(name) => {
          void alphaApi
            .repoCheckout(name)
            .then(async (nextStatus) => {
              setStatus(nextStatus);
              const [brs, logs] = await Promise.all([
                alphaApi.repoBranchList(),
                alphaApi.repoLog(50),
              ]);
              setBranches(brs);
              setSnapshots(logs);
            })
            .catch((err) => handleError("Checkout failed", err));
        }}
        onCreateBranch={async (name) => {
          try {
            await alphaApi.repoBranchCreate(name);
            await refreshAll();
            pushToast({ kind: "success", title: `Created branch ${name}` });
          } catch (err) {
            handleError("Branch creation failed", err);
          }
        }}
        onOpenSettings={() => {
          setSettingsSection("general");
          setSettingsOpen(true);
        }}
      />

      <div className="main-col">
        <TopBar
          status={status}
          syncStatus={syncStatus}
          sidebarMode={sidebarMode}
          agents={agents}
          agentsOpen={agentsDrawerOpen}
          onCycleSidebar={cycleSidebarMode}
          onOpenSearch={() => {
            setPaletteInitialQuery("");
            setPaletteOpen(true);
          }}
          onToggleAgents={() => setAgentsDrawerOpen((v) => !v)}
        />

        <main
          className="canvas-scroll"
          style={
            activeTab === "workspace" || activeTab === "dependencies"
              ? { padding: 0, display: "flex", flexDirection: "column" }
              : undefined
          }
        >
          <Suspense fallback={<div className="view-loading" role="status">Loading…</div>}>
          <div
            className="canvas-inner"
            style={
              activeTab === "workspace" || activeTab === "dependencies"
                ? { maxWidth: "none", width: "100%", flex: 1, minHeight: 0, gap: 0 }
                : activeTab === "governance"
                  ? { maxWidth: "none", width: "100%" }
                  : undefined
            }
          >
            {syncStatus.state === "update_available" && (
              <div
                className="banner-amber"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 12,
                  marginBottom: 16,
                  padding: "10px 14px",
                  borderRadius: 10,
                }}
              >
                <span style={{ fontSize: 12 }}>
                  {syncStatus.behindCount} remote update(s) pulled into vault — uncommitted local edits preserved.
                </span>
                <button
                  type="button"
                  className="btn btn-secondary shrink-0"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const next = await alphaApi.repoApplyRemoteUpdate();
                      setStatus(next);
                      await refreshAll();
                      setSyncStatus({
                        state: "synced",
                        phase: "synced",
                        progressPct: 100,
                        lastSyncedAt: Date.now(),
                        behindCount: 0,
                        updated: false,
                      });
                      pushToast({ kind: "success", title: "Remote update applied" });
                    } catch (err) {
                      handleError("Failed to apply remote update", err);
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  Review / Merge
                </button>
              </div>
            )}
            <div
              style={{
                display: activeTab === "workspace" ? "flex" : "none",
                flex: 1,
                minHeight: 0,
                width: "100%",
              }}
            >
              <WorkspaceView
                key={status.repoPath}
                status={status}
                snapshots={snapshots}
                busy={busy}
                settings={settings}
                activeExtensionTheme={resolvedExtTheme}
                extensionSnippets={contributions?.snippets}
                onRefresh={() => void refreshAll().catch((e) => handleError("Refresh failed", e))}
                onRefreshStatus={refreshStatus}
                onCopy={copyText}
                onWarn={(title, detail) => pushToast({ kind: "warning", title, detail })}
                onCommitSnapshot={async (message) => {
                  if (status.changes.length === 0) {
                    pushToast({
                      kind: "warning",
                      title: "Nothing to commit — working tree clean",
                    });
                    return;
                  }
                  setBusy(true);
                  try {
                    const snap = await alphaApi.repoSnapshot(message);
                    await refreshAll();
                    if (settings.notifyCommits) {
                      setCommitCelebration({
                        shortId: snap.shortId,
                        message: snap.message,
                        branch: status.activeBranch,
                      });
                      window.setTimeout(() => {
                        setCommitCelebration((cur) =>
                          cur?.shortId === snap.shortId ? null : cur
                        );
                      }, 1700);
                    }
                  } catch (err) {
                    handleError("Commit failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
              />
            </div>

            {activeTab === "replicas" && (
              <ReplicasSyncView
                durability={status.durability}
                nodes={nodes}
                lastSync={lastSync}
                p2pTicket={p2pTicket}
                busy={busy}
                onCopy={copyText}
                onAddReplica={async (nodeId, domain, url) => {
                  setBusy(true);
                  try {
                    const dur = await alphaApi.storageAdd(nodeId, domain, url);
                    await refreshAll();
                    pushToast({
                      kind: dur.state === "Healthy" ? "success" : "warning",
                      title: "Storage replica registered",
                      detail: dur.label,
                    });
                  } catch (err) {
                    handleError("Add replica failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
                onVerifyReplicas={async () => {
                  setBusy(true);
                  try {
                    const dur = await alphaApi.storageVerify();
                    await refreshAll();
                    pushToast({ kind: "success", title: "Replicas verified", detail: dur.label });
                  } catch (err) {
                    handleError("Replica verification failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
                onPush={async () => {
                  setBusy(true);
                  try {
                    const res = await alphaApi.syncPush();
                    setLastSync(res);
                    await refreshAll();
                    pushToast({ kind: "success", title: "Push complete", detail: res.summary });
                  } catch (err) {
                    handleError("Push failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
                onPull={async () => {
                  setBusy(true);
                  try {
                    const res = await alphaApi.syncPull();
                    setLastSync(res);
                    await refreshAll();
                    if (res.appliedEntries === 0 && !status.headHash) {
                      pushToast({ kind: "warning", title: "No snapshots pulled", detail: res.summary });
                    } else {
                      pushToast({ kind: "success", title: "Pull complete", detail: res.summary });
                    }
                  } catch (err) {
                    handleError("Pull failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
                onReconcile={async () => {
                  setBusy(true);
                  try {
                    const res = await alphaApi.syncReconcile();
                    setLastSync(res);
                    await refreshAll();
                    pushToast({ kind: "success", title: "Reconcile complete", detail: res.summary });
                  } catch (err) {
                    handleError("Reconcile failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
              />
            )}

            {activeTab === "inbox" && (
              <InboxGrantsView
                inboxPubkey={inboxPubkey}
                grants={grants}
                busy={busy}
                onCopy={copyText}
                onSeal={async (pk, branch, msg, payload) => {
                  setBusy(true);
                  try {
                    const hex = await alphaApi.inboxSeal(pk, branch, msg, payload);
                    pushToast({ kind: "success", title: "Sealed encrypted contribution" });
                    return hex;
                  } catch (err) {
                    handleError("Inbox seal failed", err);
                    throw err;
                  } finally {
                    setBusy(false);
                  }
                }}
                onOpen={async (hex) => {
                  setBusy(true);
                  try {
                    const dec = await alphaApi.inboxOpen(hex);
                    pushToast({ kind: "success", title: "Decrypted & verified contribution" });
                    return dec;
                  } catch (err) {
                    handleError("Inbox decrypt failed", err);
                    throw err;
                  } finally {
                    setBusy(false);
                  }
                }}
                onIssueGrant={async (subject, ttlSecs, maxDl, relayUrl) => {
                  setBusy(true);
                  try {
                    const g = await alphaApi.grantIssue(subject, ttlSecs, maxDl, relayUrl);
                    setGrants((prev) => [g, ...prev]);
                    pushToast({ kind: "success", title: "Issued signed guest grant", detail: g.id });
                  } catch (err) {
                    handleError("Grant issuance failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
                onFetchShareUrl={async (shareUrl) => {
                  setBusy(true);
                  try {
                    const data = await alphaApi.grantFetchUrl(shareUrl);
                    pushToast({ kind: "success", title: "Fetched shared link" });
                    return data;
                  } catch (err) {
                    handleError("Fetch shared link failed", err);
                    throw err;
                  } finally {
                    setBusy(false);
                  }
                }}
                onVerifyGrant={async (grantHex, guestHex) => {
                  setBusy(true);
                  try {
                    const res = await alphaApi.grantVerify(grantHex, guestHex);
                    setGrants((prev) =>
                      prev.map((g) =>
                        g.grantCborHex === grantHex
                          ? { ...g, remainingDownloads: res.remainingDownloads }
                          : g
                      )
                    );
                    pushToast({
                      kind: "success",
                      title: "Guest grant verified",
                      detail: `${res.remainingDownloads} download(s) remaining`,
                    });
                  } catch (err) {
                    handleError("Grant verification failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
              />
            )}

            {activeTab === "governance" && (
              <GovernanceAuditView
                crs={crs}
                branches={branches}
                audit={audit}
                policy={policy}
                busy={busy}
                onCopy={copyText}
                onRefreshPolicy={async () => {
                  try {
                    const p = await alphaApi.policyGet();
                    setPolicy(p);
                  } catch (err) {
                    handleError("Failed to load policy", err);
                  }
                }}
                onAddMember={async (nodeId, displayName, role, teams, branchScopes) => {
                  setBusy(true);
                  try {
                    const p = await alphaApi.policyAddMember(nodeId, displayName, role, teams, branchScopes);
                    setPolicy(p);
                    pushToast({ kind: "success", title: "Member updated", detail: `Role set to ${role}` });
                  } catch (err) {
                    handleError("Failed to update member", err);
                  } finally {
                    setBusy(false);
                  }
                }}
                onRemoveMember={async (nodeId) => {
                  setBusy(true);
                  try {
                    const p = await alphaApi.policyRemoveMember(nodeId);
                    setPolicy(p);
                    pushToast({ kind: "success", title: "Member removed" });
                  } catch (err) {
                    handleError("Failed to remove member", err);
                  } finally {
                    setBusy(false);
                  }
                }}
                onCreateTeam={async (name, leadNodeId, allowedBranchPatterns) => {
                  setBusy(true);
                  try {
                    const p = await alphaApi.policyCreateTeam(name, leadNodeId, allowedBranchPatterns);
                    setPolicy(p);
                    pushToast({ kind: "success", title: `Created team ${name}` });
                  } catch (err) {
                    handleError("Failed to create team", err);
                  } finally {
                    setBusy(false);
                  }
                }}
                onProtectBranch={async (pattern, requiredRoleToPush, minApprovals, allowedTeams) => {
                  setBusy(true);
                  try {
                    const p = await alphaApi.policyProtectBranch(
                      pattern,
                      requiredRoleToPush,
                      minApprovals,
                      allowedTeams
                    );
                    setPolicy(p);
                    pushToast({ kind: "success", title: `Protected ${pattern}` });
                  } catch (err) {
                    handleError("Failed to protect branch", err);
                  } finally {
                    setBusy(false);
                  }
                }}
                onCreateCr={async (title, branch) => {
                  setBusy(true);
                  try {
                    const cr = await alphaApi.crCreate(title, branch);
                    setCrs((prev) => [...prev, cr]);
                    pushToast({ kind: "success", title: `Created ${cr.id}`, detail: cr.title });
                  } catch (err) {
                    handleError("Create CR failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
                onApproveCr={async (crId) => {
                  setBusy(true);
                  try {
                    const updated = await alphaApi.crApprove(crId, 1);
                    setCrs((prev) => prev.map((c) => (c.id === crId ? updated : c)));
                    pushToast({ kind: "success", title: `Signed approval for ${crId}` });
                  } catch (err) {
                    handleError("Approval failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
                onMergeCheckCr={async (crId) => {
                  setBusy(true);
                  try {
                    const res = await alphaApi.crMergeCheck(crId);
                    pushToast({ kind: "success", title: `${res.crId} ready to merge`, detail: res.reason });
                  } catch (err) {
                    handleError("Merge check failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
                onVerifyAudit={async () => {
                  setBusy(true);
                  try {
                    const rep = await alphaApi.auditVerify();
                    setAudit(rep);
                    pushToast({
                      kind: "success",
                      title: "Audit chain verified",
                      detail: `${rep.recordCount} signed records`,
                    });
                  } catch (err) {
                    handleError("Audit verification failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
              />
            )}

            {activeTab === "dependencies" && (
              <DependenciesView
                onCopy={copyText}
                onNotify={(kind, title, detail) => pushToast({ kind, title, detail })}
                onOpenFile={(path) => {
                  setActiveTab("workspace");
                  window.setTimeout(() => {
                    window.dispatchEvent(new CustomEvent("alpha://open-file", { detail: { path } }));
                  }, 0);
                }}
              />
            )}

            {activeTab === "extensions" && (
              <ExtensionsView
                activeThemeKey={activeExtThemeKey}
                contributions={contributions}
                githubModalOpen={extGithubOpen}
                onSetGithubModalOpen={setExtGithubOpen}
                onApplyTheme={handleSetActiveExtThemeKey}
                onContributionsChanged={refreshContributions}
                onNotify={(kind, title, detail) => pushToast({ kind, title, detail })}
                onError={handleError}
              />
            )}
          </div>
          </Suspense>
        </main>
        <Suspense fallback={null}>
          <TerminalPanel
            open={terminalOpen}
            themeKey={`${settings.theme}-${settings.accent}`}
            pendingLaunch={pendingTerminalLaunch}
            onOpenSystemTerminal={() => openSystemTerminal()}
            onClose={() => setTerminalOpen(false)}
            onError={handleError}
          />
        </Suspense>
      </div>

      <Suspense fallback={null}>
        <AgentsDrawer
          open={agentsDrawerOpen}
          tab={agentsDrawerTab}
          status={status}
          agents={agents}
          terminalMode={settings.terminalMode}
          busy={busy}
          onChangeTab={setAgentsDrawerTab}
          onClose={() => setAgentsDrawerOpen(false)}
          onRescanAgents={rescanAgents}
          onLaunchAgent={launchDetectedAgent}
          onOpenSystemTerminal={() => openSystemTerminal()}
          onToggleTerminal={() => setTerminalOpen((v) => !v)}
          onOpenAgentSettings={() => {
            setSettingsSection("advanced");
            setSettingsOpen(true);
          }}
          onOpenFile={(path) => {
            setActiveTab("workspace");
            window.setTimeout(() => {
              window.dispatchEvent(new CustomEvent("alpha://open-file", { detail: { path } }));
            }, 0);
          }}
          onCommitSnapshot={async (message) => {
            if (status.changes.length === 0) {
              pushToast({
                kind: "warning",
                title: "Nothing to commit — working tree clean",
              });
              return;
            }
            setBusy(true);
            try {
              const snap = await alphaApi.repoSnapshot(message);
              await refreshAll();
              if (settings.notifyCommits) {
                setCommitCelebration({
                  shortId: snap.shortId,
                  message: snap.message,
                  branch: status.activeBranch,
                });
                window.setTimeout(() => {
                  setCommitCelebration((cur) =>
                    cur?.shortId === snap.shortId ? null : cur
                  );
                }, 1700);
              }
            } catch (err) {
              handleError("Commit failed", err);
            } finally {
              setBusy(false);
            }
          }}
          onError={handleError}
        />
      </Suspense>

      <Modal
        open={agentModalTarget !== null}
        title={
          agentModalTarget?.installed
            ? `Launch ${agentModalTarget.name}?`
            : `${agentModalTarget?.name ?? "Agent"} is not installed`
        }
        subtitle={
          agentModalTarget?.installed
            ? "First-run agent disclosure"
            : "Manual installation required (Alpha never auto-installs external CLIs)"
        }
        onClose={() => setAgentModalTarget(null)}
        onConfirm={() => {
          if (agentModalTarget?.installed) {
            confirmAndLaunchAgent(agentModalTarget);
          } else {
            setAgentModalTarget(null);
          }
        }}
        footer={
          agentModalTarget?.installed ? (
            <>
              <Button variant="secondary" onClick={() => setAgentModalTarget(null)}>
                Cancel
              </Button>
              <Button variant="primary" onClick={() => confirmAndLaunchAgent(agentModalTarget)}>
                Launch in Terminal
              </Button>
            </>
          ) : (
            <Button variant="primary" onClick={() => setAgentModalTarget(null)}>
              Close
            </Button>
          )
        }
      >
        {agentModalTarget &&
          (agentModalTarget.installed ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 10, fontSize: 13 }}>
              <p style={{ margin: 0, color: "var(--text-primary)", lineHeight: 1.5 }}>
                <strong>{agentModalTarget.name}</strong> is an external coding agent that runs in your repository root. It can read and edit files in this repository and send repository code to its AI provider.
              </p>
              <p style={{ margin: 0, color: "var(--text-secondary)", fontSize: 12 }}>
                Each CLI handles its own sign-in. Alpha stores no API keys and tracks agent file edits in Alpha version control.
              </p>
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 10, fontSize: 13 }}>
              <p style={{ margin: 0, color: "var(--text-secondary)" }}>
                Command <span className="mono">{agentModalTarget.command}</span> was not found on your login shell PATH.
              </p>
              <div
                className="mono"
                style={{
                  padding: 10,
                  borderRadius: "var(--radius-md)",
                  background: "var(--bg-input)",
                  border: "1px solid var(--border-hairline)",
                  fontSize: 12,
                }}
              >
                {agentModalTarget.installHint}
              </div>
            </div>
          ))}
      </Modal>
      <Modal
        open={lockConfirmSessions !== null}
        title="Close running terminal sessions?"
        subtitle="Locking the vault ends all active terminal processes."
        onClose={() => setLockConfirmSessions(null)}
        onConfirm={() => void executeLockNow()}
        footer={
          <>
            <Button variant="secondary" onClick={() => setLockConfirmSessions(null)}>
              Cancel
            </Button>
            <Button variant="destructive" onClick={() => void executeLockNow()}>
              End Sessions &amp; Lock
            </Button>
          </>
        }
      >
        <div className="list-stack">
          {(lockConfirmSessions ?? []).map((s) => (
            <div key={s.id} className="list-row mono" style={{ fontSize: 12 }}>
              <span>{s.title}</span>
              <span className="pill pill-amber">Running</span>
            </div>
          ))}
        </div>
      </Modal>
      <CommandPalette
        open={paletteOpen}
        initialQuery={paletteInitialQuery}
        actions={paletteActions}
        files={paletteFiles}
        onOpenFile={(path, line) => {
          setActiveTab("workspace");
          window.setTimeout(() => {
            window.dispatchEvent(new CustomEvent("alpha://open-file", { detail: { path, line } }));
          }, 0);
        }}
        onSearchFiles={async (q, requestId) => {
          const hits = await alphaApi.repoFuzzyFiles(q, requestId);
          return hits.map((h) => ({ path: h.path, indices: h.indices }));
        }}
        onSearchCode={async (q, requestId) => {
          const hits = await alphaApi.repoSearchFiles(q, false, requestId);
          return hits.map((h) => ({
            path: h.path,
            line: h.line,
            column: h.column,
            matchLen: h.matchLen,
            text: h.preview,
          }));
        }}
        onClose={() => {
          setPaletteOpen(false);
          setPaletteInitialQuery("");
        }}
      />
      <Suspense fallback={null}>
      <SettingsPage
        open={settingsOpen}
        initialSection={settingsSection}
        settings={settings}
        keybindings={keybindings}
        sidebarMode={sidebarMode}
        status={status}
        identity={identityShow}
        onChange={handleSettingsChange}
        onChangeKeybindings={(next) => {
          setKeybindings(next);
          saveKeybindingOverrides(next);
        }}
        onChangeSidebarMode={setSidebarMode}
        onIdentityChanged={refreshIdentity}
        onLeaveAndRemoveRepo={handleLeaveAndRemoveRepo}
        onOpenBackups={() => setActiveTab("replicas")}
        onVerify={() => void handleRunVerify()}
        onCopy={copyText}
        onClose={() => setSettingsOpen(false)}
      />
      </Suspense>
      <ToastStack
        toasts={toasts}
        onDismiss={(id) => setToasts((p) => p.filter((t) => t.id !== id))}
        onCopyCode={(code) => copyText(code, "Error Code")}
      />

      {unlockCelebration && (
        <div className="status-toast" role="status" aria-live="polite">
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <circle cx="8" cy="8" r="7" stroke="var(--emerald-text)" strokeWidth="1.5" />
            <path d="M5 8.2 7.1 10.3 11.2 5.8" stroke="var(--emerald-text)" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span>Unlocked {unlockCelebration.repoName}</span>
        </div>
      )}

      {commitCelebration && (
        <div className="status-toast" role="status" aria-live="polite">
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <circle cx="8" cy="8" r="7" stroke="var(--emerald-text)" strokeWidth="1.5" />
            <path d="M5 8.2 7.1 10.3 11.2 5.8" stroke="var(--emerald-text)" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span>Committed {commitCelebration.branch} @{commitCelebration.shortId}</span>
        </div>
      )}
    </div>
  );
}

export default App;
