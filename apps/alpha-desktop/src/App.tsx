import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { alphaApi, normalizeError } from "./api/tauri";
import { CommandPalette, type PaletteAction } from "./components/CommandPalette";
import { DependenciesView } from "./components/DependenciesView";
import { GovernanceAuditView } from "./components/GovernanceAuditView";
import { IdentityModal } from "./components/IdentityModal";
import { InboxGrantsView } from "./components/InboxGrantsView";
import { LeftRail, type SidebarMode } from "./components/LeftRail";
import { ReplicasSyncView } from "./components/ReplicasSyncView";
import { SettingsModal } from "./components/SettingsModal";
import { ToastStack } from "./components/ToastStack";
import { TopBar } from "./components/TopBar";
import { UnlockScreen } from "./components/UnlockScreen";
import { WorkspaceView } from "./components/WorkspaceView";
import {
  applySettingsToDocument,
  loadSettings,
  saveSettings,
  type AlphaSettings,
} from "./settings/useSettings";
import type {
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

export function App() {
  const [recentPaths, setRecentPaths] = useState<string[]>(loadRecentPaths);
  const [status, setStatus] = useState<RepoStatus | null>(null);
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
  const [identityModalOpen, setIdentityModalOpen] = useState(false);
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
  const [verifying, setVerifying] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settings, setSettings] = useState<AlphaSettings>(() => loadSettings());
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

  const handleExportRecoveryKey = async () => {
    try {
      const confirmed = window.confirm(
        "Export your private identity recovery key? Keep it secret.",
      );
      if (!confirmed) return;
      const pw = window.prompt("Re-enter vault passphrase (leave blank for keychain-unlocked repos):") ?? "";
      const key = await alphaApi.exportIdentityKey(true, pw || undefined);
      copyText(key, "Identity Recovery Key");
    } catch (err) {
      handleError("Export recovery key failed", err);
    }
  };

  const handleUnlock = async (path: string, passphrase: string) => {
    setBusy(true);
    try {
      const st = await alphaApi.repoUnlock(path, passphrase);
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

  const handleLock = useCallback(async () => {
    try {
      await alphaApi.repoLock();
    } finally {
      setStatus(null);
      setBranches([]);
      setSnapshots([]);
      setNodes([]);
      setGrants([]);
      setCrs([]);
      setAudit(null);
      setLastSync(null);
      setP2pTicket(null);
      setPaletteOpen(false);
      pushToast({ kind: "success", title: "Vault locked & memory zeroized" });
    }
  }, [pushToast]);

  useEffect(() => {
    applySettingsToDocument(settings);
    saveSettings(settings);
  }, [settings]);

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
    setVerifying(true);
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
    } finally {
      setVerifying(false);
    }
  }, [handleError, pushToast, refreshAll]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === ",") {
        e.preventDefault();
        setSettingsOpen((v) => !v);
        return;
      }
      if (!status) return;
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "b") {
        e.preventDefault();
        cycleSidebarMode();
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "l") {
        e.preventDefault();
        void handleLock();
      } else if ((e.metaKey || e.ctrlKey) && e.key === "1") {
        e.preventDefault();
        setActiveTab("workspace");
      } else if ((e.metaKey || e.ctrlKey) && e.key === "2") {
        e.preventDefault();
        setActiveTab("replicas");
      } else if ((e.metaKey || e.ctrlKey) && e.key === "3") {
        e.preventDefault();
        setActiveTab("inbox");
      } else if ((e.metaKey || e.ctrlKey) && e.key === "4") {
        e.preventDefault();
        setActiveTab("governance");
      } else if ((e.metaKey || e.ctrlKey) && e.key === "5") {
        e.preventDefault();
        setActiveTab("dependencies");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [cycleSidebarMode, handleLock, status]);

  const paletteActions = useMemo<PaletteAction[]>(() => {
    const base: PaletteAction[] = [
      {
        id: "tab-workspace",
        label: "Go to Code & Files",
        hint: "File tree, Visual Map, inline editor, viewers, Search & Commits",
        shortcut: "⌘1",
        run: () => setActiveTab("workspace"),
      },
      {
        id: "tab-replicas",
        label: "Go to Backups",
        hint: "Device ID, backup servers & encrypted sync",
        shortcut: "⌘2",
        run: () => setActiveTab("replicas"),
      },
      {
        id: "tab-inbox",
        label: "Go to Share",
        hint: "Private drops & expiring guest share links",
        shortcut: "⌘3",
        run: () => setActiveTab("inbox"),
      },
      {
        id: "tab-gov",
        label: "Go to Team",
        hint: "Members, teams, branch rules, approvals & activity",
        shortcut: "⌘4",
        run: () => setActiveTab("governance"),
      },
      {
        id: "tab-deps",
        label: "Go to Code Map",
        hint: "Interactive dependency graph & blast radius",
        shortcut: "⌘5",
        run: () => setActiveTab("dependencies"),
      },
      {
        id: "verify-integrity",
        label: "Audit Vault",
        hint: "Run full cryptographic signature & snapshot audit",
        run: () => void handleRunVerify(),
      },
      {
        id: "sync-push",
        label: "Sync Now (Push)",
        hint: "Push encrypted snapshots to configured backup servers",
        run: () => {
          setActiveTab("replicas");
          void alphaApi
            .syncPush()
            .then((r) => {
              pushToast({ kind: "success", title: "Sync complete", detail: r.summary });
              return refreshAll();
            })
            .catch((err) => handleError("Sync failed", err));
        },
      },
      {
        id: "sync-pull",
        label: "Pull Updates",
        hint: "Pull latest encrypted snapshots from backup servers",
        run: () => {
          setActiveTab("replicas");
          void alphaApi
            .syncPull()
            .then((r) => {
              pushToast({ kind: "success", title: "Pull complete", detail: r.summary });
              return refreshAll();
            })
            .catch((err) => handleError("Pull failed", err));
        },
      },
      {
        id: "sync-reconcile",
        label: "Repair Backups",
        hint: "Reconcile and repair missing backup replicas",
        run: () => {
          setActiveTab("replicas");
          void alphaApi
            .syncReconcile()
            .then((r) => {
              pushToast({ kind: "success", title: "Repair complete", detail: r.summary });
              return refreshAll();
            })
            .catch((err) => handleError("Repair failed", err));
        },
      },
      {
        id: "identity-modal",
        label: "Device ID & Recovery Key",
        hint: "View, copy, or back up your permanent Device ID",
        run: () => setIdentityModalOpen(true),
      },
      {
        id: "add-replica",
        label: "Add Backup Server",
        hint: "Connect another Mac or relay server as an encrypted replica",
        run: () => setActiveTab("replicas"),
      },
      {
        id: "refresh-workspace",
        label: "Refresh Workspace",
        hint: "Reload branch status, history, and file tree",
        run: () => void refreshAll(),
      },
      {
        id: "sidebar-toggle",
        label: "Sidebar: Cycle Mode (Full / Icons / Hidden)",
        hint: "Toggle left sidebar layout",
        shortcut: "⌘B",
        run: () => cycleSidebarMode(),
      },
      {
        id: "sidebar-full",
        label: "Sidebar: Full Mode",
        hint: "Show full sidebar with labels",
        run: () => setSidebarMode("full"),
      },
      {
        id: "sidebar-icons",
        label: "Sidebar: Icons Only",
        hint: "Collapse sidebar to compact icons",
        run: () => setSidebarMode("icons"),
      },
      {
        id: "sidebar-hidden",
        label: "Sidebar: Hide",
        hint: "Hide sidebar completely",
        run: () => setSidebarMode("hidden"),
      },
      {
        id: "open-settings",
        label: "Open Settings",
        hint: "Preferences, Editor, Security, Sync & Shortcuts",
        shortcut: "⌘,",
        run: () => setSettingsOpen(true),
      },
      {
        id: "lock-vault",
        label: "Lock Vault",
        hint: "Zeroize session passphrase and keys from memory",
        shortcut: "⌘L",
        run: () => void handleLock(),
      },
    ];
    for (const b of branches) {
      if (!b.active) {
        base.push({
          id: `switch-${b.refIdHex}`,
          label: `Switch Branch → ${b.name}`,
          hint: "Checkout encrypted branch ref",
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
  }, [branches, cycleSidebarMode, handleError, handleLock, handleRunVerify, pushToast, refreshAll]);

  if (!status) {
    return (
      <>
        <UnlockScreen
          recentPaths={recentPaths}
          projects={projects}
          identity={identity}
          busy={busy}
          onUnlock={handleUnlock}
          onInit={handleInit}
          onJoin={handleJoin}
          onCreateIdentity={handleCreateIdentity}
          onOpenIdentityModal={() => setIdentityModalOpen(true)}
        />
        <IdentityModal
          open={identityModalOpen}
          identity={identityShow}
          onClose={() => setIdentityModalOpen(false)}
          onChanged={refreshIdentity}
          onCopy={copyText}
        />
        <ToastStack
          toasts={toasts}
          onDismiss={(id) => setToasts((p) => p.filter((t) => t.id !== id))}
          onCopyCode={(code) => copyText(code, "Error Code")}
        />
        {splashState !== "done" && (
          <div className={`splash-overlay ${splashState === "fading" ? "fading" : ""}`} aria-hidden="true">
            <div className="splash-emblem">
              <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="#c7d2fe" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 3 4 20h3.2l1.8-4h6l1.8 4H20L12 3Z" />
                <path d="M9.9 13 12 8.2 14.1 13H9.9Z" />
              </svg>
            </div>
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
        verifying={verifying}
        mode={sidebarMode}
        width={sidebarWidth}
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
        onRunVerify={() => void handleRunVerify()}
        onOpenIdentityModal={() => setIdentityModalOpen(true)}
      />
      <IdentityModal
        open={identityModalOpen}
        identity={identityShow}
        onClose={() => setIdentityModalOpen(false)}
        onChanged={refreshIdentity}
        onCopy={copyText}
      />

      <div className="main-col">
        <TopBar
          status={status}
          activeTab={activeTab}
          syncStatus={syncStatus}
          sidebarMode={sidebarMode}
          onCycleSidebar={cycleSidebarMode}
          onAddReplica={() => setActiveTab("replicas")}
          onOpenPalette={() => setPaletteOpen(true)}
        />

        <main
          className="canvas-scroll"
          style={
            activeTab === "workspace" || activeTab === "dependencies"
              ? { padding: 0, display: "flex", flexDirection: "column" }
              : undefined
          }
        >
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
                identity={identity}
                p2pTicket={p2pTicket}
                busy={busy}
                onCreateIdentity={handleCreateIdentity}
                onExportRecoveryKey={handleExportRecoveryKey}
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
                repoName={status.repoName}
                activeBranch={status.activeBranch}
                syncLabel={syncStatus.lastSyncedAt ? "Synced · just now" : status.durability.label}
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
              />
            )}
          </div>
        </main>
      </div>

      <CommandPalette open={paletteOpen} actions={paletteActions} onClose={() => setPaletteOpen(false)} />
      <SettingsModal
        open={settingsOpen}
        settings={settings}
        sidebarMode={sidebarMode}
        status={status}
        onChange={setSettings}
        onChangeSidebarMode={setSidebarMode}
        onOpenIdentity={() => setIdentityModalOpen(true)}
        onOpenBackups={() => setActiveTab("replicas")}
        onVerify={() => void handleRunVerify()}
        onCopy={copyText}
        onClose={() => setSettingsOpen(false)}
      />
      <ToastStack
        toasts={toasts}
        onDismiss={(id) => setToasts((p) => p.filter((t) => t.id !== id))}
        onCopyCode={(code) => copyText(code, "Error Code")}
      />

      {unlockCelebration && (
        <div
          className="commit-celebration-backdrop"
          onClick={() => setUnlockCelebration(null)}
          role="status"
          aria-live="polite"
        >
          <div
            className="commit-celebration-card unlock-celebration-card"
            onClick={() => setUnlockCelebration(null)}
          >
            <div className="commit-badge-wrap">
              <span className="commit-orb-glow unlock-orb-glow" />
              <span className="commit-ring-ripple unlock-ring-ripple" />
              <span className="commit-ring-ripple-2 unlock-ring-ripple-2" />
              {[0, 45, 90, 135, 180, 225, 270, 315].map((deg, idx) => (
                <span
                  key={deg}
                  className="celebration-spark"
                  style={
                    {
                      "--ang": `${deg}deg`,
                      background: idx % 2 === 0 ? "#818cf8" : "#38bdf8",
                    } as React.CSSProperties
                  }
                />
              ))}
              <svg className="unlock-circle-svg" viewBox="0 0 64 64">
                <circle className="unlock-circle-bg" cx="32" cy="32" r="28" />
                <rect
                  x="22"
                  y="30"
                  width="20"
                  height="14"
                  rx="3.5"
                  fill="rgba(165, 180, 252, 0.24)"
                  stroke="#e0e7ff"
                  strokeWidth="2"
                />
                <circle cx="32" cy="37" r="2" fill="#e0e7ff" />
                <path
                  className="unlock-shackle"
                  d="M26 30v-5.5a6 6 0 0 1 12 0V27"
                  fill="none"
                  stroke="#e0e7ff"
                  strokeWidth="2.4"
                  strokeLinecap="round"
                />
              </svg>
            </div>
            <div className="celebration-title">Unlocked</div>
            <div
              className="pill mono celebration-meta"
              style={{
                fontSize: 12.5,
                color: "#e0e7ff",
                borderColor: "rgba(129, 140, 248, 0.42)",
                background: "rgba(99, 102, 241, 0.18)",
              }}
            >
              {unlockCelebration.repoName} · {unlockCelebration.branch}
            </div>
          </div>
        </div>
      )}

      {commitCelebration && (
        <div
          className="commit-celebration-backdrop"
          onClick={() => setCommitCelebration(null)}
          role="status"
          aria-live="polite"
        >
          <div className="commit-celebration-card" onClick={() => setCommitCelebration(null)}>
            <div className="commit-badge-wrap">
              <span className="commit-orb-glow" />
              <span className="commit-ring-ripple" />
              <span className="commit-ring-ripple-2" />
              {[0, 45, 90, 135, 180, 225, 270, 315].map((deg, idx) => (
                <span
                  key={deg}
                  className="celebration-spark"
                  style={
                    {
                      "--ang": `${deg}deg`,
                      background: idx % 2 === 0 ? "#34d399" : "#a5b4fc",
                    } as React.CSSProperties
                  }
                />
              ))}
              <svg className="commit-circle-svg" viewBox="0 0 64 64">
                <circle className="commit-circle-bg" cx="32" cy="32" r="28" />
                <path className="commit-check-path" d="M20 33.5 28.5 42 44 24.5" />
              </svg>
            </div>
            <div className="celebration-title">Committed</div>
            <div
              className="truncate celebration-meta"
              style={{ maxWidth: 310, fontSize: 13.5, color: "var(--text-secondary)" }}
            >
              {commitCelebration.message}
            </div>
            <div className="pill pill-emerald mono celebration-meta" style={{ fontSize: 12.5 }}>
              {commitCelebration.branch} · @{commitCelebration.shortId}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
