import { useCallback, useEffect, useMemo, useState } from "react";
import { alphaApi, normalizeError } from "./api/tauri";
import { CommandPalette, type PaletteAction } from "./components/CommandPalette";
import { GovernanceAuditView } from "./components/GovernanceAuditView";
import { InboxGrantsView } from "./components/InboxGrantsView";
import { LeftRail } from "./components/LeftRail";
import { ReplicasSyncView } from "./components/ReplicasSyncView";
import { ToastStack } from "./components/ToastStack";
import { TopBar } from "./components/TopBar";
import { UnlockScreen } from "./components/UnlockScreen";
import { WorkspaceView } from "./components/WorkspaceView";
import type {
  AuditReport,
  BranchItem,
  CrItem,
  GrantItem,
  IdentityStatus,
  P2pTicketInfo,
  RepoStatus,
  SnapshotItem,
  StorageNodeItem,
  SyncResult,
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
  const [branches, setBranches] = useState<BranchItem[]>([]);
  const [snapshots, setSnapshots] = useState<SnapshotItem[]>([]);
  const [nodes, setNodes] = useState<StorageNodeItem[]>([]);
  const [lastSync, setLastSync] = useState<SyncResult | null>(null);
  const [inboxPubkey, setInboxPubkey] = useState("");
  const [grants, setGrants] = useState<GrantItem[]>([]);
  const [crs, setCrs] = useState<CrItem[]>([]);
  const [audit, setAudit] = useState<AuditReport | null>(null);
  const [p2pTicket, setP2pTicket] = useState<P2pTicketInfo | null>(null);
  const [identity, setIdentity] = useState<IdentityStatus>({ hasIdentity: false, nodeId: null });

  const [busy, setBusy] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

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

  const refreshIdentity = useCallback(async () => {
    try {
      setIdentity(await alphaApi.getIdentityStatus());
    } catch {
      // ignore outside Tauri
    }
  }, []);

  useEffect(() => {
    void refreshIdentity();
  }, [refreshIdentity]);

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
      const key = await alphaApi.exportIdentityKey();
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
      pushToast({ kind: "success", title: "Vault unlocked", detail: st.repoName });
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
      pushToast({
        kind: st.durability.state === "Healthy" ? "success" : "warning",
        title: "Encrypted repository initialized",
        detail: st.durability.label,
      });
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
      pushToast({ kind: "success", title: "Joined shared repository", detail: st.repoName });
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
      if (!status) return;
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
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
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [handleLock, status]);

  const paletteActions = useMemo<PaletteAction[]>(() => {
    const base: PaletteAction[] = [
      {
        id: "tab-workspace",
        label: "Go to Workspace",
        hint: "Changes, Snapshot Composer & History",
        shortcut: "⌘1",
        run: () => setActiveTab("workspace"),
      },
      {
        id: "tab-replicas",
        label: "Go to Replicas & Sync",
        hint: "Durability health, Storage Nodes & Push/Pull",
        shortcut: "⌘2",
        run: () => setActiveTab("replicas"),
      },
      {
        id: "tab-inbox",
        label: "Go to Inbox & Grants",
        hint: "Encrypted submissions & Guest Grants",
        shortcut: "⌘3",
        run: () => setActiveTab("inbox"),
      },
      {
        id: "tab-gov",
        label: "Go to Governance & Audit",
        hint: "Change Request quorums & Audit Chain",
        shortcut: "⌘4",
        run: () => setActiveTab("governance"),
      },
      {
        id: "verify-integrity",
        label: "Verify Integrity",
        hint: "Run full cryptographic signature & DAG verification",
        run: () => void handleRunVerify(),
      },
      {
        id: "add-replica",
        label: "Add Replica",
        hint: "Configure a new storage replica failure domain",
        run: () => setActiveTab("replicas"),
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
  }, [branches, handleError, handleLock, handleRunVerify, refreshAll]);

  if (!status) {
    return (
      <>
        <UnlockScreen
          recentPaths={recentPaths}
          identity={identity}
          busy={busy}
          onUnlock={handleUnlock}
          onInit={handleInit}
          onJoin={handleJoin}
          onCreateIdentity={handleCreateIdentity}
        />
        <ToastStack
          toasts={toasts}
          onDismiss={(id) => setToasts((p) => p.filter((t) => t.id !== id))}
          onCopyCode={(code) => copyText(code, "Error Code")}
        />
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
        onSelectTab={setActiveTab}
        onLock={() => void handleLock()}
        onSwitchBranch={(name) => {
          void alphaApi
            .repoCheckout(name)
            .then(() => refreshAll())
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
      />

      <div className="main-col">
        <TopBar
          status={status}
          onAddReplica={() => setActiveTab("replicas")}
          onOpenPalette={() => setPaletteOpen(true)}
        />

        <main className="canvas-scroll">
          <div className="canvas-inner">
            {activeTab === "workspace" && (
              <WorkspaceView
                status={status}
                snapshots={snapshots}
                busy={busy}
                onRefresh={() => void refreshAll().catch((e) => handleError("Refresh failed", e))}
                onCopy={copyText}
                onCommitSnapshot={async (message) => {
                  setBusy(true);
                  try {
                    const snap = await alphaApi.repoSnapshot(message);
                    await refreshAll();
                    pushToast({
                      kind: "success",
                      title: "Encrypted snapshot sealed",
                      detail: snap.shortId,
                    });
                  } catch (err) {
                    handleError("Snapshot failed", err);
                  } finally {
                    setBusy(false);
                  }
                }}
              />
            )}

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
                crs={crs}
                branches={branches}
                audit={audit}
                busy={busy}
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
          </div>
        </main>
      </div>

      <CommandPalette open={paletteOpen} actions={paletteActions} onClose={() => setPaletteOpen(false)} />
      <ToastStack
        toasts={toasts}
        onDismiss={(id) => setToasts((p) => p.filter((t) => t.id !== id))}
        onCopyCode={(code) => copyText(code, "Error Code")}
      />
    </div>
  );
}

export default App;
