import { invoke } from "@tauri-apps/api/core";
import type {
  ApiError,
  AuditReport,
  BranchItem,
  CrItem,
  CrMergeCheck,
  DecryptedInbox,
  DurabilityInfo,
  GrantItem,
  GrantVerify,
  RepoStatus,
  SnapshotItem,
  StorageNodeItem,
  SyncResult,
  VerifyReport,
} from "../types/alpha";

export function normalizeError(err: unknown): ApiError {
  if (typeof err === "object" && err !== null && "code" in err && "message" in err) {
    const e = err as { code: unknown; message: unknown };
    return {
      code: String(e.code),
      message: String(e.message),
    };
  }
  const msg = typeof err === "string" ? err : err instanceof Error ? err.message : "Unknown error";
  const match = msg.match(/ALPHA-E-[A-Z0-9-]+/);
  return {
    code: match ? match[0] : "ALPHA-E-DESKTOP-001",
    message: msg,
  };
}

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (err) {
    throw normalizeError(err);
  }
}

export const alphaApi = {
  repoInit: (path: string, passphrase: string, rMin: number, acceptSingleCopy: boolean) =>
    call<RepoStatus>("repo_init", { path, passphrase, rMin, acceptSingleCopy }),
  repoUnlock: (path: string, passphrase: string) =>
    call<RepoStatus>("repo_unlock", { path, passphrase }),
  repoLock: () => call<void>("repo_lock"),
  repoStatus: () => call<RepoStatus>("repo_status"),
  repoSnapshot: (message: string) => call<SnapshotItem>("repo_snapshot", { message }),
  repoLog: (limit: number) => call<SnapshotItem[]>("repo_log", { limit }),
  repoVerify: () => call<VerifyReport>("repo_verify"),
  repoBranchList: () => call<BranchItem[]>("repo_branch_list"),
  repoBranchCreate: (name: string) => call<BranchItem>("repo_branch_create", { name }),
  repoCheckout: (target: string) => call<RepoStatus>("repo_checkout", { target }),
  repoMerge: (sourceBranch: string) => call<RepoStatus>("repo_merge", { sourceBranch }),

  storageList: () => call<StorageNodeItem[]>("storage_list"),
  storageAdd: (nodeId: string, failureDomain: string, url?: string) =>
    call<DurabilityInfo>("storage_add", { nodeId, failureDomain, url: url || null }),
  storageVerify: () => call<DurabilityInfo>("storage_verify"),
  syncPush: () => call<SyncResult>("sync_push"),
  syncPull: () => call<SyncResult>("sync_pull"),
  syncReconcile: () => call<SyncResult>("sync_reconcile"),

  inboxPubkey: () => call<string>("inbox_pubkey"),
  inboxSeal: (recipientPubkeyHex: string, branch: string, message: string, payload: string) =>
    call<string>("inbox_seal", { recipientPubkeyHex, branch, message, payload }),
  inboxOpen: (sealedCborHex: string) => call<DecryptedInbox>("inbox_open", { sealedCborHex }),
  grantIssue: (subject: string, ttlSecs: number, maxDownloads: number, relayUrl?: string) =>
    call<GrantItem>("grant_issue", { subject, ttlSecs, maxDownloads, relayUrl: relayUrl || null }),
  grantVerify: (grantCborHex: string, guestPubkeyHex: string) =>
    call<GrantVerify>("grant_verify", { grantCborHex, guestPubkeyHex }),
  grantFetchUrl: (shareUrl: string) => call<string>("grant_fetch_url", { shareUrl }),

  crList: () => call<CrItem[]>("cr_list"),
  crCreate: (title: string, branch: string) => call<CrItem>("cr_create", { title, branch }),
  crApprove: (crId: string, stage: number) => call<CrItem>("cr_approve", { crId, stage }),
  crMergeCheck: (crId: string) => call<CrMergeCheck>("cr_merge_check", { crId }),
  auditVerify: () => call<AuditReport>("audit_verify"),
};
