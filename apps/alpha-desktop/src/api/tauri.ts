import { invoke } from "@tauri-apps/api/core";
import type {
  AgentStatusInfo,
  ApiError,
  AuditReport,
  BackupTopologyStatus,
  BranchItem,
  CrItem,
  CrMergeCheck,
  CustomAgentConfig,
  DecryptedInbox,
  DependencyGraph,
  DurabilityInfo,
  FileTreeNode,
  GrantItem,
  GrantVerify,
  IdentityCreated,
  IdentityExport,
  IdentityInit,
  IdentityList,
  IdentityShow,
  IdentityStatus,
  OpenFileResult,
  P2pTicketInfo,
  PolicyInfo,
  ProjectIndexItem,
  RepoRemoveReport,
  RepoStatus,
  RunnerPreset,
  RunnerPresetId,
  RunnerStartResult,
  SnapshotInspect,
  SnapshotItem,
  StorageNodeItem,
  SyncResult,
  TerminalSessionInfo,
  VerifyReport,
  WorkingDiff,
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
  repoUnlock: (path: string, passphrase: string, useTouchId = true) =>
    call<RepoStatus>("repo_unlock", { path, passphrase, useTouchId }),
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

  getIdentityStatus: () => call<IdentityStatus>("get_identity_status"),
  createOrImportIdentity: (optionalKeyHex?: string) =>
    call<IdentityCreated>("create_or_import_identity", {
      optionalKeyHex: optionalKeyHex || null,
    }),
  exportIdentityKey: (confirm = true, reauthPassphrase?: string) =>
    call<string>("export_identity_key", {
      confirm,
      reauthPassphrase: reauthPassphrase ?? null,
    }),

  getP2pTicket: () => call<P2pTicketInfo>("get_p2p_ticket"),
  joinRepoByTicket: (ticket: string, targetDir: string, passphrase: string) =>
    call<RepoStatus>("join_repo_by_ticket", { ticket, targetDir, passphrase }),
  pushToP2pPeer: (ticket: string) => call<SyncResult>("push_to_p2p_peer", { ticket }),
  pullFromP2pPeer: (ticket: string) => call<SyncResult>("pull_from_p2p_peer", { ticket }),

  identityShow: () => call<IdentityShow>("identity_show"),
  identityList: () => call<IdentityList>("identity_list"),
  identitySwitch: (target: string) => call<IdentityShow>("identity_switch", { target }),
  identityInit: (label?: string) =>
    call<IdentityInit>("identity_init_labeled", { label: label || null }),
  identityExport: (confirm: boolean, format: "mnemonic" | "hex" = "mnemonic", useTouchId = true) =>
    call<IdentityExport>("identity_export_format", { confirm, format, useTouchId }),
  identityReplace: (label?: string, extraPaths?: string[]) =>
    call<import("../types/alpha").IdentityReplaceReport>("identity_replace", {
      label: label || null,
      extraPaths: extraPaths ?? null,
    }),
  identityRetire: (id: string) => call<boolean>("identity_retire", { id }),
  macAuthStatus: () => call<import("../types/alpha").MacAuthStatus>("mac_auth_status"),
  macAuthenticate: (reason: string) => call<void>("mac_authenticate", { reason }),
  clipboardClearIfMatches: (expected: string) =>
    call<boolean>("clipboard_clear_if_matches", { expected }),
  identityImport: (input: string, label?: string) =>
    call<IdentityShow>("identity_import_labeled", { input, label: label || null }),
  projectsList: () => call<ProjectIndexItem[]>("projects_list"),
  projectsRemove: (target: string, deleteVault?: boolean) =>
    call<RepoRemoveReport>("projects_remove", { target, deleteVault }),
  repoLeaveAndRemove: (removeFromProject: boolean, deleteVault: boolean) =>
    call<RepoRemoveReport>("repo_leave_and_remove", { removeFromProject, deleteVault }),
  repoIsIdentityWrapped: (path: string) =>
    call<boolean>("repo_is_identity_wrapped", { path }),
  repoApplyRemoteUpdate: () => call<RepoStatus>("repo_apply_remote_update"),
  repoSnapshotInspect: (oid: string) => call<SnapshotInspect>("repo_snapshot_inspect", { oid }),
  repoListTree: () => call<FileTreeNode[]>("repo_list_tree"),
  repoOpenFile: (relPath: string) => call<OpenFileResult>("repo_open_file", { relPath }),
  repoCreateFile: (relPath: string, isDir: boolean) =>
    call<void>("repo_create_file", { relPath, isDir }),
  repoDeleteFile: (relPath: string) => call<import("../types/alpha").TrashItem>("repo_delete_file", { relPath }),
  repoRenamePath: (oldRel: string, newRel: string) =>
    call<void>("repo_rename_path", { oldRel, newRel }),
  repoCopyPath: (srcRel: string, destRel: string) =>
    call<void>("repo_copy_path", { srcRel, destRel }),
  repoSearchFiles: (query: string, caseSensitive = false, requestId?: number) =>
    call<import("../types/alpha").SearchMatch[]>("repo_search_files", {
      query,
      caseSensitive,
      requestId,
    }),
  repoFuzzyFiles: (query: string, requestId?: number) =>
    call<import("../types/alpha").FuzzyFileMatch[]>("repo_fuzzy_files", {
      query,
      requestId,
    }),
  repoReadFileBytes: (relPath: string) =>
    call<import("../types/alpha").BinaryFileData>("repo_read_file_bytes", { relPath }),
  repoListAppsForFile: (relPath: string) =>
    call<import("../types/alpha").MacAppInfo[]>("repo_list_apps_for_file", { relPath }),
  repoOpenWithApp: (relPath: string, appBundlePath: string) =>
    call<void>("repo_open_with_app", { relPath, appBundlePath }),
  repoTrashList: () => call<import("../types/alpha").TrashItem[]>("repo_trash_list"),
  repoTrashRestore: (trashId: string) => call<string>("repo_trash_restore", { trashId }),
  repoTrashPurge: (trashId?: string) => call<number>("repo_trash_purge", { trashId: trashId ?? null }),
  repoReadFile: (relPath: string) => call<string>("repo_read_file", { relPath }),
  repoWriteFile: (relPath: string, content: string) =>
    call<void>("repo_write_file", { relPath, content }),
  repoWorkingDiff: () => call<WorkingDiff>("repo_working_diff"),
  repoRevealFile: (relPath: string) => call<OpenFileResult>("repo_reveal_file", { relPath }),
  repoDependencyGraph: (includeDotFolders?: boolean) =>
    call<DependencyGraph>("repo_dependency_graph", { includeDotFolders }),
  repoSetFolderIconEnabled: (enabled: boolean, recentPaths?: string[]) =>
    call<void>("repo_set_folder_icon_enabled", { enabled, recentPaths }),
  policyGet: () => call<PolicyInfo>("policy_get"),
  policyAddMember: (
    nodeId: string,
    displayName: string,
    role: string,
    teams: string[],
    branchScopes: string[]
  ) => call<PolicyInfo>("policy_add_member", { nodeId, displayName, role, teams, branchScopes }),
  policyRemoveMember: (nodeId: string) => call<PolicyInfo>("policy_remove_member", { nodeId }),
  policyCreateTeam: (name: string, leadNodeId: string, allowedBranchPatterns: string[]) =>
    call<PolicyInfo>("policy_create_team", { name, leadNodeId, allowedBranchPatterns }),
  policyAddTeamMember: (teamName: string, nodeId: string) =>
    call<PolicyInfo>("policy_add_team_member", { teamName, nodeId }),
  policyProtectBranch: (
    pattern: string,
    requiredRoleToPush: string,
    minApprovals: number,
    allowedTeams: string[]
  ) =>
    call<PolicyInfo>("policy_protect_branch", {
      pattern,
      requiredRoleToPush,
      minApprovals,
      allowedTeams,
    }),

  // Declarative Extension Manager (v1)
  registrySearch: (source: string, query: string, offset: number, size: number) =>
    call<import("../types/alpha").RegistrySearchResult>("registry_search", {
      source,
      query,
      offset,
      size,
    }),
  registryGet: (source: string, id: string, version?: string) =>
    call<import("../types/alpha").RegistryDetail>("registry_get", {
      source,
      id,
      version,
    }),
  prepareRegistryExtension: (source: string, id: string, version: string) =>
    call<import("../types/alpha").ExtensionPreview>("prepare_registry_extension", {
      source,
      id,
      version,
    }),
  importGithubExtension: (url: string, gitRef?: string, asset?: string) =>
    call<import("../types/alpha").ExtensionPreview>("import_github_extension", {
      url,
      gitRef,
      asset,
    }),
  confirmExtensionInstall: (token: string) =>
    call<import("../types/alpha").InstalledExtension>("confirm_extension_install", { token }),
  cancelExtensionInstall: (token: string) =>
    call<void>("cancel_extension_install", { token }),
  listInstalledExtensions: () =>
    call<import("../types/alpha").InstalledExtension[]>("list_installed_extensions"),
  setExtensionEnabled: (id: string, enabled: boolean) =>
    call<void>("set_extension_enabled", { id, enabled }),
  setExtensionPinned: (id: string, pinned: boolean) =>
    call<void>("set_extension_pinned", { id, pinned }),
  uninstallExtension: (id: string) =>
    call<void>("uninstall_extension", { id }),
  checkExtensionUpdates: (id: string) =>
    call<import("../types/alpha").ExtensionUpdateCheck>("check_extension_updates", { id }),
  getActiveContributions: (builtinKeys?: string[]) =>
    call<import("../types/alpha").ActiveContributions>("get_active_contributions", {
      builtinKeys,
    }),
  getCatalogUrl: () => call<string | null>("get_catalog_url"),
  setCatalogUrl: (url?: string | null) =>
    call<void>("set_catalog_url", { url: url ?? null }),

  // Integrated PTY Terminal
  terminalCreate: (
    cols: number,
    rows: number,
    title?: string,
    command?: string,
    args?: string[]
  ) => call<TerminalSessionInfo>("terminal_create", { cols, rows, title, command, args }),
  terminalWrite: (sessionId: string, data: number[]) =>
    call<void>("terminal_write", { sessionId, data }),
  terminalResize: (sessionId: string, cols: number, rows: number) =>
    call<void>("terminal_resize", { sessionId, cols, rows }),
  terminalAck: (sessionId: string, bytes: number) =>
    call<void>("terminal_ack", { sessionId, bytes }),
  terminalClose: (sessionId: string) => call<void>("terminal_close", { sessionId }),
  terminalListRunning: () => call<TerminalSessionInfo[]>("terminal_list_running"),
  terminalCloseAll: () => call<void>("terminal_close_all"),
  terminalOpenSystem: (command?: string, args?: string[]) =>
    call<void>("terminal_open_system", { command, args }),
  runnerListPresets: () => call<RunnerPreset[]>("runner_list_presets"),
  runnerStart: (presetId: RunnerPresetId, relFile?: string, timeoutSecs?: number) =>
    call<RunnerStartResult>("runner_start", { presetId, relFile, timeoutSecs }),
  runnerCancel: (runId: string) => call<boolean>("runner_cancel", { runId }),
  backupTopologyStatus: () => call<BackupTopologyStatus>("backup_topology_status"),

  // Coding Agents
  agentsDetect: (customCommands?: CustomAgentConfig[]) =>
    call<AgentStatusInfo[]>("agents_detect", { customCommands }),
};
