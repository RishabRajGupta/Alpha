export type TabId = "workspace" | "replicas" | "inbox" | "governance";

export interface ApiError {
  code: string;
  message: string;
}

export interface DurabilityInfo {
  state: "Healthy" | "SingleCopyAmber" | "AtRisk";
  exitCode: number;
  rMin: number;
  eligibleReplicas: number;
  singleCopyRiskAccepted: boolean;
  label: string;
}

export interface FileChange {
  path: string;
  status: "A" | "M" | "D";
}

export interface RepoStatus {
  unlocked: boolean;
  repoPath: string;
  repoName: string;
  projectIdHex: string;
  activeBranch: string;
  headHash: string | null;
  headShort: string;
  durability: DurabilityInfo;
  changes: FileChange[];
  objectCount: number;
  chunkCount: number;
  lastVerifiedOk: boolean | null;
  lastVerifiedMs: number | null;
}

export interface SnapshotItem {
  id: string;
  shortId: string;
  message: string;
  timestampMs: number;
  parents: string[];
  authorShort: string;
}

export interface BranchItem {
  name: string;
  refIdHex: string;
  headShort: string | null;
  active: boolean;
}

export interface VerifyReport {
  ok: boolean;
  snapshotsVerified: number;
  reflogEntries: number;
  timestampMs: number;
}

export interface IdentityStatus {
  hasIdentity: boolean;
  nodeId: string | null;
}

export interface IdentityCreated {
  nodeId: string;
  recoveryKeyHex: string;
}

export interface P2pTicketInfo {
  nodeId: string;
  ticket: string;
}

export interface StorageNodeItem {
  nodeId: string;
  nodeIdShort: string;
  failureDomain: string;
  status: string;
  url?: string | null;
}

export interface SyncResult {
  action: string;
  seq: number;
  appliedEntries: number;
  uploadedChunks: number;
  durability: DurabilityInfo;
  summary: string;
}

export interface DecryptedInbox {
  senderPubkeyHex: string;
  targetBranch: string;
  message: string;
  snapshotIdHex: string;
  payloadSize: number;
  timestampMs: number;
}

export interface GrantItem {
  id: string;
  guestPubkeyHex: string;
  expiresAt: number;
  maxDownloads: number;
  remainingDownloads: number;
  grantCborHex: string;
  shareUrl?: string | null;
}

export interface GrantVerify {
  valid: boolean;
  remainingDownloads: number;
  expiresAt: number;
}

export interface CrItem {
  id: string;
  title: string;
  branch: string;
  approvalsCount: number;
  requiredApprovals: number;
  checksPassed: number;
  readyToMerge: boolean;
  timestampMs: number;
}

export interface CrMergeCheck {
  crId: string;
  ready: boolean;
  reason: string;
}

export interface AuditRecordItem {
  seq: number;
  eventKind: string;
  actorShort: string;
  targetShort: string;
  prevHashShort: string;
  timestampMs: number;
}

export interface AuditReport {
  verified: boolean;
  recordCount: number;
  records: AuditRecordItem[];
}

export interface ToastMessage {
  id: string;
  kind: "success" | "warning" | "error";
  title: string;
  code?: string;
  detail?: string;
}
